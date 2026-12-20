"""Bounded, transport-independent framing for the AgentGuard local IPC protocol.

The transport callbacks MUST enforce the supplied absolute monotonic deadline
while performing their I/O. Checking the deadline before and after a callback
cannot interrupt a callback that blocks indefinitely; Windows transport code
must provide cancellable/deadline-aware I/O (for example, overlapped I/O).
"""

from __future__ import annotations

import math
import struct
import time
from collections.abc import Callable

_HEADER_SIZE = 4
_MAX_PAYLOAD_SIZE = 65_536
_HEADER = struct.Struct(">I")


class IPCFramingError(ValueError):
    """Raised when an IPC frame is malformed or I/O makes invalid progress."""


class FrameTimeoutError(TimeoutError):
    """Raised when the absolute frame deadline has expired."""


ReadCallback = Callable[[int, float], bytes]
WriteCallback = Callable[[memoryview, float], int]


def _validate_deadline(deadline: float) -> None:
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        raise TypeError("deadline must be an absolute monotonic timestamp.")
    try:
        finite = math.isfinite(deadline)
    except OverflowError as error:
        raise ValueError("deadline must be finite.") from error
    if not finite:
        raise ValueError("deadline must be finite.")


def _check_deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise FrameTimeoutError("IPC frame deadline expired.")


def _read_exact(read: ReadCallback, size: int, deadline: float) -> bytes:
    chunks: list[bytes] = []
    remaining = size

    while remaining:
        _check_deadline(deadline)
        chunk = read(remaining, deadline)
        _check_deadline(deadline)

        if not isinstance(chunk, bytes):
            raise IPCFramingError("read callback must return bytes.")
        if not chunk:
            raise IPCFramingError("Unexpected EOF while reading IPC frame.")
        if len(chunk) > remaining:
            raise IPCFramingError("read callback returned more bytes than requested.")

        chunks.append(chunk)
        remaining -= len(chunk)

    return b"".join(chunks)


def _write_all(write: WriteCallback, data: bytes, deadline: float) -> None:
    view = memoryview(data)
    offset = 0

    while offset < len(view):
        _check_deadline(deadline)
        written = write(view[offset:], deadline)
        _check_deadline(deadline)

        if isinstance(written, bool) or not isinstance(written, int):
            raise IPCFramingError("write callback must return an integer byte count.")
        remaining = len(view) - offset
        if written <= 0:
            raise IPCFramingError("write callback made no progress.")
        if written > remaining:
            raise IPCFramingError("write callback reported more bytes than provided.")

        offset += written


def read_frame(read: ReadCallback, *, deadline: float) -> bytes:
    """Read exactly one frame before an absolute time.monotonic() deadline.

    The read callback must return between 1 and size bytes, or raise an
    I/O/timeout exception. It must enforce the deadline itself and must not
    read ahead beyond the requested byte count.
    """
    if not callable(read):
        raise TypeError("read must be callable.")
    _validate_deadline(deadline)

    header = _read_exact(read, _HEADER_SIZE, deadline)
    (payload_size,) = _HEADER.unpack(header)
    if payload_size == 0:
        raise IPCFramingError("Zero-length IPC frames are not allowed.")
    if payload_size > _MAX_PAYLOAD_SIZE:
        raise IPCFramingError("IPC frame payload exceeds the maximum size.")

    return _read_exact(read, payload_size, deadline)


def write_frame(write: WriteCallback, payload: bytes, *, deadline: float) -> None:
    """Write exactly one frame before an absolute time.monotonic() deadline.

    The write callback must write and report between 1 and len(data) bytes, or
    raise an I/O/timeout exception. It must enforce the deadline itself. The
    payload is immutable bytes to prevent mutation after size validation.
    """
    if not callable(write):
        raise TypeError("write must be callable.")
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes.")
    if not payload:
        raise IPCFramingError("Zero-length IPC frames are not allowed.")
    if len(payload) > _MAX_PAYLOAD_SIZE:
        raise IPCFramingError("IPC frame payload exceeds the maximum size.")
    _validate_deadline(deadline)

    frame = _HEADER.pack(len(payload)) + payload
    _write_all(write, frame, deadline)
