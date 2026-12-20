from __future__ import annotations

import struct
import time

import pytest

def _future_deadline() -> float:
    return time.monotonic() + 60.0


from agentguard.windows_pipe_framing import (
    FrameTimeoutError,
    IPCFramingError,
    read_frame,
    write_frame,
)


def _reader(data: bytes, chunks: tuple[int, ...] = ()):
    remaining = bytearray(data)
    calls: list[int] = []
    chunk_index = 0

    def read(size: int, deadline: float) -> bytes:
        nonlocal chunk_index
        calls.append(size)
        limit = chunks[chunk_index] if chunk_index < len(chunks) else size
        chunk_index += 1
        count = min(size, limit, len(remaining))
        result = bytes(remaining[:count])
        del remaining[:count]
        return result

    return read, remaining, calls


def test_read_frame_handles_partial_header_and_payload() -> None:
    payload = b'{"ok":true}'
    frame = struct.pack(">I", len(payload)) + payload
    read, remaining, _ = _reader(frame, (1, 2, 1, 2, 1, 3, 1))

    assert read_frame(read, deadline=_future_deadline()) == payload
    assert remaining == b""


def test_read_frame_reads_only_one_frame_without_read_ahead() -> None:
    first = b"first"
    second = b"second"
    stream = (
        struct.pack(">I", len(first)) + first
        + struct.pack(">I", len(second)) + second
    )
    read, remaining, _ = _reader(stream)

    assert read_frame(read, deadline=_future_deadline()) == first
    assert bytes(remaining) == struct.pack(">I", len(second)) + second


@pytest.mark.parametrize(
    "frame",
    [
        b"\x00",
        struct.pack(">I", 0),
        struct.pack(">I", 65_537),
    ],
)
def test_read_frame_rejects_invalid_or_oversized_header(frame: bytes) -> None:
    read, remaining, calls = _reader(frame)
    with pytest.raises(IPCFramingError):
        read_frame(read, deadline=_future_deadline())
    # An oversized declaration is rejected after the header, before payload I/O.
    if len(frame) == 4 and struct.unpack(">I", frame)[0] > 65_536:
        assert calls == [4]
        assert len(remaining) == 0


def test_read_frame_rejects_truncated_header() -> None:
    read, _, _ = _reader(b"\x00\x00")
    with pytest.raises(IPCFramingError, match="EOF"):
        read_frame(read, deadline=_future_deadline())


def test_read_frame_rejects_truncated_payload() -> None:
    read, _, _ = _reader(struct.pack(">I", 4) + b"ab")
    with pytest.raises(IPCFramingError, match="EOF"):
        read_frame(read, deadline=_future_deadline())


def test_read_frame_rejects_read_callback_overreporting() -> None:
    def read(size: int, deadline: float) -> bytes:
        return b"x" * (size + 1)

    with pytest.raises(IPCFramingError, match="more bytes"):
        read_frame(read, deadline=_future_deadline())


def test_write_frame_handles_partial_writes() -> None:
    payload = b"payload"
    expected = struct.pack(">I", len(payload)) + payload
    output = bytearray()
    calls: list[int] = []

    def write(data: memoryview, deadline: float) -> int:
        count = min(2, len(data))
        calls.append(count)
        output.extend(data[:count])
        return count

    write_frame(write, payload, deadline=_future_deadline())
    assert bytes(output) == expected
    assert len(calls) > 1


def test_write_frame_accepts_maximum_payload() -> None:
    payload = b"x" * 65_536
    output = bytearray()

    def write(data: memoryview, deadline: float) -> int:
        output.extend(data)
        return len(data)

    write_frame(write, payload, deadline=_future_deadline())
    assert output[:4] == struct.pack(">I", 65_536)
    assert output[4:] == payload


@pytest.mark.parametrize("payload", [b"", b"x" * 65_537])
def test_write_frame_rejects_empty_or_oversized_payload(payload: bytes) -> None:
    def write(data: memoryview, deadline: float) -> int:
        raise AssertionError("write must not be called for invalid payloads")

    with pytest.raises(IPCFramingError):
        write_frame(write, payload, deadline=_future_deadline())


@pytest.mark.parametrize("reported", [0, -1, True, 10_000])
def test_write_frame_rejects_invalid_write_progress(reported: int) -> None:
    def write(data: memoryview, deadline: float) -> int:
        return reported

    with pytest.raises(IPCFramingError):
        write_frame(write, b"data", deadline=_future_deadline())


def test_deadline_is_absolute_across_partial_reads(monkeypatch) -> None:
    import agentguard.windows_pipe_framing as framing

    monkeypatch.setattr(framing.time, "monotonic", lambda: 1.0)
    calls = 0

    def read(size: int, deadline: float) -> bytes:
        nonlocal calls
        calls += 1
        monkeypatch.setattr(framing.time, "monotonic", lambda: 11.0)
        return b"\x00"

    with pytest.raises(FrameTimeoutError):
        read_frame(read, deadline=10.0)
    assert calls == 1


@pytest.mark.parametrize("deadline", [float("nan"), float("inf"), float("-inf"), True])
def test_deadline_must_be_finite_and_not_boolean(deadline: float) -> None:
    def read(size: int, absolute_deadline: float) -> bytes:
        raise AssertionError("read must not be called for an invalid deadline")

    with pytest.raises((TypeError, ValueError)):
        read_frame(read, deadline=deadline)
