"""Deadline-aware overlapped I/O for the initial Windows Named Pipe transport.

All operations on a transport instance must be issued serially from one thread.
That restriction makes CancelIo's calling-thread semantics explicit and keeps
the impersonation/read/authentication sequence on the same server thread. The
transport must be the only code issuing I/O on its pipe handle while active.
"""

from __future__ import annotations

import math
import sys
import threading
import time

from .windows_pipe_framing import FrameTimeoutError

_MAX_READ_SIZE = 65_536
_MAX_WRITE_SIZE = 65_540


class WindowsPipeTransportError(OSError):
    """Raised when a Windows Named Pipe operation fails."""


def _windows_modules():
    if sys.platform != "win32":
        raise OSError("Windows Named Pipe transport is available only on Windows.")

    import pywintypes
    import win32event
    import win32file
    import win32pipe
    import winerror

    return pywintypes, win32event, win32file, win32pipe, winerror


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
        raise FrameTimeoutError("Windows Named Pipe I/O deadline expired before start.")


def _remaining_ms(deadline: float) -> int:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return 0
    return math.ceil(remaining * 1000)


def _cancel_and_reap(handle, overlapped, win32file, winerror) -> None:
    """Request cancellation and wait until the kernel releases I/O storage."""
    try:
        win32file.CancelIo(handle)
    except Exception:
        # The operation may have completed just before cancellation. The
        # blocking GetOverlappedResult below resolves that race safely.
        pass

    try:
        win32file.GetOverlappedResult(handle, overlapped, True)
    except Exception as completion_error:
        if getattr(completion_error, "winerror", None) != winerror.ERROR_OPERATION_ABORTED:
            raise WindowsPipeTransportError(
                "Could not safely reap a cancelled overlapped operation."
            ) from completion_error


def _wait_for_completion(handle, overlapped, deadline: float, modules) -> int:
    _, win32event, win32file, _, winerror = modules
    try:
        wait_result = win32event.WaitForSingleObject(
            overlapped.hEvent, _remaining_ms(deadline)
        )
    except Exception as wait_error:
        try:
            _cancel_and_reap(handle, overlapped, win32file, winerror)
        except WindowsPipeTransportError as cleanup_error:
            raise cleanup_error from wait_error
        raise WindowsPipeTransportError(
            "Waiting for overlapped I/O failed."
        ) from wait_error

    if wait_result == win32event.WAIT_TIMEOUT:
        # CancelIo only targets requests issued by this calling thread. The
        # transport enforces serial, same-thread use. GetOverlappedResult with
        # bWait=True is the final lifetime barrier, including cancel races.
        timeout_error = FrameTimeoutError(
            "Windows Named Pipe I/O deadline expired."
        )
        try:
            _cancel_and_reap(handle, overlapped, win32file, winerror)
        except WindowsPipeTransportError as cleanup_error:
            raise cleanup_error from timeout_error
        raise timeout_error

    if wait_result != win32event.WAIT_OBJECT_0:
        wait_error = WindowsPipeTransportError(
            f"Unexpected wait result for overlapped I/O: {wait_result!r}"
        )
        try:
            _cancel_and_reap(handle, overlapped, win32file, winerror)
        except WindowsPipeTransportError as cleanup_error:
            raise cleanup_error from wait_error
        raise wait_error

    return win32file.GetOverlappedResult(handle, overlapped, False)


def _new_overlapped(modules):
    pywintypes, win32event, _, _, _ = modules
    event = win32event.CreateEvent(None, True, False, None)
    try:
        overlapped = pywintypes.OVERLAPPED()
        overlapped.hEvent = event
        return overlapped, event
    except Exception:
        event.Close()
        raise


def connect_server_pipe(pipe_handle, *, deadline: float) -> None:
    """Wait for one client connection using a bounded overlapped operation."""
    modules = _windows_modules()
    _, win32event, win32file, win32pipe, winerror = modules
    _validate_deadline(deadline)
    _check_deadline(deadline)
    overlapped, event = _new_overlapped(modules)
    try:
        _check_deadline(deadline)
        result = win32pipe.ConnectNamedPipe(pipe_handle, overlapped)
        if result == winerror.ERROR_PIPE_CONNECTED:
            # Client connected in the CreateNamedPipe/ConnectNamedPipe race.
            win32event.SetEvent(event)
            return
        if result == winerror.ERROR_IO_PENDING:
            _wait_for_completion(pipe_handle, overlapped, deadline, modules)
        elif result == 0:
            win32file.GetOverlappedResult(pipe_handle, overlapped, False)
        else:
            raise WindowsPipeTransportError(
                f"Unexpected ConnectNamedPipe result: {result!r}"
            )
    finally:
        event.Close()


class WindowsPipeTransport:
    """Serial, same-thread read/write adapter for windows_pipe_framing callbacks.

    Instantiate only after connect_server_pipe() succeeds. This must be the only
    transport instance and the only code issuing I/O on this pipe handle while
    active. Do not call methods concurrently or move this object between threads.
    """

    def __init__(self, pipe_handle):
        if pipe_handle is None:
            raise ValueError("pipe_handle is required.")
        self._pipe_handle = pipe_handle
        self._owner_thread = None
        self._owner_lock = threading.Lock()

    def _check_thread(self) -> None:
        current = threading.current_thread()
        with self._owner_lock:
            if self._owner_thread is None:
                self._owner_thread = current
            elif self._owner_thread is not current:
                raise WindowsPipeTransportError(
                    "WindowsPipeTransport must be used serially from its owning thread."
                )

    def read(self, size: int, deadline: float) -> bytes:
        self._check_thread()
        if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= _MAX_READ_SIZE:
            raise ValueError("size must be an integer from 1 to 65536.")

        modules = _windows_modules()
        _, _, win32file, _, winerror = modules
        _validate_deadline(deadline)
        _check_deadline(deadline)
        overlapped, event = _new_overlapped(modules)
        try:
            buffer = win32file.AllocateReadBuffer(size)
            _check_deadline(deadline)
            result, _ = win32file.ReadFile(self._pipe_handle, buffer, overlapped)
            if result == winerror.ERROR_IO_PENDING:
                count = _wait_for_completion(
                    self._pipe_handle, overlapped, deadline, modules
                )
            elif result in (0, winerror.ERROR_MORE_DATA):
                count = win32file.GetOverlappedResult(
                    self._pipe_handle, overlapped, False
                )
            else:
                raise WindowsPipeTransportError(
                    f"Unexpected ReadFile result: {result!r}"
                )
            if count <= 0 or count > size:
                raise WindowsPipeTransportError(
                    "ReadFile completed without valid forward progress."
                )
            return bytes(buffer[:count])
        finally:
            event.Close()

    def write(self, data, deadline: float) -> int:
        self._check_thread()
        view = memoryview(data)
        if view.ndim != 1 or view.itemsize != 1 or not view.contiguous:
            raise TypeError("data must be a contiguous one-dimensional byte view.")
        if not 1 <= len(view) <= _MAX_WRITE_SIZE:
            raise ValueError("write size must be from 1 to 65540 bytes (frame header included).")
        payload = bytes(view)  # Keep the exact buffer alive until completion.

        modules = _windows_modules()
        _, _, win32file, _, winerror = modules
        _validate_deadline(deadline)
        _check_deadline(deadline)
        overlapped, event = _new_overlapped(modules)
        try:
            _check_deadline(deadline)
            result, written = win32file.WriteFile(
                self._pipe_handle, payload, overlapped
            )
            if result == winerror.ERROR_IO_PENDING:
                count = _wait_for_completion(
                    self._pipe_handle, overlapped, deadline, modules
                )
            elif result == 0:
                count = win32file.GetOverlappedResult(
                    self._pipe_handle, overlapped, False
                )
            else:
                raise WindowsPipeTransportError(
                    f"Unexpected WriteFile result: {result!r}"
                )
            if count <= 0 or count > len(payload):
                raise WindowsPipeTransportError(
                    "WriteFile completed without valid forward progress."
                )
            return count
        finally:
            event.Close()
