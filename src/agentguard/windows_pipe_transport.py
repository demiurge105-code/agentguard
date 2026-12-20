"""Deadline-aware overlapped I/O for the initial Windows Named Pipe transport.

All operations on a transport instance must be issued serially from one thread.
That restriction makes CancelIo's calling-thread semantics explicit and keeps
the impersonation/read/authentication sequence on the same server thread.
"""

from __future__ import annotations

import math
import sys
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


def _remaining_ms(deadline: float) -> int:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return 0
    return math.ceil(remaining * 1000)


def _wait_for_completion(handle, overlapped, deadline: float, modules) -> int:
    _, win32event, win32file, _, winerror = modules
    wait_result = win32event.WaitForSingleObject(
        overlapped.hEvent, _remaining_ms(deadline)
    )
    if wait_result == win32event.WAIT_TIMEOUT:
        # CancelIo only targets requests issued by this calling thread. This
        # module serializes all operations and requires same-thread use.
        cancel_error = None
        try:
            win32file.CancelIo(handle)
        except Exception as error:
            # Completion may have won the race with cancellation. We still
            # must reap the operation before releasing OVERLAPPED/buffer/event.
            cancel_error = error

        win32event.WaitForSingleObject(overlapped.hEvent, win32event.INFINITE)
        try:
            win32file.GetOverlappedResult(handle, overlapped, False)
        except Exception as completion_error:
            if getattr(completion_error, "winerror", None) != winerror.ERROR_OPERATION_ABORTED:
                raise WindowsPipeTransportError(
                    "I/O failed while reaping a timed-out operation."
                ) from completion_error
            if cancel_error is not None:
                # ERROR_OPERATION_ABORTED confirms that the operation is no
                # longer using its buffers even if CancelIo lost a race.
                pass
        raise FrameTimeoutError("Windows Named Pipe I/O deadline expired.")

    if wait_result != win32event.WAIT_OBJECT_0:
        # A failed/unexpected wait does not prove that the kernel operation has
        # stopped. Request cancellation and reap it before callers release the
        # OVERLAPPED structure, event, or I/O buffer.
        try:
            win32file.CancelIo(handle)
        except Exception:
            pass
        win32event.WaitForSingleObject(overlapped.hEvent, win32event.INFINITE)
        try:
            win32file.GetOverlappedResult(handle, overlapped, False)
        except Exception:
            pass
        raise WindowsPipeTransportError(
            f"Unexpected wait result for overlapped I/O: {wait_result!r}"
        )

    return win32file.GetOverlappedResult(handle, overlapped, False)


def _new_overlapped(modules):
    pywintypes, win32event, _, _, _ = modules
    event = win32event.CreateEvent(None, True, False, None)
    overlapped = pywintypes.OVERLAPPED()
    overlapped.hEvent = event
    return overlapped, event


def connect_server_pipe(pipe_handle, *, deadline: float) -> None:
    """Wait for one client connection using a bounded overlapped operation."""
    modules = _windows_modules()
    _, win32event, win32file, win32pipe, winerror = modules
    _validate_deadline(deadline)
    overlapped, event = _new_overlapped(modules)
    try:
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

    Instantiate only after connect_server_pipe() succeeds. Do not call methods
    concurrently or move this object between threads.
    """

    def __init__(self, pipe_handle):
        if pipe_handle is None:
            raise ValueError("pipe_handle is required.")
        self._pipe_handle = pipe_handle
        self._owner_thread = None

    def _check_thread(self) -> None:
        import threading

        current = threading.get_ident()
        if self._owner_thread is None:
            self._owner_thread = current
        elif self._owner_thread != current:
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
        overlapped, event = _new_overlapped(modules)
        buffer = win32file.AllocateReadBuffer(size)
        try:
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
        overlapped, event = _new_overlapped(modules)
        try:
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
