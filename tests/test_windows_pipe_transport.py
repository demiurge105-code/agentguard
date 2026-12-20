from __future__ import annotations

import sys
import threading
import time
import uuid

import pytest

from agentguard.windows_pipe import create_server_pipe
from agentguard.windows_pipe_framing import read_frame, write_frame
from agentguard.windows_pipe_transport import (
    WindowsPipeTransport,
    connect_server_pipe,
)


def test_windows_pipe_transport_is_windows_only() -> None:
    if sys.platform == "win32":
        pytest.skip("Windows integration behavior is covered below.")
    with pytest.raises(OSError, match="only on Windows"):
        connect_server_pipe(object(), deadline=time.monotonic() + 1)


@pytest.mark.skipif(sys.platform != "win32", reason="Requires real Windows Named Pipe APIs.")
def test_overlapped_transport_connects_reads_authenticates_and_writes() -> None:
    import win32api
    import win32con
    import pywintypes
    import win32event
    import win32file
    import win32security
    import winerror

    from agentguard.windows_pipe_auth import authenticate_pipe_client

    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32con.TOKEN_QUERY
    )
    try:
        current_sid = win32security.ConvertSidToStringSid(
            win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        )
    finally:
        token.Close()

    installation_id = f"transport-{uuid.uuid4().hex}"
    server = create_server_pipe(installation_id, current_sid)
    pipe_name = rf"\\.\pipe\AgentGuard-{installation_id}"
    server_errors: list[BaseException] = []
    authenticated_sids: list[str] = []

    def serve_one_request() -> None:
        try:
            connect_server_pipe(server, deadline=time.monotonic() + 5)
            transport = WindowsPipeTransport(server)
            request = read_frame(
                transport.read, deadline=time.monotonic() + 5
            )
            authenticated_sids.append(
                authenticate_pipe_client(server, [current_sid])
            )
            assert request == b"PING"
            write_frame(
                transport.write, b"ACK", deadline=time.monotonic() + 5
            )
        except BaseException as error:
            server_errors.append(error)

    worker = threading.Thread(target=serve_one_request)
    worker.start()
    client = None
    try:
        client = win32file.CreateFile(
            pipe_name,
            0x00120183,
            0,
            None,
            win32con.OPEN_EXISTING,
            win32file.FILE_FLAG_OVERLAPPED,
            None,
        )

        def complete_client_io(start_io) -> int:
            event = win32event.CreateEvent(None, True, False, None)
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = event
            try:
                status, _ = start_io(overlapped)
                if status == winerror.ERROR_IO_PENDING:
                    wait_result = win32event.WaitForSingleObject(event, 5000)
                    if wait_result != win32event.WAIT_OBJECT_0:
                        try:
                            win32file.CancelIo(client)
                        except Exception:
                            pass
                        try:
                            win32file.GetOverlappedResult(client, overlapped, True)
                        except Exception:
                            pass
                        raise AssertionError("client-side overlapped I/O timed out")
                elif status != 0:
                    raise AssertionError(f"unexpected client I/O status: {status}")
                return win32file.GetOverlappedResult(client, overlapped, False)
            finally:
                event.Close()

        request = len(b"PING").to_bytes(4, "big") + b"PING"
        written = complete_client_io(
            lambda overlapped: win32file.WriteFile(client, request, overlapped)
        )
        assert written == len(request)

        response = bytearray()
        while len(response) < 7:
            buffer = win32file.AllocateReadBuffer(7 - len(response))
            count = complete_client_io(
                lambda overlapped: win32file.ReadFile(client, buffer, overlapped)
            )
            if count <= 0:
                break
            response.extend(buffer[:count])

        worker.join(timeout=10)
        assert not worker.is_alive(), "overlapped server worker did not finish"
        assert not server_errors
        assert authenticated_sids == [current_sid]
        assert bytes(response) == len(b"ACK").to_bytes(4, "big") + b"ACK"
    finally:
        if client is not None:
            client.Close()
        server.Close()
        worker.join(timeout=1)



def test_timeout_cancels_and_reaps_pending_io(monkeypatch) -> None:
    import types

    from agentguard.windows_pipe_framing import FrameTimeoutError
    from agentguard.windows_pipe_transport import _wait_for_completion

    waits = []
    calls = []

    class CancelledError(OSError):
        winerror = 995

    event_api = types.SimpleNamespace(
        WAIT_TIMEOUT=258,
        WAIT_OBJECT_0=0,
        INFINITE=0xFFFFFFFF,
        WaitForSingleObject=lambda event, timeout: (
            waits.append(timeout) or (258 if len(waits) == 1 else 0)
        ),
    )
    file_api = types.SimpleNamespace(
        CancelIo=lambda handle: calls.append("cancel"),
        GetOverlappedResult=lambda *args: (_ for _ in ()).throw(CancelledError()),
    )
    modules = (
        None,
        event_api,
        file_api,
        None,
        types.SimpleNamespace(ERROR_OPERATION_ABORTED=995),
    )
    overlapped = types.SimpleNamespace(hEvent=object())

    with pytest.raises(FrameTimeoutError):
        _wait_for_completion(object(), overlapped, time.monotonic() - 1, modules)

    assert calls == ["cancel"]
    assert waits == [0]


def test_timeout_race_reaps_operation_that_completed_before_cancel(monkeypatch) -> None:
    import types

    from agentguard.windows_pipe_framing import FrameTimeoutError
    from agentguard.windows_pipe_transport import _wait_for_completion

    waits = []

    def cancel(handle):
        raise OSError("operation already completed")

    event_api = types.SimpleNamespace(
        WAIT_TIMEOUT=258,
        WAIT_OBJECT_0=0,
        INFINITE=0xFFFFFFFF,
        WaitForSingleObject=lambda event, timeout: (
            waits.append(timeout) or (258 if len(waits) == 1 else 0)
        ),
    )
    file_api = types.SimpleNamespace(
        CancelIo=cancel,
        GetOverlappedResult=lambda *args: 4,
    )
    modules = (
        None,
        event_api,
        file_api,
        None,
        types.SimpleNamespace(ERROR_OPERATION_ABORTED=995),
    )

    with pytest.raises(FrameTimeoutError):
        _wait_for_completion(
            object(), types.SimpleNamespace(hEvent=object()),
            time.monotonic() - 1, modules
        )

    assert waits == [0]


def test_unexpected_wait_result_still_cancels_and_reaps_io() -> None:
    import types

    from agentguard.windows_pipe_transport import (
        WindowsPipeTransportError,
        _wait_for_completion,
    )

    waits = []
    calls = []
    event_api = types.SimpleNamespace(
        WAIT_TIMEOUT=258,
        WAIT_OBJECT_0=0,
        INFINITE=0xFFFFFFFF,
        WAIT_FAILED=0xFFFFFFFF,
        WaitForSingleObject=lambda event, timeout: (
            waits.append(timeout) or (0xFFFFFFFF if len(waits) == 1 else 0)
        ),
    )
    file_api = types.SimpleNamespace(
        CancelIo=lambda handle: calls.append("cancel"),
        GetOverlappedResult=lambda *args: 0,
    )
    modules = (
        None,
        event_api,
        file_api,
        None,
        types.SimpleNamespace(ERROR_OPERATION_ABORTED=995),
    )

    with pytest.raises(WindowsPipeTransportError, match="Unexpected wait result"):
        _wait_for_completion(
            object(), types.SimpleNamespace(hEvent=object()),
            time.monotonic() + 1, modules
        )

    assert calls == ["cancel"]
    assert waits == [1000]



def test_transport_rejects_cross_thread_use() -> None:
    transport = WindowsPipeTransport(object())
    transport._check_thread()
    errors = []

    def use_from_another_thread() -> None:
        try:
            transport._check_thread()
        except Exception as error:
            errors.append(error)

    worker = threading.Thread(target=use_from_another_thread)
    worker.start()
    worker.join(timeout=2)

    assert not worker.is_alive()
    assert len(errors) == 1
    assert "owning thread" in str(errors[0])



@pytest.mark.parametrize("operation", ["connect", "read", "write"])
def test_expired_deadline_after_event_creation_does_not_start_io(monkeypatch, operation):
    import types

    import agentguard.windows_pipe_transport as transport_module
    from agentguard.windows_pipe_framing import FrameTimeoutError

    class FakeEvent:
        closed = False

        def Close(self):
            self.closed = True

    event = FakeEvent()
    calls = []
    event_api = types.SimpleNamespace(
        WAIT_TIMEOUT=258,
        WAIT_OBJECT_0=0,
        CreateEvent=lambda *args: event,
        SetEvent=lambda *args: calls.append("set_event"),
    )
    file_api = types.SimpleNamespace(
        AllocateReadBuffer=lambda size: bytearray(size),
        ReadFile=lambda *args: calls.append("read") or (0, None),
        WriteFile=lambda *args: calls.append("write") or (0, 1),
        GetOverlappedResult=lambda *args: 1,
    )
    pipe_api = types.SimpleNamespace(
        ConnectNamedPipe=lambda *args: calls.append("connect") or 0,
    )
    modules = (
        types.SimpleNamespace(OVERLAPPED=lambda: types.SimpleNamespace(hEvent=None)),
        event_api,
        file_api,
        pipe_api,
        types.SimpleNamespace(
            ERROR_PIPE_CONNECTED=535,
            ERROR_IO_PENDING=997,
            ERROR_MORE_DATA=234,
            ERROR_OPERATION_ABORTED=995,
        ),
    )
    monkeypatch.setattr(transport_module, "_windows_modules", lambda: modules)

    # First check passes; the second check, immediately before Win32 I/O, expires.
    ticks = iter([0.0, 2.0])
    monkeypatch.setattr(transport_module.time, "monotonic", lambda: next(ticks))

    with pytest.raises(FrameTimeoutError):
        if operation == "connect":
            transport_module.connect_server_pipe(object(), deadline=1.0)
        elif operation == "read":
            WindowsPipeTransport(object()).read(1, 1.0)
        else:
            WindowsPipeTransport(object()).write(b"x", 1.0)

    assert calls == []
    assert event.closed


def test_read_closes_event_if_buffer_allocation_fails(monkeypatch):
    import types

    import agentguard.windows_pipe_transport as transport_module

    class FakeEvent:
        closed = False

        def Close(self):
            self.closed = True

    event = FakeEvent()
    file_api = types.SimpleNamespace(
        AllocateReadBuffer=lambda size: (_ for _ in ()).throw(MemoryError("allocation failed")),
    )
    modules = (
        types.SimpleNamespace(OVERLAPPED=lambda: types.SimpleNamespace(hEvent=None)),
        types.SimpleNamespace(CreateEvent=lambda *args: event),
        file_api,
        types.SimpleNamespace(),
        types.SimpleNamespace(),
    )
    monkeypatch.setattr(transport_module, "_windows_modules", lambda: modules)

    with pytest.raises(MemoryError, match="allocation failed"):
        WindowsPipeTransport(object()).read(1, time.monotonic() + 5)

    assert event.closed


def test_cancel_failure_and_unexpected_reap_error_are_reported() -> None:
    import types

    from agentguard.windows_pipe_transport import (
        WindowsPipeTransportError,
        _cancel_and_reap,
    )

    class CompletionError(OSError):
        winerror = 6

    completion_error = CompletionError("unexpected completion failure")
    file_api = types.SimpleNamespace(
        CancelIo=lambda handle: (_ for _ in ()).throw(OSError("cancel failed")),
        GetOverlappedResult=lambda *args: (_ for _ in ()).throw(completion_error),
    )

    with pytest.raises(
        WindowsPipeTransportError,
        match="Could not safely reap a cancelled overlapped operation",
    ) as raised:
        _cancel_and_reap(
            object(), object(), file_api,
            types.SimpleNamespace(ERROR_OPERATION_ABORTED=995),
        )

    assert raised.value.__cause__ is completion_error


def test_wait_error_is_preserved_when_cancellation_cleanup_also_fails() -> None:
    import types

    from agentguard.windows_pipe_transport import (
        WindowsPipeTransportError,
        _wait_for_completion,
    )

    class CompletionError(OSError):
        winerror = 6

    wait_error = OSError("wait API failed")
    completion_error = CompletionError("unexpected completion failure")
    event_api = types.SimpleNamespace(
        WAIT_TIMEOUT=258,
        WAIT_OBJECT_0=0,
        INFINITE=0xFFFFFFFF,
        WaitForSingleObject=lambda *args: (_ for _ in ()).throw(wait_error),
    )
    file_api = types.SimpleNamespace(
        CancelIo=lambda handle: (_ for _ in ()).throw(OSError("cancel failed")),
        GetOverlappedResult=lambda *args: (_ for _ in ()).throw(completion_error),
    )
    modules = (
        None,
        event_api,
        file_api,
        None,
        types.SimpleNamespace(ERROR_OPERATION_ABORTED=995),
    )

    with pytest.raises(
        WindowsPipeTransportError,
        match="Could not safely reap a cancelled overlapped operation",
    ) as raised:
        _wait_for_completion(
            object(), types.SimpleNamespace(hEvent=object()),
            time.monotonic() + 1, modules
        )

    assert raised.value.__cause__ is wait_error
