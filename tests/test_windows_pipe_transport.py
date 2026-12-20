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
    import win32file
    import win32security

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
            win32con.GENERIC_READ | win32con.GENERIC_WRITE,
            0,
            None,
            win32con.OPEN_EXISTING,
            0,
            None,
        )
        request = len(b"PING").to_bytes(4, "big") + b"PING"
        win32file.WriteFile(client, request)
        response = bytearray()
        while len(response) < 7:
            _, chunk = win32file.ReadFile(client, 7 - len(response))
            if not chunk:
                break
            response.extend(chunk)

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
