from __future__ import annotations

import sys
import threading
import uuid

import pytest

from agentguard.windows_pipe_auth import (
    WindowsPipeAuthenticationError,
    WindowsPipeRevertError,
    authenticate_pipe_client,
)


def test_pipe_client_authentication_is_windows_only() -> None:
    if sys.platform == "win32":
        pytest.skip("Windows API behavior is covered by Windows integration tests.")
    with pytest.raises(OSError, match="only on Windows"):
        authenticate_pipe_client(object(), ["S-1-5-18"])


@pytest.mark.skipif(sys.platform != "win32", reason="Requires real Windows Named Pipe APIs.")
@pytest.mark.parametrize("authorized", [True, False])
def test_authentication_uses_the_real_impersonated_client_sid(authorized: bool) -> None:
    import pywintypes
    import win32api
    import win32con
    import win32file
    import win32pipe
    import win32security

    process_token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32con.TOKEN_QUERY
    )
    try:
        current_sid = win32security.ConvertSidToStringSid(
            win32security.GetTokenInformation(process_token, win32security.TokenUser)[0]
        )
    finally:
        process_token.Close()

    pipe_name = rf"\\.\pipe\AgentGuard-auth-{uuid.uuid4().hex}"
    server = win32pipe.CreateNamedPipe(
        pipe_name,
        win32pipe.PIPE_ACCESS_DUPLEX,
        win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
        1,
        1024,
        1024,
        5000,
        None,
    )

    connect_errors: list[BaseException] = []

    def connect_server() -> None:
        try:
            win32pipe.ConnectNamedPipe(server, None)
        except pywintypes.error as error:
            # A client may connect between CreateNamedPipe and ConnectNamedPipe.
            if error.winerror != 535:  # ERROR_PIPE_CONNECTED
                connect_errors.append(error)

    connector = threading.Thread(target=connect_server)
    connector.start()
    client = win32file.CreateFile(
        pipe_name,
        win32con.GENERIC_READ | win32con.GENERIC_WRITE,
        0,
        None,
        win32con.OPEN_EXISTING,
        0,
        None,
    )
    try:
        win32file.WriteFile(client, b"X")
        connector.join(timeout=5)
        assert not connector.is_alive()
        assert not connect_errors
        assert win32file.ReadFile(server, 1)[1] == b"X"

        allowed_sids = [current_sid] if authorized else ["S-1-5-18" if current_sid != "S-1-5-18" else "S-1-5-19"]
        if authorized:
            assert authenticate_pipe_client(server, allowed_sids) == current_sid
        else:
            with pytest.raises(WindowsPipeAuthenticationError, match="not authorized"):
                authenticate_pipe_client(server, allowed_sids)
    finally:
        client.Close()
        server.Close()


def test_revert_failure_is_a_distinct_fatal_error(monkeypatch) -> None:
    import types

    class FakeToken:
        def Close(self):
            pass

    fake_security = types.SimpleNamespace(
        ConvertStringSidToSid=lambda value: value,
        ConvertSidToStringSid=lambda value: value,
        ImpersonateNamedPipeClient=lambda handle: None,
        OpenThreadToken=lambda *args: FakeToken(),
        GetTokenInformation=lambda token, info: ("S-1-5-21-1",),
        TokenUser=1,
        RevertToSelf=lambda: (_ for _ in ()).throw(OSError("revert failed")),
    )
    monkeypatch.setitem(sys.modules, "win32security", fake_security)
    monkeypatch.setitem(sys.modules, "win32api", types.SimpleNamespace(GetCurrentThread=lambda: 1))
    monkeypatch.setitem(sys.modules, "win32con", types.SimpleNamespace(TOKEN_QUERY=8))
    monkeypatch.setattr(sys, "platform", "win32")

    with pytest.raises(WindowsPipeRevertError, match="terminate the Gateway process"):
        authenticate_pipe_client(object(), ["S-1-5-21-1"])


def test_impersonation_failure_does_not_open_a_token_or_revert(monkeypatch) -> None:
    import types

    calls = []
    fake_security = types.SimpleNamespace(
        ConvertStringSidToSid=lambda value: value,
        ConvertSidToStringSid=lambda value: value,
        ImpersonateNamedPipeClient=lambda handle: False,
        OpenThreadToken=lambda *args: calls.append("open-token"),
        RevertToSelf=lambda: calls.append("revert"),
    )
    monkeypatch.setitem(sys.modules, "win32security", fake_security)
    monkeypatch.setitem(sys.modules, "win32api", types.SimpleNamespace(GetCurrentThread=lambda: 1))
    monkeypatch.setitem(sys.modules, "win32con", types.SimpleNamespace(TOKEN_QUERY=8))
    monkeypatch.setattr(sys, "platform", "win32")

    with pytest.raises(WindowsPipeAuthenticationError, match="impersonation failed"):
        authenticate_pipe_client(object(), ["S-1-5-21-1"])
    assert calls == []


def test_token_query_failure_still_reverts_impersonation(monkeypatch) -> None:
    import types

    calls = []

    def open_thread_token(*args):
        calls.append("open-token")
        raise OSError("token unavailable")

    fake_security = types.SimpleNamespace(
        ConvertStringSidToSid=lambda value: value,
        ConvertSidToStringSid=lambda value: value,
        ImpersonateNamedPipeClient=lambda handle: None,
        OpenThreadToken=open_thread_token,
        RevertToSelf=lambda: calls.append("revert"),
    )
    monkeypatch.setitem(sys.modules, "win32security", fake_security)
    monkeypatch.setitem(sys.modules, "win32api", types.SimpleNamespace(GetCurrentThread=lambda: 1))
    monkeypatch.setitem(sys.modules, "win32con", types.SimpleNamespace(TOKEN_QUERY=8))
    monkeypatch.setattr(sys, "platform", "win32")

    with pytest.raises(WindowsPipeAuthenticationError, match="Unable to authenticate"):
        authenticate_pipe_client(object(), ["S-1-5-21-1"])
    assert calls == ["open-token", "revert"]
