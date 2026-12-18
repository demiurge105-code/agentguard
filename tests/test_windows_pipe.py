from __future__ import annotations

import re
import sys
import uuid

import pytest

from agentguard.windows_pipe import (
    WindowsPipeConfigurationError,
    _security_attributes,
    _validated_sids,
    create_server_pipe,
    pipe_name,
)


def test_pipe_name_is_scoped_to_validated_installation_id() -> None:
    assert pipe_name("install_01-abc") == r"\\.\pipe\AgentGuard-install_01-abc"

    for invalid in ("", "../other", r"a\b", "name.with.dot", "x" * 65, 1):
        with pytest.raises(WindowsPipeConfigurationError):
            pipe_name(invalid)  # type: ignore[arg-type]


def test_allowed_sids_are_explicit_and_unique() -> None:
    assert _validated_sids("S-1-5-18", "S-1-5-19") == (
        "S-1-5-18",
        "S-1-5-19",
    )
    with pytest.raises(WindowsPipeConfigurationError):
        _validated_sids("S-1-5-18", "S-1-5-18")
    with pytest.raises(WindowsPipeConfigurationError):
        _validated_sids("Everyone", None)


def test_windows_pipe_creation_is_not_available_on_other_platforms() -> None:
    if sys.platform == "win32":
        pytest.skip("Windows-only behavior is covered by Windows integration tests.")
    with pytest.raises(OSError, match="only on Windows"):
        create_server_pipe("test-install", "S-1-5-18")


@pytest.mark.skipif(sys.platform != "win32", reason="Requires real Windows Named Pipe APIs.")
def test_security_descriptor_limits_owner_and_service_rights() -> None:
    import win32security

    owner_sid = "S-1-5-18"
    service_sid = "S-1-5-19"
    attributes = _security_attributes(owner_sid, service_sid)
    descriptor = attributes.SECURITY_DESCRIPTOR
    sddl = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
        descriptor,
        win32security.SDDL_REVISION_1,
        win32security.DACL_SECURITY_INFORMATION,
    )

    assert sddl.startswith("D:")
    assert owner_sid in sddl
    assert service_sid in sddl
    assert re.search(r"0x0*120003", sddl, re.IGNORECASE)
    assert re.search(r"0x0*120007", sddl, re.IGNORECASE)
    assert "GA" not in sddl
    assert ";;;WD)" not in sddl  # Everyone
    assert ";;;BU)" not in sddl  # Built-in Users
    assert ";;;AU)" not in sddl  # Authenticated Users
    assert ";;;AN)" not in sddl  # Anonymous


@pytest.mark.skipif(sys.platform != "win32", reason="Requires real Windows Named Pipe APIs.")
def test_server_pipe_applies_restricted_dacl_and_rejects_name_collision() -> None:
    import pywintypes
    import win32api
    import win32con
    import win32security

    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32con.TOKEN_QUERY
    )
    try:
        current_sid = win32security.GetTokenInformation(
            token, win32security.TokenUser
        )[0]
        current_sid_text = win32security.ConvertSidToStringSid(current_sid)
    finally:
        token.Close()

    installation_id = f"test-{uuid.uuid4().hex}"
    server = create_server_pipe(installation_id, current_sid_text)
    try:
        assert server
        descriptor = win32security.GetKernelObjectSecurity(
            server, win32security.DACL_SECURITY_INFORMATION
        )
        sddl = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
            descriptor,
            win32security.SDDL_REVISION_1,
            win32security.DACL_SECURITY_INFORMATION,
        )
        assert current_sid_text in sddl
        assert re.search(r"0x0*120007", sddl, re.IGNORECASE)
        assert "GA" not in sddl
        assert ";;;WD)" not in sddl
        assert ";;;BU)" not in sddl
        assert ";;;AU)" not in sddl
        assert ";;;AN)" not in sddl

        with pytest.raises(pywintypes.error):
            create_server_pipe(installation_id, current_sid_text)
    finally:
        server.Close()
