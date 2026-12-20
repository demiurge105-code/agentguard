from __future__ import annotations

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
    assert pipe_name("install_01-abc") == r"\\\\.\\pipe\\AgentGuard-install_01-abc"

    for invalid in ("", "../other", r"a\\b", "name.with.dot", "x" * 65, 1):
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


def _assert_dacl_entries(descriptor, expected_entries, win32security) -> None:
    """Compare actual trustee SIDs and masks, not their SDDL display aliases."""
    dacl = win32security.GetSecurityDescriptorDacl(descriptor)
    assert dacl is not None
    assert dacl.GetAceCount() == len(expected_entries)

    remaining = [
        (win32security.ConvertStringSidToSid(sid), access_mask)
        for sid, access_mask in expected_entries
    ]
    for index in range(dacl.GetAceCount()):
        ace_type_and_flags, access_mask, trustee_sid = dacl.GetAce(index)
        assert ace_type_and_flags[0] == win32security.ACCESS_ALLOWED_ACE_TYPE

        match = next(
            (
                position
                for position, (expected_sid, expected_mask) in enumerate(remaining)
                if access_mask == expected_mask
                and win32security.EqualSid(trustee_sid, expected_sid)
            ),
            None,
        )
        assert match is not None, (
            f"Unexpected DACL ACE at index {index}: mask={access_mask:#x}"
        )
        remaining.pop(match)

    assert not remaining


@pytest.mark.skipif(sys.platform != "win32", reason="Requires real Windows Named Pipe APIs.")
def test_security_descriptor_limits_owner_and_service_rights() -> None:
    import win32security

    owner_sid = "S-1-5-18"
    service_sid = "S-1-5-19"
    attributes = _security_attributes(owner_sid, service_sid)

    _assert_dacl_entries(
        attributes.SECURITY_DESCRIPTOR,
        [(owner_sid, 0x00120003), (service_sid, 0x00120007)],
        win32security,
    )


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
        _assert_dacl_entries(
            descriptor,
            [(current_sid_text, 0x00120007)],
            win32security,
        )

        with pytest.raises(pywintypes.error):
            create_server_pipe(installation_id, current_sid_text)
    finally:
        server.Close()
