"""Windows Named Pipe creation with an explicit per-installation DACL.

This module only establishes the transport endpoint. It does not accept clients,
perform impersonation, parse frames, or access authorization storage.
"""

from __future__ import annotations

import re
import sys

_PIPE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SID_RE = re.compile(r"^S-1-(?:[0-9]+-){1,14}[0-9]+$")

# Pipe-specific client rights: FILE_READ_DATA | FILE_WRITE_DATA |
# FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE.
# The attribute rights are required by the Windows Named Pipe client open path.
# Deliberately omit FILE_APPEND_DATA / FILE_CREATE_PIPE_INSTANCE, WRITE_EA,
# READ_EA, WRITE_DAC, WRITE_OWNER, and DELETE from the client access mask.
_PIPE_CLIENT_ACCESS = "0x00120183"
# The Gateway process also needs FILE_CREATE_PIPE_INSTANCE to create the
# server endpoint. This right is never granted to a distinct owner/client SID.
_PIPE_SERVER_ACCESS = "0x00120187"


class WindowsPipeConfigurationError(ValueError):
    """Raised when the local Named Pipe configuration is invalid."""


def pipe_name(installation_id: str) -> str:
    """Return the documented per-installation pipe name.

    Installation IDs are locators, not secrets. Restricting their alphabet
    prevents path/namespace injection into the Win32 pipe name.
    """
    if not isinstance(installation_id, str) or not _PIPE_ID_RE.fullmatch(
        installation_id
    ):
        raise WindowsPipeConfigurationError(
            "installation_id must contain 1-64 ASCII letters, digits, '_' or '-'."
        )
    return rf"\\.\pipe\AgentGuard-{installation_id}"


def _validated_sids(
    owner_sid: str, gateway_service_sid: str | None
) -> tuple[str, ...]:
    if not isinstance(owner_sid, str) or not _SID_RE.fullmatch(owner_sid):
        raise WindowsPipeConfigurationError(
            "owner_sid must be a valid textual Windows SID."
        )

    values = [owner_sid]
    if gateway_service_sid is not None:
        if (
            not isinstance(gateway_service_sid, str)
            or not _SID_RE.fullmatch(gateway_service_sid)
        ):
            raise WindowsPipeConfigurationError(
                "gateway_service_sid must be a valid textual Windows SID."
            )
        values.append(gateway_service_sid)

    if len(set(values)) != len(values):
        raise WindowsPipeConfigurationError("Allowed SID entries must be unique.")
    return tuple(values)


def _security_attributes(owner_sid: str, gateway_service_sid: str | None):
    """Build a non-inheritable DACL with separate client and server rights."""
    if sys.platform != "win32":
        raise OSError("Windows Named Pipes are available only on Windows.")

    import win32security

    sids = _validated_sids(owner_sid, gateway_service_sid)
    if gateway_service_sid is None:
        # In a same-user local deployment, the owner is also the Gateway
        # process identity and therefore needs the server-instance right.
        aces = f"(A;;{_PIPE_SERVER_ACCESS};;;{owner_sid})"
    else:
        # The interactive owner can connect, but cannot create a competing
        # server instance or modify the pipe's security descriptor.
        aces = (
            f"(A;;{_PIPE_CLIENT_ACCESS};;;{owner_sid})"
            f"(A;;{_PIPE_SERVER_ACCESS};;;{gateway_service_sid})"
        )

    # No inherited/default DACL and no broad Everyone, Users,
    # Authenticated Users, or Anonymous ACE.
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        "D:" + aces, win32security.SDDL_REVISION_1
    )
    attributes = win32security.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = descriptor
    attributes.bInheritHandle = False
    return attributes


def create_server_pipe(
    installation_id: str,
    owner_sid: str,
    gateway_service_sid: str | None = None,
):
    """Create the first local byte-mode server instance for this installation.

    A name collision is intentionally fatal: FILE_FLAG_FIRST_PIPE_INSTANCE
    prevents this process from attaching to an endpoint created by another
    process. The caller owns the returned PyHANDLE and must close it.

    No connection loop, client authentication, or request handling is provided
    by this transport-foundation module.
    """
    if sys.platform != "win32":
        raise OSError("Windows Named Pipes are available only on Windows.")

    import win32file
    import win32pipe

    name = pipe_name(installation_id)
    attributes = _security_attributes(owner_sid, gateway_service_sid)

    required_pipe = (
        "PIPE_REJECT_REMOTE_CLIENTS",
        "FILE_FLAG_FIRST_PIPE_INSTANCE",
        "PIPE_ACCESS_DUPLEX",
        "PIPE_TYPE_BYTE",
        "PIPE_READMODE_BYTE",
        "PIPE_WAIT",
    )
    missing = [constant for constant in required_pipe if not hasattr(win32pipe, constant)]
    if not hasattr(win32file, "FILE_FLAG_OVERLAPPED"):
        missing.append("win32file.FILE_FLAG_OVERLAPPED")
    if missing:
        raise RuntimeError(
            "Installed pywin32 lacks required Named Pipe constants: "
            + ", ".join(missing)
        )

    open_mode = (
        win32pipe.PIPE_ACCESS_DUPLEX
        | win32pipe.FILE_FLAG_FIRST_PIPE_INSTANCE
        | win32file.FILE_FLAG_OVERLAPPED
    )
    pipe_mode = (
        win32pipe.PIPE_TYPE_BYTE
        | win32pipe.PIPE_READMODE_BYTE
        | win32pipe.PIPE_WAIT
        | win32pipe.PIPE_REJECT_REMOTE_CLIENTS
    )

    return win32pipe.CreateNamedPipe(
        name,
        open_mode,
        pipe_mode,
        1,       # One instance in the initial transport foundation.
        65536,   # Bounded output buffer.
        65536,   # Bounded input buffer.
        5000,    # Default client wait timeout, milliseconds.
        attributes,
    )
