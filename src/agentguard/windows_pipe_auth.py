"""Authenticate a connected Windows Named Pipe client by its OS token.

The caller must read a bounded client message from the pipe before calling
authenticate_pipe_client(); Windows binds impersonation to the last message
read from the named pipe. This module does not parse that message or access
authorization storage.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Sequence

_SID_RE = re.compile(r"^S-1-(?:[0-9]+-){1,14}[0-9]+$")


class WindowsPipeAuthenticationError(PermissionError):
    """Raised when a connected pipe client cannot be authenticated."""


class WindowsPipeRevertError(RuntimeError):
    """Raised when the server thread cannot leave client impersonation.

    This is a fatal security condition. The hosting Gateway process must stop;
    it must not continue serving requests on a thread whose security context
    may still be that of the client.
    """


def _canonical_allowed_sids(allowed_sids: Sequence[str], win32security) -> frozenset[str]:
    if isinstance(allowed_sids, (str, bytes)) or not isinstance(allowed_sids, Sequence):
        raise WindowsPipeAuthenticationError("allowed_sids must be a non-empty sequence of SIDs.")
    if not allowed_sids:
        raise WindowsPipeAuthenticationError("allowed_sids must not be empty.")

    canonical: set[str] = set()
    for sid_text in allowed_sids:
        if not isinstance(sid_text, str) or not _SID_RE.fullmatch(sid_text):
            raise WindowsPipeAuthenticationError("Configured client SID is malformed.")
        try:
            sid = win32security.ConvertStringSidToSid(sid_text)
            normalized = win32security.ConvertSidToStringSid(sid)
        except Exception as error:
            raise WindowsPipeAuthenticationError("Configured client SID is invalid.") from error
        if normalized != sid_text:
            raise WindowsPipeAuthenticationError("Configured client SID is not canonical.")
        if normalized in canonical:
            raise WindowsPipeAuthenticationError("Configured client SIDs must be unique.")
        canonical.add(normalized)
    return frozenset(canonical)


def authenticate_pipe_client(pipe_handle, allowed_sids: Sequence[str]) -> str:
    """Return the verified client SID for an already-connected pipe.

    The caller must have read at least one bounded message from this pipe on
    the current synchronous thread before invoking this function. The returned
    SID is derived only from the impersonated Windows thread token; no
    client-supplied identity field is accepted.

    Any failure rejects authentication. RevertToSelf is attempted on every
    path after successful impersonation. Failure to revert raises
    WindowsPipeRevertError and requires the hosting process to terminate.
    """
    if sys.platform != "win32":
        raise OSError("Windows Named Pipe client authentication is available only on Windows.")
    if pipe_handle is None:
        raise WindowsPipeAuthenticationError("A connected pipe handle is required.")

    import win32api
    import win32con
    import win32security

    allowed = _canonical_allowed_sids(allowed_sids, win32security)
    impersonated = False
    token = None
    client_sid = None

    try:
        result = win32security.ImpersonateNamedPipeClient(pipe_handle)
        if result is False:
            raise WindowsPipeAuthenticationError("Named Pipe client impersonation failed.")
        impersonated = True

        token = win32security.OpenThreadToken(
            win32api.GetCurrentThread(),
            win32con.TOKEN_QUERY,
            True,
        )
        token_user = win32security.GetTokenInformation(token, win32security.TokenUser)
        client_sid = win32security.ConvertSidToStringSid(token_user[0])
        if client_sid not in allowed:
            raise WindowsPipeAuthenticationError("Named Pipe client SID is not authorized.")
    except WindowsPipeAuthenticationError:
        raise
    except Exception as error:
        raise WindowsPipeAuthenticationError("Unable to authenticate Named Pipe client.") from error
    finally:
        close_error = None
        if token is not None:
            try:
                token.Close()
            except Exception as error:
                close_error = error

        if impersonated:
            try:
                result = win32security.RevertToSelf()
                if result is False:
                    raise RuntimeError("RevertToSelf returned false.")
            except Exception as error:
                raise WindowsPipeRevertError(
                    "Could not revert the server thread from client impersonation; terminate the Gateway process."
                ) from error

        if close_error is not None:
            raise WindowsPipeAuthenticationError(
                "Could not close the client access token handle."
            ) from close_error

    # Reaching this line proves that the client was authenticated and the
    # server thread successfully reverted to its own security context.
    assert client_sid is not None
    return client_sid
