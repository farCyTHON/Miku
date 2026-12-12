"""Operator identity model: roles, credential and session grammar (M4.3, spec 10).

Security-sensitive. Operator credentials and session tokens are 256-bit random
values; only domain-separated SHA-256 digests ever reach the store. The ``op1_``
credential grammar is intentionally distinct from the MCP bearer-token grammar
so neither value can be confused for the other at any boundary.
"""

import re
import secrets
from enum import StrEnum
from typing import Final

from miku.domain import canonical

# Independent capability bits: admin does not imply approver, ever (spec 10.4).
ROLE_VIEWER: Final = 1
ROLE_APPROVER: Final = 2
ROLE_AUDITOR: Final = 4
ROLE_ADMIN: Final = 8

OPERATOR_SESSION_IDLE_MS: Final = 15 * 60 * 1000
OPERATOR_SESSION_ABSOLUTE_MS: Final = 8 * 60 * 60 * 1000

_CREDENTIAL_RE: Final = re.compile(r"^op1_[A-Za-z0-9_-]{43}$")
_TOKEN_BYTES: Final = 32


class OperatorFailureCode(StrEnum):
    """Closed operator-domain failure codes; never carry credential material."""

    INVALID_CREDENTIAL = "invalid_credential"
    INVALID_TOKEN = "invalid_token"
    INVALID_ROLE_SET = "invalid_role_set"


class OperatorError(ValueError):
    """A closed operator-domain failure. Never carries credential material."""

    def __init__(self, code: OperatorFailureCode) -> None:
        self.code = code
        super().__init__(str(code))


def generate_credential() -> str:
    """Return a fresh ``op1_`` credential; the plaintext exists only at the CLI."""
    return "op1_" + secrets.token_urlsafe(_TOKEN_BYTES)


def validate_credential(credential: str) -> str:
    """Reject anything that is not exactly the ``op1_`` grammar, fail closed."""
    if type(credential) is not str or not _CREDENTIAL_RE.fullmatch(credential):
        raise OperatorError(OperatorFailureCode.INVALID_CREDENTIAL)
    return credential


def credential_digest(credential: str) -> str:
    """The only stored form of a credential: tagged SHA-256 of its UTF-8 bytes."""
    validate_credential(credential)
    return canonical.tagged_sha256("miku-operator-credential/1", credential.encode("utf-8"))


def generate_session_token() -> str:
    """Return a fresh 256-bit session token; plaintext lives in the client only."""
    return secrets.token_urlsafe(_TOKEN_BYTES)


def session_token_digest(token: str) -> str:
    """The only stored form of a session token (ADR-042)."""
    if type(token) is not str or not token or len(token) > 128:
        raise OperatorError(OperatorFailureCode.INVALID_TOKEN)
    return canonical.tagged_sha256("miku-operator-session/1", token.encode("utf-8"))


def validate_roles(roles: int) -> int:
    """Roles are an independent bitmask in [1, 15]; zero or out-of-range is closed."""
    if type(roles) is not int or not 1 <= roles <= 15:
        raise OperatorError(OperatorFailureCode.INVALID_ROLE_SET)
    return roles
