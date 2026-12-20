"""Operator authentication, sessions, role checks and login rate limiting (M4.3).

Security-sensitive (spec 10.3/10.4, I8). This module is deliberately separate
from the MCP bearer-token verifier: no code path here ever accepts an MCP
credential, and no MCP middleware is imported or shared. Session tokens are
256-bit random values; only their domain-separated digests reach the store.
"""

import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass
from enum import StrEnum

from miku.audit.chain import (
    ActorKind,
    AuditEventType,
    EmptyPayload,
    LoginFailureReason,
    OperatorLoginFailedPayload,
    append_event,
)
from miku.domain.operators import (
    OPERATOR_SESSION_ABSOLUTE_MS,
    OPERATOR_SESSION_IDLE_MS,
    ROLE_ADMIN,
    ROLE_APPROVER,
    ROLE_AUDITOR,
    credential_digest,
    generate_session_token,
    session_token_digest,
)
from miku.storage.database import StateStore
from miku.storage.errors import StoreError
from miku.storage.repositories import (
    SessionAuthentication,
    authenticate_operator_session,
    insert_operator_session_tx,
)

LOGIN_FAILURE_LIMIT: int = 5
LOGIN_WINDOW_SECONDS: float = 60.0


class AuthFailure(StrEnum):
    """Closed authentication failure codes; the API maps them to 401/429."""

    INVALID_CREDENTIAL = "invalid_credential"
    OPERATOR_DISABLED = "operator_disabled"
    RATE_LIMITED = "rate_limited"
    INVALID_SESSION = "invalid_session"
    STORE_ERROR = "store_error"


class AuthError(ValueError):
    """A closed authentication failure; never carries credentials or tokens."""

    def __init__(self, code: AuthFailure) -> None:
        self.code = code
        super().__init__(str(code))


class LoginRateLimiter:
    """Per-listener login failure limiter: 5 failures per rolling minute (spec 10.3).

    Process-local by design; the listener is a single loopback process object.
    """

    def __init__(
        self,
        *,
        limit: int = LOGIN_FAILURE_LIMIT,
        window: float = LOGIN_WINDOW_SECONDS,
        clock: object = time.monotonic,
    ) -> None:
        self._lock = threading.Lock()
        self._failures: deque[float] = deque()
        self._limit = limit
        self._window = window
        self._clock: object = clock
        self._episode_audited = False

    def _now(self) -> float:
        return float(self._clock())  # type: ignore[operator]

    def limited(self) -> bool:
        """True when the rolling window already holds ``limit`` failures."""
        with self._lock:
            horizon = self._now() - self._window
            while self._failures and self._failures[0] < horizon:
                self._failures.popleft()
            saturated = len(self._failures) >= self._limit
            if not saturated:
                self._episode_audited = False
            return saturated

    def claim_episode_audit(self) -> bool:
        """True exactly once per saturation episode.

        Rate-limited rejections are reachable without any credential. Auditing
        every one let an unauthenticated local caller append durable events
        and take the store write lock without bound; one marker per episode
        keeps the evidence and bounds the growth.
        """
        with self._lock:
            if self._episode_audited:
                return False
            self._episode_audited = True
            return True

    def record_failure(self) -> None:
        with self._lock:
            self._failures.append(self._now())

    def record_success(self) -> None:
        with self._lock:
            self._failures.clear()
            self._episode_audited = False


@dataclass(frozen=True)
class LoginOutcome:
    """A fresh session; the plaintext token exists only in this response."""

    session_token: str
    operator_id: str
    roles: int
    expires_at: int


def login(
    store: StateStore, *, credential: str, boot_id: str, limiter: LoginRateLimiter
) -> LoginOutcome:
    """Exchange one operator credential for a boot-bound session.

    Every outcome is audited in the same transaction as any state it writes:
    success inserts the session row; failure inserts no row. Rate limiting is
    enforced before the credential comparison and is itself audited, once per
    saturation episode.
    """
    from miku.storage.repositories import _store_error  # closed-error mapping, same package

    if limiter.limited():
        if not limiter.claim_episode_audit():
            raise AuthError(AuthFailure.RATE_LIMITED)
        try:
            with store.write_tx() as conn:
                append_event(
                    conn,
                    at=store.now_ms(),
                    boot_id=boot_id,
                    event_type=AuditEventType.OPERATOR_LOGIN_FAILED,
                    actor_kind=ActorKind.OPERATOR,
                    payload=OperatorLoginFailedPayload(reason=LoginFailureReason.RATE_LIMITED),
                )
        except BaseException as error:
            raise _store_error(error) from None
        raise AuthError(AuthFailure.RATE_LIMITED)
    try:
        digest = credential_digest(credential)
    except Exception:
        digest = None
    if digest is None:
        limiter.record_failure()
        _audit_login_failure(store, boot_id=boot_id, reason=LoginFailureReason.UNKNOWN_CREDENTIAL)
        raise AuthError(AuthFailure.INVALID_CREDENTIAL)
    from miku.storage.repositories import find_operator_by_credential

    operator = find_operator_by_credential(store, credential_hash=digest)
    if operator is None:
        limiter.record_failure()
        _audit_login_failure(store, boot_id=boot_id, reason=LoginFailureReason.UNKNOWN_CREDENTIAL)
        raise AuthError(AuthFailure.INVALID_CREDENTIAL)
    if operator.disabled_at is not None:
        limiter.record_failure()
        _audit_login_failure(store, boot_id=boot_id, reason=LoginFailureReason.OPERATOR_DISABLED)
        raise AuthError(AuthFailure.OPERATOR_DISABLED)
    token = generate_session_token()
    token_hash = session_token_digest(token)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            insert_operator_session_tx(
                conn,
                session_hash=token_hash,
                operator_id=operator.operator_id,
                boot_id=boot_id,
                created_at=now,
                expires_at=now + OPERATOR_SESSION_ABSOLUTE_MS,
            )
            append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.OPERATOR_LOGIN_SUCCEEDED,
                actor_kind=ActorKind.OPERATOR,
                payload=EmptyPayload(),
                actor_id=operator.operator_id,
            )
    except BaseException as error:
        if isinstance(error, (sqlite3.Error, StoreError)):
            raise AuthError(AuthFailure.STORE_ERROR) from None
        raise AuthError(AuthFailure.STORE_ERROR) from None
    limiter.record_success()
    return LoginOutcome(
        session_token=token,
        operator_id=operator.operator_id,
        roles=operator.roles,
        expires_at=now + OPERATOR_SESSION_ABSOLUTE_MS,
    )


def _audit_login_failure(store: StateStore, *, boot_id: str, reason: LoginFailureReason) -> None:
    """One audited login failure; an audit failure here denies nothing further —
    the login is already denied, and the gap surfaces in diagnostics (12.5)."""
    try:
        with store.write_tx() as conn:
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=boot_id,
                event_type=AuditEventType.OPERATOR_LOGIN_FAILED,
                actor_kind=ActorKind.OPERATOR,
                payload=OperatorLoginFailedPayload(reason=reason),
            )
    except StoreError:
        pass


def authenticate(store: StateStore, *, token: str, boot_id: str) -> SessionAuthentication:
    """Resolve a session token to its operator and roles, or fail closed."""
    try:
        token_hash = session_token_digest(token)
    except Exception:
        raise AuthError(AuthFailure.INVALID_SESSION) from None
    try:
        return authenticate_operator_session(
            store, session_hash=token_hash, boot_id=boot_id, idle_ms=OPERATOR_SESSION_IDLE_MS
        )
    except StoreError:
        raise AuthError(AuthFailure.INVALID_SESSION) from None


def require(roles: int, capability: str) -> bool:
    """Explicit role-to-capability mapping; no inheritance, ever (spec 10.4).

    ``admin`` does not imply ``approver``: deciding approvals requires the
    approver bit itself. Every authenticated operator can view metadata.
    """
    if capability == "view_metadata":
        return True
    if capability in ("read_content", "decide_approval", "annotate_attempt"):
        return bool(roles & ROLE_APPROVER)
    if capability == "revoke_permit":
        return bool(roles & (ROLE_APPROVER | ROLE_ADMIN))
    if capability in ("read_audit", "verify_audit"):
        return bool(roles & (ROLE_AUDITOR | ROLE_ADMIN))
    return False
