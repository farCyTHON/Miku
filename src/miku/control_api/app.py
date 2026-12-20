"""Operator control API: separate loopback listener, never the MCP surface (M4.3).

Security-sensitive (spec 10.6, I8/I11). This application shares nothing with the
MCP transport: no MCP middleware, no MCP credential acceptance, no cookies, no
CORS. It binds loopback only, validates Host/Origin exactly, caps request bodies
at 64 KiB and speaks JSON only. It never executes filesystem operations; the
only filesystem-capable component in Miku remains the workspace behind the
executor boundary, which this plane cannot reach.
"""

import contextlib
import json
import logging
import sqlite3
from collections.abc import MutableMapping
from typing import Any, Final

from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from miku.audit.chain import (
    ActorKind,
    AuditEventType,
    AuditVerifyFailedPayload,
    ChainVerificationError,
    ControlCapability,
    ControlReadPayload,
    ControlResource,
    EmptyPayload,
    OperatorAccessDeniedPayload,
    OperatorAnnotationReason,
    RejectReason,
    append_event,
    verify_chain,
)
from miku.authorization.permits import (
    ApprovalFailure,
    ApprovalService,
    ApprovalServiceError,
    SecretRegistry,
)
from miku.control_api.auth import (
    AuthError,
    AuthFailure,
    LoginRateLimiter,
    authenticate,
    login,
    require,
)
from miku.domain.operators import (
    OPERATOR_SESSION_IDLE_MS,  # noqa: F401  (documented constant)
    session_token_digest,
)
from miku.domain.permits import BootState
from miku.logging import LogEvent, log_event
from miku.storage.database import StateStore
from miku.storage.errors import StoreError, StoreFailure
from miku.storage.repositories import (
    SessionAuthentication,
    annotate_attempt_operator,
    get_approval_row,
    get_attempt_row,
    get_permit_row,
    list_approval_rows,
    list_audit_rows,
    list_permit_rows,
    revoke_operator_session,
)

MAX_BODY_BYTES: Final = 64 * 1024
CONTROL_PORT: Final = 8766
LOOPBACK: Final = "127.0.0.1"


def _error(status: int, code: str) -> JSONResponse:
    """Every control-plane error is a closed code; never exception text."""
    return JSONResponse({"error": code}, status_code=status)


def _store_failure(error: StoreError) -> JSONResponse:
    """A caller's malformed filter or cursor is a 400, never a false store outage."""
    if error.code is StoreFailure.INVALID_INPUT:
        return _error(400, "invalid_request")
    return _error(500, "store_unavailable")


class ControlContext:
    """The trusted composition the endpoints close over."""

    def __init__(
        self,
        store: StateStore,
        boot: BootState,
        registry: SecretRegistry,
        limiter: LoginRateLimiter,
        *,
        port: int,
    ) -> None:
        self.store = store
        self.boot = boot
        self.registry = registry
        self.limiter = limiter
        self.port = port
        self.service = ApprovalService(store, registry=registry)


def _audit(
    ctx: ControlContext,
    *,
    event_type: AuditEventType,
    payload: object,
    actor_id: str | None = None,
    approval_id: str | None = None,
    permit_id: str | None = None,
) -> None:
    """One standalone control-plane audit event in its own write transaction.

    Every failure surfaces as a closed ``StoreError`` — a busy or failing
    database must reach the endpoints' ``except StoreError`` handling, never
    escape as a raw driver exception.
    """
    try:
        with ctx.store.write_tx() as conn:
            append_event(
                conn,
                at=ctx.store.now_ms(),
                boot_id=ctx.boot.boot_id,
                event_type=event_type,
                actor_kind=ActorKind.OPERATOR,
                payload=payload,  # type: ignore[arg-type]
                actor_id=actor_id,
                approval_id=approval_id,
                permit_id=permit_id,
            )
    except StoreError:
        raise
    except Exception:
        raise StoreError(StoreFailure.AUDIT_UNAVAILABLE) from None


def _deny(
    ctx: ControlContext, *, actor_id: str | None, capability: ControlCapability
) -> JSONResponse:
    """A wrong-role attempt is audited as access-denied, then refused with 403."""
    with contextlib.suppress(StoreError):
        _audit(
            ctx,
            event_type=AuditEventType.OPERATOR_ACCESS_DENIED,
            payload=OperatorAccessDeniedPayload(capability=capability),
            actor_id=actor_id,
        )
    return _error(403, "forbidden")


def _read_audit(
    ctx: ControlContext, *, resource: ControlResource, count: int, actor_id: str
) -> None:
    """Successful-read summary auditing (ADR-044)."""
    _audit(
        ctx,
        event_type=AuditEventType.CONTROL_READ,
        payload=ControlReadPayload(resource=resource, result_count=count),
        actor_id=actor_id,
    )


async def _auth(request: Request) -> tuple[SessionAuthentication | None, JSONResponse | None]:
    """Bearer-session authentication: exactly one well-formed header, never MCP.

    The MCP bearer token fails here like any other wrong token because only
    operator session digests exist in this store; the surfaces share nothing.
    """
    ctx: ControlContext = request.app.state.ctx
    headers = request.headers.getlist("authorization")
    if len(headers) != 1:
        return None, _error(401, "unauthenticated")
    value = headers[0]
    if not value.startswith("Bearer ") or value.count("Bearer") != 1:
        return None, _error(401, "unauthenticated")
    token = value.removeprefix("Bearer ").strip()
    if not token:
        return None, _error(401, "unauthenticated")
    try:
        return authenticate(ctx.store, token=token, boot_id=ctx.boot.boot_id), None
    except AuthError:
        return None, _error(401, "unauthenticated")
    except StoreError:
        return None, _error(500, "store_unavailable")


async def _json_body(request: Request) -> tuple[dict[str, object] | None, JSONResponse | None]:
    """Strict JSON object bodies, 64 KiB cap, JSON content type only.

    The cap is enforced while streaming: chunks are accumulated incrementally
    and the read aborts the moment the limit is exceeded, so a chunked request
    can never buffer an unbounded body before rejection (F4). ``request.body()``
    is deliberately never called — it would consume the stream without a limit.
    """
    content_type = request.headers.get("content-type", "")
    if not content_type.startswith("application/json"):
        return None, _error(415, "json_required")
    length = request.headers.get("content-length")
    if length is not None and length.isdigit() and int(length) > MAX_BODY_BYTES:
        return None, _error(413, "body_too_large")
    parts: list[bytes] = []
    received = 0
    try:
        async for chunk in request.stream():
            received += len(chunk)
            if received > MAX_BODY_BYTES:
                return None, _error(413, "body_too_large")
            parts.append(chunk)
    except ClientDisconnect:
        return None, _error(400, "invalid_json")
    body = b"".join(parts)
    try:
        parsed = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None, _error(400, "invalid_json")
    if type(parsed) is not dict:
        return None, _error(400, "invalid_json")
    return parsed, None


async def post_session(request: Request) -> Response:
    """POST /control/v1/session: credential exchange, rate limited and audited."""
    ctx: ControlContext = request.app.state.ctx
    body, error = await _json_body(request)
    if error is not None:
        return error
    assert body is not None
    credential = body.get("credential")
    if type(credential) is not str:
        return _error(400, "invalid_request")
    try:
        outcome = login(
            ctx.store, credential=credential, boot_id=ctx.boot.boot_id, limiter=ctx.limiter
        )
    except AuthError as auth_error:
        if auth_error.code is AuthFailure.RATE_LIMITED:
            return _error(429, "rate_limited")
        return _error(401, "unauthenticated")
    except StoreError:
        return _error(500, "store_unavailable")
    return JSONResponse(
        {
            "session_token": outcome.session_token,
            "operator_id": outcome.operator_id,
            "roles": outcome.roles,
            "expires_at": outcome.expires_at,
        }
    )


async def delete_session(request: Request) -> Response:
    """DELETE /control/v1/session: logout revokes the exact session presented."""
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    token = request.headers.getlist("authorization")[0].removeprefix("Bearer ").strip()
    try:
        revoke_operator_session(
            ctx.store, session_hash=session_token_digest(token), boot_id=ctx.boot.boot_id
        )
    except StoreError:
        return _error(500, "store_unavailable")
    return Response(status_code=204)


async def get_status(request: Request) -> Response:
    """GET /control/v1/status: viewer-level boot and store summary."""
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    try:
        with ctx.store.read_tx() as conn:
            verification = verify_chain(conn)
    except (ChainVerificationError, StoreError, sqlite3.Error):
        health = "audit_invalid"
        head = None
    else:
        health = "ok"
        head = verification.head_hash
    try:
        _read_audit(ctx, resource=ControlResource.STATUS, count=1, actor_id=session.operator_id)
    except StoreError:
        return _error(500, "store_unavailable")
    return JSONResponse(
        {
            "boot_id": ctx.boot.boot_id,
            "gateway_id": ctx.boot.gateway_id,
            "policy_revision": ctx.boot.policy_revision,
            "tool_set_fingerprint": ctx.boot.tool_set_fingerprint,
            "workspace_instance": ctx.boot.workspace_instance,
            "store_health": health,
            "audit_head_hash": head,
        }
    )


def _approval_metadata(row: dict[str, object]) -> dict[str, object]:
    """Serialisable approval metadata; never content, never secrets."""
    return {
        key: (value if not isinstance(value, bytes) else value.decode("utf-8", errors="strict"))
        for key, value in row.items()
    }


async def get_approvals(request: Request) -> Response:
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    state = request.query_params.get("state")
    after = request.query_params.get("after")
    try:
        rows = list_approval_rows(ctx.store, state=state, after=after, limit=200)
        _read_audit(
            ctx, resource=ControlResource.APPROVALS, count=len(rows), actor_id=session.operator_id
        )
    except StoreError as store_error:
        return _store_failure(store_error)
    return JSONResponse({"approvals": [_approval_metadata(row) for row in rows]})


async def get_approval(request: Request) -> Response:
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    approval_id = request.path_params["id"]
    try:
        row = get_approval_row(ctx.store, approval_id=approval_id)
    except StoreError:
        return _error(404, "not_found")
    if row is None:
        return _error(404, "not_found")
    try:
        _read_audit(ctx, resource=ControlResource.APPROVAL, count=1, actor_id=session.operator_id)
    except StoreError:
        return _error(500, "store_unavailable")
    return JSONResponse({"approval": _approval_metadata(row)})


async def get_approval_content(request: Request) -> Response:
    """Approver-only: the exact bytes under review, digest-verified at read time."""
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    if not require(session.roles, "read_content"):
        return _deny(ctx, actor_id=session.operator_id, capability=ControlCapability.READ_CONTENT)
    approval_id = request.path_params["id"]
    try:
        # The retrieval record commits before any byte is returned; it is the
        # evidence the approve transition requires (ADR-058).
        content, digest = ctx.service.retrieve_content_for_review(
            approval_id, operator_id=session.operator_id, boot=ctx.boot
        )
    except ApprovalServiceError as service_error:
        if service_error.code is ApprovalFailure.NOT_FOUND:
            return _error(404, "not_found")
        return _error(500, "store_unavailable")
    except StoreError as store_error:
        # A malformed identifier names no approval; anything else is an outage.
        if store_error.code is StoreFailure.INVALID_INPUT:
            return _error(404, "not_found")
        return _error(500, "store_unavailable")
    try:
        text = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return _error(500, "store_unavailable")
    return JSONResponse({"content": text, "content_sha256": digest})


def _decision_error(code: ApprovalFailure) -> JSONResponse:
    if code is ApprovalFailure.NOT_FOUND:
        return _error(404, "not_found")
    if code is ApprovalFailure.ECHO_MISMATCH:
        return _error(409, "echo_mismatch")
    if code is ApprovalFailure.CONTENT_NOT_RETRIEVED:
        return _error(409, "content_not_retrieved")
    if code is ApprovalFailure.NOT_PENDING:
        return _error(409, "not_pending")
    if code is ApprovalFailure.EXPIRED:
        return _error(409, "approval_expired")
    if code is ApprovalFailure.CANCELLED:
        return _error(409, "approval_cancelled")
    return _error(500, "store_unavailable")


async def post_approve(request: Request) -> Response:
    """A2: both echoes must match and this operator must have retrieved the
    content; either miss changes nothing and returns 409."""
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    if not require(session.roles, "decide_approval"):
        return _deny(
            ctx, actor_id=session.operator_id, capability=ControlCapability.DECIDE_APPROVAL
        )
    body, body_error = await _json_body(request)
    if body_error is not None:
        return body_error
    assert body is not None
    echo_intent = body.get("intent_hash")
    echo_content = body.get("content_sha256")
    if type(echo_intent) is not str or type(echo_content) is not str:
        return _error(400, "invalid_request")
    approval_id = request.path_params["id"]
    try:
        permit_id = ctx.service.approve(
            approval_id,
            operator_id=session.operator_id,
            boot=ctx.boot,
            echo_intent_hash=echo_intent,
            echo_content_sha256=echo_content,
        )
    except ApprovalServiceError as service_error:
        if service_error.code in (
            ApprovalFailure.ECHO_MISMATCH,
            ApprovalFailure.CONTENT_NOT_RETRIEVED,
        ):
            with contextlib.suppress(StoreError):
                _deny(
                    ctx, actor_id=session.operator_id, capability=ControlCapability.DECIDE_APPROVAL
                )
        return _decision_error(service_error.code)
    except StoreError:
        return _error(500, "store_unavailable")
    return JSONResponse({"permit_id": permit_id})


async def post_reject(request: Request) -> Response:
    """A3 (ADR-043): stricter interpretation — both echoes plus closed reason."""
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    if not require(session.roles, "decide_approval"):
        return _deny(
            ctx, actor_id=session.operator_id, capability=ControlCapability.DECIDE_APPROVAL
        )
    body, body_error = await _json_body(request)
    if body_error is not None:
        return body_error
    assert body is not None
    echo_intent = body.get("intent_hash")
    echo_content = body.get("content_sha256")
    reason_text = body.get("reason_code")
    if (
        type(echo_intent) is not str
        or type(echo_content) is not str
        or type(reason_text) is not str
    ):
        return _error(400, "invalid_request")
    try:
        reason = RejectReason(reason_text)
    except ValueError:
        return _error(400, "invalid_reason_code")
    try:
        ctx.service.reject(
            request.path_params["id"],
            operator_id=session.operator_id,
            boot=ctx.boot,
            echo_intent_hash=echo_intent,
            echo_content_sha256=echo_content,
            reason=reason,
        )
    except ApprovalServiceError as service_error:
        return _decision_error(service_error.code)
    except StoreError:
        return _error(500, "store_unavailable")
    return JSONResponse({"rejected": True})


async def post_annotate_attempt(request: Request) -> Response:
    """D5: approver-only audit-only annotation of an INDETERMINATE attempt.

    The annotation is one ``attempt_annotated`` event with actor OPERATOR; no
    attempt, permit or filesystem state ever changes. ``reason_code`` is the
    whole body: the attempt identity is already bound by the path, and the
    operator vocabulary is closed — anything else is rejected before any store
    access. Repeated annotations are additive evidence, never a state change.
    """
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    if not require(session.roles, "annotate_attempt"):
        return _deny(
            ctx, actor_id=session.operator_id, capability=ControlCapability.ANNOTATE_ATTEMPT
        )
    body, body_error = await _json_body(request)
    if body_error is not None:
        return body_error
    assert body is not None
    reason_text = body.get("reason_code")
    if type(reason_text) is not str:
        return _error(400, "invalid_request")
    try:
        reason = OperatorAnnotationReason(reason_text)
    except ValueError:
        return _error(400, "invalid_reason_code")
    try:
        row = get_attempt_row(ctx.store, attempt_id=request.path_params["id"])
    except StoreError:
        row = None
    if row is None:
        return _error(404, "not_found")
    if row["outcome"] != "INDETERMINATE":
        return _error(409, "not_indeterminate")
    try:
        annotate_attempt_operator(
            ctx.store,
            attempt_id=request.path_params["id"],
            operator_id=session.operator_id,
            boot_id=ctx.boot.boot_id,
            reason=reason,
        )
    except StoreError:
        return _error(500, "store_unavailable")
    return JSONResponse({"annotated": True})


async def get_permits(request: Request) -> Response:
    """Permit metadata only: secrets and secret hashes are never even selected."""
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    state = request.query_params.get("state")
    try:
        rows = list_permit_rows(ctx.store, state=state, limit=200)
        _read_audit(
            ctx, resource=ControlResource.PERMITS, count=len(rows), actor_id=session.operator_id
        )
    except StoreError as store_error:
        return _store_failure(store_error)
    return JSONResponse({"permits": [{key: value for key, value in row.items()} for row in rows]})


async def post_revoke_permit(request: Request) -> Response:
    """P3: revoke an ISSUED permit; approver or admin, never redemption paths."""
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    if not require(session.roles, "revoke_permit"):
        return _deny(ctx, actor_id=session.operator_id, capability=ControlCapability.REVOKE_PERMIT)
    permit_id = request.path_params["id"]
    try:
        row = get_permit_row(ctx.store, permit_id=permit_id)
    except StoreError:
        row = None
    if row is None:
        return _error(404, "not_found")
    if row["state"] != "ISSUED":
        return _error(409, "not_issued")
    try:
        ctx.service.revoke_issued_permit(
            permit_id, operator_id=session.operator_id, boot_id=ctx.boot.boot_id
        )
    except StoreError:
        return _error(500, "store_unavailable")
    return JSONResponse({"revoked": True})


async def get_audit(request: Request) -> Response:
    """Auditor: redacted events after a sequence cursor, capped at 500."""
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    if not require(session.roles, "read_audit"):
        return _deny(ctx, actor_id=session.operator_id, capability=ControlCapability.READ_AUDIT)
    try:
        after_seq = int(request.query_params.get("after_seq", "0"))
        limit = int(request.query_params.get("limit", "500"))
    except ValueError:
        return _error(400, "invalid_request")
    if not 1 <= limit <= 500 or after_seq < 0:
        return _error(400, "invalid_request")
    try:
        rows = list_audit_rows(ctx.store, after_seq=after_seq, limit=limit)
        _read_audit(
            ctx, resource=ControlResource.AUDIT, count=len(rows), actor_id=session.operator_id
        )
    except StoreError:
        return _error(500, "store_unavailable")
    return JSONResponse({"events": rows})


async def get_audit_verify(request: Request) -> Response:
    """Auditor: full-chain verification with the head sequence and digest."""
    ctx: ControlContext = request.app.state.ctx
    session, error = await _auth(request)
    if error is not None:
        return error
    assert session is not None
    if not require(session.roles, "verify_audit"):
        return _deny(ctx, actor_id=session.operator_id, capability=ControlCapability.VERIFY_AUDIT)
    try:
        with ctx.store.read_tx() as conn:
            verification = verify_chain(conn)
    except ChainVerificationError as failure:
        with contextlib.suppress(StoreError):
            _audit(
                ctx,
                event_type=AuditEventType.AUDIT_VERIFY_FAILED,
                payload=AuditVerifyFailedPayload(seq=failure.seq, reason=failure.reason),
                actor_id=session.operator_id,
            )
        return JSONResponse(
            {"valid": False, "failing_seq": failure.seq, "reason": str(failure.reason)}
        )
    except (StoreError, sqlite3.Error):
        return _error(500, "store_unavailable")
    try:
        _audit(
            ctx,
            event_type=AuditEventType.AUDIT_VERIFIED,
            payload=EmptyPayload(),
            actor_id=session.operator_id,
        )
    except StoreError:
        return _error(500, "store_unavailable")
    return JSONResponse(
        {"valid": True, "events": verification.events, "head_hash": verification.head_hash}
    )


class HostOriginGuard:
    """Pure ASGI middleware: exact loopback Host, absent-or-exact Origin, no CORS.

    Host must be exactly ``127.0.0.1:<port>``; Origin may be absent or exactly
    ``http://127.0.0.1:<port>``. Everything else is refused before routing.
    """

    def __init__(self, app: ASGIApp, *, port: int) -> None:
        self._app = app
        self._expected_host = f"{LOOPBACK}:{port}"
        self._expected_origin = f"http://{LOOPBACK}:{port}"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        headers = {
            key.decode("latin-1").lower(): value.decode("latin-1")
            for key, value in scope["headers"]
        }
        host = headers.get("host", "")
        origin = headers.get("origin")
        failure: JSONResponse | None = None
        if host != self._expected_host:
            failure = _error(421, "invalid_host")
        elif origin is not None and origin != self._expected_origin:
            failure = _error(403, "invalid_origin")
        if failure is not None:
            await failure(scope, receive, send)
            return
        await self._app(scope, receive, send)


class ClosedFailureBoundary:
    """Pure ASGI middleware: no unexpected failure leaves the control plane raw.

    Endpoints map every anticipated failure to a closed code. This boundary is
    the backstop for the unanticipated one: the client receives the closed
    ``internal_error`` (through ``_unhandled`` when no response has started),
    the exception is consumed here so the server's own logger never formats a
    traceback or exception text, and the only diagnostic is one allowlisted
    Miku log event carrying no detail.
    """

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        started = False

        async def tracked(message: MutableMapping[str, Any]) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self._app(scope, receive, tracked)
        except Exception:
            log_event(LogEvent.CONTROL_REQUEST_FAILED, level=logging.ERROR)
            if not started:
                await _error(500, "internal_error")(scope, receive, send)


async def _unhandled(request: Request, exc: Exception) -> Response:
    """Starlette's last-resort handler: the closed code instead of plain text."""
    return _error(500, "internal_error")


def create_control_app(
    store: StateStore,
    boot: BootState,
    registry: SecretRegistry | None = None,
    limiter: LoginRateLimiter | None = None,
    *,
    port: int = CONTROL_PORT,
) -> Starlette:
    """Build the operator control application for one verified boot composition.

    ``port`` exists only so tests can bind an ephemeral loopback port while the
    Host/Origin rules stay exact; production wiring uses the default 8766.
    """
    ctx = ControlContext(
        store,
        boot,
        registry if registry is not None else SecretRegistry(),
        limiter if limiter is not None else LoginRateLimiter(),
        port=port,
    )
    routes = [
        Route("/control/v1/session", post_session, methods=["POST"]),
        Route("/control/v1/session", delete_session, methods=["DELETE"]),
        Route("/control/v1/status", get_status, methods=["GET"]),
        Route("/control/v1/approvals", get_approvals, methods=["GET"]),
        Route("/control/v1/approvals/{id}", get_approval, methods=["GET"]),
        Route("/control/v1/approvals/{id}/content", get_approval_content, methods=["GET"]),
        Route("/control/v1/approvals/{id}/approve", post_approve, methods=["POST"]),
        Route("/control/v1/approvals/{id}/reject", post_reject, methods=["POST"]),
        Route("/control/v1/attempts/{id}/annotate", post_annotate_attempt, methods=["POST"]),
        Route("/control/v1/permits", get_permits, methods=["GET"]),
        Route("/control/v1/permits/{id}/revoke", post_revoke_permit, methods=["POST"]),
        Route("/control/v1/audit", get_audit, methods=["GET"]),
        Route("/control/v1/audit/verify", get_audit_verify, methods=["GET"]),
    ]
    application = Starlette(routes=routes, exception_handlers={Exception: _unhandled})
    application.state.ctx = ctx
    application.state.port = port
    return application


def control_asgi_app(application: Starlette) -> HostOriginGuard:
    """The servable ASGI composition: the app behind its exact Host/Origin guard."""
    return HostOriginGuard(ClosedFailureBoundary(application), port=int(application.state.port))


def validate_loopback_binding(host: str) -> str:
    """The control listener binds loopback only; anything else is rejected."""
    if host != LOOPBACK:
        raise ValueError("control_listener_must_bind_loopback")
    return host
