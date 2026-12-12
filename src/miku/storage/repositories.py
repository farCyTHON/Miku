"""Typed storage operations: one function per legal transition, explicit transactions.

Security-sensitive (M4.1, spec 7.4/7.5/8.4). Every security-relevant state change
commits atomically with its audit event: any failure — state, audit, hashing or
constraint — rolls the whole transaction back. There is no generic state setter.
Raw sqlite errors never escape: public failures are closed ``StoreError`` codes.
"""

import sqlite3
from dataclasses import dataclass
from typing import Literal

from pydantic import TypeAdapter, ValidationError

from miku.audit.chain import (
    ActorKind,
    ApprovalCancelledPayload,
    AuditEventType,
    AuditPayload,
    BootStartedPayload,
    CommitIssuedPayload,
    EmptyPayload,
    ExecutionCommittedPayload,
    ExecutionFailedPayload,
    ExecutionIndeterminatePayload,
    PermitReservedPayload,
    PermitRevokedPayload,
    PermitUnavailablePayload,
    ToolFingerprintMismatchPayload,
    ToolFingerprintsVerifiedPayload,
    WorkspaceInstanceMismatchPayload,
    WorkspaceInstanceRegisteredPayload,
    WorkspaceMismatchReason,
    append_event,
)
from miku.domain import canonical
from miku.domain.permits import (
    Admission,
    AttemptError,
    AttemptOutcome,
    AttemptPhase,
    CancelReason,
    OutcomeSource,
    PermitDomainError,
    PermitState,
    PermitUnavailableReason,
    RevokeReason,
    Uuid4Text,
    admission_for,
    check_attempt_outcome,
)
from miku.storage.database import StateStore
from miku.storage.errors import StoreError, StoreFailure

_UUID = TypeAdapter(Uuid4Text)


def _uuid(value: str) -> str:
    try:
        return str(_UUID.validate_python(value))
    except ValidationError:
        raise StoreError(StoreFailure.INVALID_INPUT) from None


def _store_error(error: BaseException) -> StoreError:
    """Map internal failures to closed codes; never leak sqlite or native text."""
    if isinstance(error, StoreError):
        return error
    if isinstance(error, sqlite3.Error):
        text = str(error)
        if "audit" in text:
            return StoreError(StoreFailure.AUDIT_UNAVAILABLE)
        if "illegal" in text or "immutable" in text or "inconsistent" in text:
            return StoreError(StoreFailure.ILLEGAL_TRANSITION)
        if "locked" in text or "busy" in text:
            return StoreError(StoreFailure.STORE_UNAVAILABLE)
        return StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
    # Hashing/canonical failures must roll back the transition; audit is unavailable.
    return StoreError(StoreFailure.AUDIT_UNAVAILABLE)


@dataclass(frozen=True)
class BootRecord:
    """Caller-supplied boot identity. Computing trusted values is M4.2's job."""

    boot_id: str
    started_at: int
    gateway_id: str
    workspace_id: str
    workspace_instance_id: str
    policy_revision: str
    tool_set_fingerprint: str
    miku_version: str
    mcp_version: str


@dataclass(frozen=True)
class AdmissionDecision:
    """The storage-verified admission outcome for one (session, intent) pair."""

    decision: Admission
    approval_id: str | None
    permit_id: str | None


def register_boot(store: StateStore, record: BootRecord) -> None:
    """Insert one boot row and its audit event in a single transaction.

    This is the storage primitive only; deriving the trusted identity values and
    the restart reconciliation of prior boots belong to M4.2 and M4.5.
    """
    boot_id = _uuid(record.boot_id)
    try:
        with store.write_tx() as conn:
            conn.execute(
                "INSERT INTO boots (boot_id, started_at, ended_at, gateway_id, workspace_id,"
                " workspace_instance_id, policy_revision, tool_set_fingerprint,"
                " miku_version, mcp_version) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)",
                (
                    boot_id,
                    record.started_at,
                    record.gateway_id,
                    record.workspace_id,
                    record.workspace_instance_id,
                    record.policy_revision,
                    record.tool_set_fingerprint,
                    record.miku_version,
                    record.mcp_version,
                ),
            )
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=boot_id,
                event_type=AuditEventType.BOOT_STARTED,
                actor_kind=ActorKind.SYSTEM,
                payload=BootStartedPayload(
                    gateway_id=record.gateway_id,
                    workspace_id=record.workspace_id,
                    workspace_instance_id=record.workspace_instance_id,
                    policy_revision=record.policy_revision,
                    tool_set_fingerprint=record.tool_set_fingerprint,
                ),
            )
    except BaseException as error:
        raise _store_error(error) from None


def _approval_terminal_tx(
    store: StateStore,
    approval_id: str,
    *,
    target: Literal["EXPIRED", "CANCELLED"],
    reason: CancelReason | None,
    audit_type: AuditEventType,
    payload: AuditPayload,
) -> None:
    """A4/A5: conditional terminal transition + content deletion + audit, atomically."""
    approval_id = _uuid(approval_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            if target == "EXPIRED":
                cursor = conn.execute(
                    "UPDATE approval_requests SET state = 'EXPIRED'"
                    " WHERE approval_id = ? AND state = 'PENDING_APPROVAL' AND expires_at <= ?",
                    (approval_id, now),
                )
            else:
                cursor = conn.execute(
                    "UPDATE approval_requests SET state = 'CANCELLED', reason_code = ?"
                    " WHERE approval_id = ? AND state = 'PENDING_APPROVAL'",
                    (str(reason) if reason is not None else None, approval_id),
                )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            conn.execute("DELETE FROM pending_contents WHERE approval_id = ?", (approval_id,))
            append_event(
                conn,
                at=now,
                boot_id=_current_boot(conn, approval_id=approval_id),
                event_type=audit_type,
                actor_kind=ActorKind.SYSTEM,
                payload=payload,
                approval_id=approval_id,
            )
    except BaseException as error:
        raise _store_error(error) from None


def expire_approval(store: StateStore, approval_id: str) -> None:
    """A4: lazily expire one pending approval whose deadline has passed."""
    _approval_terminal_tx(
        store,
        approval_id,
        target="EXPIRED",
        reason=None,
        audit_type=AuditEventType.APPROVAL_EXPIRED,
        payload=EmptyPayload(),
    )


def cancel_approval(store: StateStore, approval_id: str, reason: CancelReason) -> None:
    """A5: system cancellation of one pending approval with a closed reason."""
    if type(reason) is not CancelReason:
        raise StoreError(StoreFailure.INVALID_INPUT)
    _approval_terminal_tx(
        store,
        approval_id,
        target="CANCELLED",
        reason=reason,
        audit_type=AuditEventType.APPROVAL_CANCELLED,
        payload=ApprovalCancelledPayload(reason=reason),
    )


def _current_boot(conn: sqlite3.Connection, *, approval_id: str | None = None) -> str:
    """The boot a row belongs to, read inside the transaction for audit linkage."""
    if approval_id is not None:
        row = conn.execute(
            "SELECT boot_id FROM approval_requests WHERE approval_id = ?", (approval_id,)
        ).fetchone()
        if row is not None:
            return str(row[0])
    row = conn.execute("SELECT boot_id FROM boots ORDER BY started_at DESC LIMIT 1").fetchone()
    if row is None:
        raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
    return str(row[0])


def reserve_permit(
    store: StateStore,
    *,
    permit_id: str,
    intent_hash: str,
    secret_hash: str,
    boot_id: str,
    attempt_id: str,
    request_id: str,
    parent_path: str,
    target_name: str,
    staging_name: str,
    unavailable_reason: PermitUnavailableReason = PermitUnavailableReason.NO_ACTIVE_PERMIT,
) -> None:
    """P1: conditional ISSUED→REDEEMING reservation, attempt row and audit, atomically.

    The conditional update must affect exactly one row. On a miss nothing mutates
    except the ``permit_unavailable`` audit event, which is itself durable evidence
    of the refused redemption. Secret verification against the in-memory registry
    happens in the M4.4 service above this storage primitive.
    """
    permit_id, boot_id, attempt_id, request_id = (
        _uuid(permit_id),
        _uuid(boot_id),
        _uuid(attempt_id),
        _uuid(request_id),
    )
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            cursor = conn.execute(
                "UPDATE permits SET state = 'REDEEMING', state_changed_at = ?"
                " WHERE permit_id = ? AND state = 'ISSUED' AND boot_id = ?"
                " AND expires_at > ? AND secret_hash = ? AND intent_hash = ?",
                (now, permit_id, boot_id, now, secret_hash, intent_hash),
            )
            if cursor.rowcount != 1:
                # No state mutated: the refusal itself is the outcome, and its audit
                # event commits as durable evidence (spec 7.5). This is not an audit
                # record for a rolled-back transition — no transition was attempted.
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.PERMIT_UNAVAILABLE,
                    actor_kind=ActorKind.EXECUTOR,
                    payload=PermitUnavailablePayload(reason=unavailable_reason),
                    permit_id=permit_id,
                    request_id=request_id,
                )
                conn.execute("COMMIT")
                conn.close()
                raise StoreError(StoreFailure.PERMIT_UNAVAILABLE)
            audit_seq = append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.PERMIT_RESERVED,
                actor_kind=ActorKind.EXECUTOR,
                payload=PermitReservedPayload(attempt_id=attempt_id),
                permit_id=permit_id,
                request_id=request_id,
            )
            conn.execute(
                "INSERT INTO permit_transitions"
                " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason, audit_seq)"
                " VALUES (?, 'ISSUED', 'REDEEMING', ?, 'executor', NULL, NULL, ?)",
                (permit_id, now, audit_seq),
            )
            conn.execute(
                "INSERT INTO execution_attempts"
                " (attempt_id, permit_id, request_id, phase, parent_path, target_name,"
                " staging_name, staging_file_id, outcome, outcome_source, error_code,"
                " started_at, updated_at) VALUES (?, ?, ?, 'RESERVED', ?, ?, ?, NULL,"
                " NULL, NULL, NULL, ?, ?)",
                (
                    attempt_id,
                    permit_id,
                    request_id,
                    parent_path,
                    target_name,
                    staging_name,
                    now,
                    now,
                ),
            )
    except BaseException as error:
        raise _store_error(error) from None


def commit_gate(
    store: StateStore,
    *,
    attempt_id: str,
    permit_id: str,
    staging_file_id: str,
    boot_id: str,
) -> None:
    """P5: attempt RESERVED→COMMIT_ISSUED at the commit gate, with audit, atomically.

    Refusal mutates nothing: the caller discards the staging file and finalizes
    the attempt as FAILED through ``finalize_attempt``.
    """
    attempt_id, permit_id, boot_id = _uuid(attempt_id), _uuid(permit_id), _uuid(boot_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT p.state FROM permits p"
                " JOIN execution_attempts a ON a.permit_id = p.permit_id"
                " WHERE a.attempt_id = ? AND p.permit_id = ? AND p.boot_id = ?",
                (attempt_id, permit_id, boot_id),
            ).fetchone()
            if row is None or row[0] != "REDEEMING":
                raise StoreError(StoreFailure.COMMIT_GATE_REFUSED)
            cursor = conn.execute(
                "UPDATE execution_attempts SET phase = 'COMMIT_ISSUED', staging_file_id = ?,"
                " updated_at = ? WHERE attempt_id = ? AND phase = 'RESERVED'",
                (staging_file_id, now, attempt_id),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.COMMIT_GATE_REFUSED)
            append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.COMMIT_ISSUED,
                actor_kind=ActorKind.EXECUTOR,
                payload=CommitIssuedPayload(attempt_id=attempt_id),
                permit_id=permit_id,
            )
    except BaseException as error:
        raise _store_error(error) from None


def finalize_attempt(
    store: StateStore,
    *,
    attempt_id: str,
    permit_id: str,
    outcome: AttemptOutcome,
    outcome_source: OutcomeSource,
    error_code: AttemptError | None,
    boot_id: str,
) -> None:
    """P6/P7/P8: attempt → DONE and permit → its terminal outcome, with audit.

    The legal outcome for the attempt's current phase is decided by the domain
    rule ``check_attempt_outcome``: a RESERVED attempt can only end FAILED, and
    INDETERMINATE is terminal forever. Exactly one row must change per update.
    """
    attempt_id, permit_id, boot_id = _uuid(attempt_id), _uuid(permit_id), _uuid(boot_id)
    if type(outcome) is not AttemptOutcome or type(outcome_source) is not OutcomeSource:
        raise StoreError(StoreFailure.INVALID_INPUT)
    if error_code is not None and type(error_code) is not AttemptError:
        raise StoreError(StoreFailure.INVALID_INPUT)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT a.phase, p.state, p.permit_id FROM execution_attempts a"
                " JOIN permits p ON p.permit_id = a.permit_id"
                " WHERE a.attempt_id = ? AND p.permit_id = ? AND p.boot_id = ?",
                (attempt_id, permit_id, boot_id),
            ).fetchone()
            if row is None or row[1] != "REDEEMING":
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            try:
                permit_terminal = check_attempt_outcome(AttemptPhase(row[0]), outcome)
            except PermitDomainError:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION) from None
            cursor = conn.execute(
                "UPDATE execution_attempts SET phase = 'DONE', outcome = ?, outcome_source = ?,"
                " error_code = ?, updated_at = ? WHERE attempt_id = ? AND phase = ?",
                (
                    str(outcome),
                    str(outcome_source),
                    str(error_code) if error_code is not None else None,
                    now,
                    attempt_id,
                    row[0],
                ),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            cursor = conn.execute(
                "UPDATE permits SET state = ?, state_changed_at = ?, terminal_reason = ?"
                " WHERE permit_id = ? AND state = 'REDEEMING'",
                (str(permit_terminal), now, str(error_code) if error_code else None, permit_id),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            event_type = {
                AttemptOutcome.COMMITTED: AuditEventType.EXECUTION_COMMITTED,
                AttemptOutcome.FAILED: AuditEventType.EXECUTION_FAILED,
                AttemptOutcome.INDETERMINATE: AuditEventType.EXECUTION_INDETERMINATE,
            }[outcome]
            payload: AuditPayload
            if outcome is AttemptOutcome.COMMITTED:
                payload = ExecutionCommittedPayload(
                    attempt_id=attempt_id, outcome_source=outcome_source
                )
            elif outcome is AttemptOutcome.FAILED:
                if error_code is None:
                    raise StoreError(StoreFailure.INVALID_INPUT)
                payload = ExecutionFailedPayload(
                    attempt_id=attempt_id, outcome_source=outcome_source, error_code=error_code
                )
            else:
                payload = ExecutionIndeterminatePayload(
                    attempt_id=attempt_id, outcome_source=outcome_source
                )
            audit_seq = append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=event_type,
                actor_kind=(
                    ActorKind.RECOVERY
                    if outcome_source is OutcomeSource.RECOVERY
                    else ActorKind.EXECUTOR
                ),
                payload=payload,
                permit_id=permit_id,
            )
            conn.execute(
                "INSERT INTO permit_transitions"
                " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason, audit_seq)"
                " VALUES (?, 'REDEEMING', ?, ?, ?, NULL, ?, ?)",
                (
                    permit_id,
                    str(permit_terminal),
                    now,
                    "recovery" if outcome_source is OutcomeSource.RECOVERY else "executor",
                    str(error_code) if error_code else None,
                    audit_seq,
                ),
            )
    except BaseException as error:
        raise _store_error(error) from None


def expire_permit(store: StateStore, *, permit_id: str, boot_id: str) -> None:
    """P2: lazy expiry of one ISSUED permit whose deadline has passed."""
    permit_id, boot_id = _uuid(permit_id), _uuid(boot_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            cursor = conn.execute(
                "UPDATE permits SET state = 'EXPIRED', state_changed_at = ?"
                " WHERE permit_id = ? AND state = 'ISSUED' AND expires_at <= ?",
                (now, permit_id, now),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            audit_seq = append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.PERMIT_EXPIRED,
                actor_kind=ActorKind.SYSTEM,
                payload=EmptyPayload(),
                permit_id=permit_id,
            )
            conn.execute(
                "INSERT INTO permit_transitions"
                " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason, audit_seq)"
                " VALUES (?, 'ISSUED', 'EXPIRED', ?, 'system', NULL, NULL, ?)",
                (permit_id, now, audit_seq),
            )
    except BaseException as error:
        raise _store_error(error) from None


def revoke_permit(
    store: StateStore,
    *,
    permit_id: str,
    reason: RevokeReason,
    boot_id: str,
    actor_kind: ActorKind = ActorKind.OPERATOR,
    actor_id: str | None = None,
) -> None:
    """P3/P4: revoke an ISSUED permit, or a REDEEMING one before its commit gate.

    ``REDEEMING`` revocation requires the attempt to be RESERVED; the attempt ends
    DONE/FAILED with error ``revoked`` in the same transaction. Past the commit
    gate the refusal is audited as ``revoke_too_late`` and nothing else changes.
    """
    permit_id, boot_id = _uuid(permit_id), _uuid(boot_id)
    if type(reason) is not RevokeReason or type(actor_kind) is not ActorKind:
        raise StoreError(StoreFailure.INVALID_INPUT)
    if actor_kind not in (ActorKind.OPERATOR, ActorKind.SYSTEM):
        raise StoreError(StoreFailure.INVALID_INPUT)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT state FROM permits WHERE permit_id = ? AND boot_id = ?",
                (permit_id, boot_id),
            ).fetchone()
            if row is None or row[0] not in ("ISSUED", "REDEEMING"):
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            state = str(row[0])
            if state == "REDEEMING":
                attempt = conn.execute(
                    "SELECT attempt_id, phase FROM execution_attempts WHERE permit_id = ?",
                    (permit_id,),
                ).fetchone()
                if attempt is None:
                    raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
                if attempt[1] != "RESERVED":
                    # Past the commit gate the refusal is itself the audited outcome;
                    # nothing else mutates, so the audit-only transaction commits.
                    append_event(
                        conn,
                        at=now,
                        boot_id=boot_id,
                        event_type=AuditEventType.REVOKE_TOO_LATE,
                        actor_kind=actor_kind,
                        payload=EmptyPayload(),
                        actor_id=actor_id,
                        permit_id=permit_id,
                    )
                    conn.execute("COMMIT")
                    conn.close()
                    raise StoreError(StoreFailure.REVOKE_TOO_LATE)
                cursor = conn.execute(
                    "UPDATE execution_attempts SET phase = 'DONE', outcome = 'FAILED',"
                    " outcome_source = 'live', error_code = 'revoked', updated_at = ?"
                    " WHERE attempt_id = ? AND phase = 'RESERVED'",
                    (now, attempt[0]),
                )
                if cursor.rowcount != 1:
                    raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
            cursor = conn.execute(
                "UPDATE permits SET state = 'REVOKED', state_changed_at = ?, terminal_reason = ?"
                " WHERE permit_id = ? AND state = ?",
                (now, str(reason), permit_id, state),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            audit_seq = append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.PERMIT_REVOKED,
                actor_kind=actor_kind,
                payload=PermitRevokedPayload(reason=reason),
                actor_id=actor_id,
                permit_id=permit_id,
            )
            conn.execute(
                "INSERT INTO permit_transitions"
                " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason, audit_seq)"
                " VALUES (?, ?, 'REVOKED', ?, ?, ?, ?, ?)",
                (permit_id, state, now, str(actor_kind), actor_id, str(reason), audit_seq),
            )
    except BaseException as error:
        raise _store_error(error) from None


def _lazy_expire_pair_tx(
    conn: sqlite3.Connection, *, session_id: str, intent_hash: str, now: int, boot_id: str
) -> None:
    """Expire this pair's due approvals/permits inside the admission transaction."""
    due_approvals = conn.execute(
        "SELECT approval_id FROM approval_requests"
        " WHERE session_id = ? AND intent_hash = ? AND state = 'PENDING_APPROVAL'"
        " AND expires_at <= ?",
        (session_id, intent_hash, now),
    ).fetchall()
    for (approval_id,) in due_approvals:
        cursor = conn.execute(
            "UPDATE approval_requests SET state = 'EXPIRED'"
            " WHERE approval_id = ? AND state = 'PENDING_APPROVAL'",
            (approval_id,),
        )
        if cursor.rowcount != 1:
            raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
        conn.execute("DELETE FROM pending_contents WHERE approval_id = ?", (approval_id,))
        append_event(
            conn,
            at=now,
            boot_id=boot_id,
            event_type=AuditEventType.APPROVAL_EXPIRED,
            actor_kind=ActorKind.SYSTEM,
            payload=EmptyPayload(),
            approval_id=approval_id,
        )
    due_permits = conn.execute(
        "SELECT permit_id FROM permits"
        " WHERE session_id = ? AND intent_hash = ? AND state = 'ISSUED' AND expires_at <= ?",
        (session_id, intent_hash, now),
    ).fetchall()
    for (permit_id,) in due_permits:
        cursor = conn.execute(
            "UPDATE permits SET state = 'EXPIRED', state_changed_at = ?"
            " WHERE permit_id = ? AND state = 'ISSUED'",
            (now, permit_id),
        )
        if cursor.rowcount != 1:
            raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
        audit_seq = append_event(
            conn,
            at=now,
            boot_id=boot_id,
            event_type=AuditEventType.PERMIT_EXPIRED,
            actor_kind=ActorKind.SYSTEM,
            payload=EmptyPayload(),
            permit_id=permit_id,
        )
        conn.execute(
            "INSERT INTO permit_transitions"
            " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason, audit_seq)"
            " VALUES (?, 'ISSUED', 'EXPIRED', ?, 'system', NULL, NULL, ?)",
            (permit_id, now, audit_seq),
        )


def decide_admission(
    store: StateStore, *, session_id: str, intent_hash: str, boot_id: str
) -> AdmissionDecision:
    """The admission rules of spec 7.6 inside one BEGIN IMMEDIATE transaction.

    Lazy expiry runs first, audited, in the same transaction. ``admission_for``
    remains the decision authority; the database supplies the consistent rows.
    Approval creation itself is M4.3; a CREATE_APPROVAL result only licenses that
    later transaction, which must re-check under its own write lock.
    """
    boot_id = _uuid(boot_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            _lazy_expire_pair_tx(
                conn, session_id=session_id, intent_hash=intent_hash, now=now, boot_id=boot_id
            )
            pending = conn.execute(
                "SELECT approval_id FROM approval_requests"
                " WHERE session_id = ? AND intent_hash = ? AND state = 'PENDING_APPROVAL'",
                (session_id, intent_hash),
            ).fetchone()
            active = conn.execute(
                "SELECT permit_id, state FROM permits"
                " WHERE session_id = ? AND intent_hash = ? AND state IN ('ISSUED', 'REDEEMING')",
                (session_id, intent_hash),
            ).fetchone()
            # The SQL query only returns ISSUED/REDEEMING rows, so the state is
            # always a valid active enum member; inconsistent rows cannot reach here.
            try:
                decision = admission_for(
                    pending_approval=pending is not None,
                    active_permit=PermitState(active[1]) if active is not None else None,
                )
            except (PermitDomainError, ValueError):
                raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED) from None
            if decision is Admission.RETURN_PENDING_APPROVAL:
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.APPROVAL_REQUEST_DEDUPLICATED,
                    actor_kind=ActorKind.EXECUTOR,
                    payload=EmptyPayload(),
                    approval_id=str(pending[0]),
                )
                return AdmissionDecision(decision, str(pending[0]), None)
            if decision is Admission.OPERATION_IN_PROGRESS:
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.PERMIT_UNAVAILABLE,
                    actor_kind=ActorKind.EXECUTOR,
                    payload=PermitUnavailablePayload(
                        reason=PermitUnavailableReason.OPERATION_IN_PROGRESS
                    ),
                    permit_id=str(active[0]),
                )
                return AdmissionDecision(decision, None, str(active[0]))
            if decision is Admission.REDEEM_ISSUED_PERMIT:
                return AdmissionDecision(decision, None, str(active[0]))
            return AdmissionDecision(decision, None, None)
    except BaseException as error:
        raise _store_error(error) from None


def sweep_expired(store: StateStore, *, boot_id: str) -> int:
    """Expire every due approval and permit, each audited, in one transaction.

    Returns the number of rows transitioned. Terminal rows are untouched, and a
    row whose expiry race is lost simply does not match its conditional update.
    """
    boot_id = _uuid(boot_id)
    now = store.now_ms()
    count = 0
    try:
        with store.write_tx() as conn:
            for (approval_id,) in conn.execute(
                "SELECT approval_id FROM approval_requests"
                " WHERE state = 'PENDING_APPROVAL' AND expires_at <= ?",
                (now,),
            ).fetchall():
                cursor = conn.execute(
                    "UPDATE approval_requests SET state = 'EXPIRED'"
                    " WHERE approval_id = ? AND state = 'PENDING_APPROVAL'",
                    (approval_id,),
                )
                if cursor.rowcount != 1:
                    raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
                conn.execute("DELETE FROM pending_contents WHERE approval_id = ?", (approval_id,))
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.APPROVAL_EXPIRED,
                    actor_kind=ActorKind.SYSTEM,
                    payload=EmptyPayload(),
                    approval_id=approval_id,
                )
                count += 1
            for (permit_id,) in conn.execute(
                "SELECT permit_id FROM permits WHERE state = 'ISSUED' AND expires_at <= ?",
                (now,),
            ).fetchall():
                cursor = conn.execute(
                    "UPDATE permits SET state = 'EXPIRED', state_changed_at = ?"
                    " WHERE permit_id = ? AND state = 'ISSUED'",
                    (now, permit_id),
                )
                if cursor.rowcount != 1:
                    raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
                audit_seq = append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.PERMIT_EXPIRED,
                    actor_kind=ActorKind.SYSTEM,
                    payload=EmptyPayload(),
                    permit_id=permit_id,
                )
                conn.execute(
                    "INSERT INTO permit_transitions"
                    " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason,"
                    " audit_seq)"
                    " VALUES (?, 'ISSUED', 'EXPIRED', ?, 'system', NULL, NULL, ?)",
                    (permit_id, now, audit_seq),
                )
                count += 1
        return count
    except BaseException as error:
        raise _store_error(error) from None


# --- M4.2 startup-integrity primitives -----------------------------------------


@dataclass(frozen=True)
class WorkspaceRegistryRow:
    """The durable registry entry for one workspace ID."""

    workspace_id: str
    workspace_instance_id: str
    root_path: str
    first_seen_at: int
    last_seen_at: int


def inspect_workspace_registration(
    store: StateStore, workspace_id: str
) -> WorkspaceRegistryRow | None:
    """Read the registry row for one workspace ID, or None if never registered.

    Read-only and unaudited: inspection mutates nothing. The atomic boot
    primitive re-verifies inside its write transaction, so a stale answer here
    can never produce a successful inconsistent boot.
    """
    conn = store.connect(read_only=True)
    try:
        row = conn.execute(
            "SELECT workspace_instance_id, root_path, first_seen_at, last_seen_at"
            " FROM workspace_registry WHERE workspace_id = ?",
            (workspace_id,),
        ).fetchone()
    except sqlite3.Error as error:
        raise _store_error(error) from None
    finally:
        conn.close()
    if row is None:
        return None
    return WorkspaceRegistryRow(
        workspace_id=workspace_id,
        workspace_instance_id=str(row[0]),
        root_path=str(row[1]),
        first_seen_at=int(row[2]),
        last_seen_at=int(row[3]),
    )


def audit_workspace_mismatch(
    store: StateStore,
    *,
    boot_id: str,
    workspace_id: str,
    reason: WorkspaceMismatchReason,
    registered_instance_id: str,
    actual_instance_id: str,
) -> None:
    """Audit a startup workspace mismatch as durable evidence, then return.

    Independent commit (ADR-040 refusal semantics): the mismatch is the outcome,
    not a rolled-back transition. No registry row is ever overwritten here.
    """
    boot_id = _uuid(boot_id)
    if not canonical.is_digest(registered_instance_id) or not canonical.is_digest(
        actual_instance_id
    ):
        raise StoreError(StoreFailure.INVALID_INPUT)
    try:
        with store.write_tx() as conn:
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=boot_id,
                event_type=AuditEventType.WORKSPACE_INSTANCE_MISMATCH,
                actor_kind=ActorKind.SYSTEM,
                payload=WorkspaceInstanceMismatchPayload(
                    workspace_id=workspace_id,
                    reason=reason,
                    registered_instance_id=registered_instance_id,
                    actual_instance_id=actual_instance_id,
                ),
            )
    except BaseException as error:
        raise _store_error(error) from None


def audit_tool_fingerprint_mismatch(
    store: StateStore,
    *,
    boot_id: str,
    expected_tool_set_fingerprint: str,
    actual_tool_set_fingerprint: str,
    mismatched_tools: tuple[str, ...],
) -> None:
    """Audit a startup tool-contract mismatch as durable evidence, then return.

    Independent commit (ADR-040 refusal semantics). Payloads carry digests and
    tool names only — no manifests, schemas or client data.
    """
    boot_id = _uuid(boot_id)
    if not canonical.is_digest(expected_tool_set_fingerprint) or not canonical.is_digest(
        actual_tool_set_fingerprint
    ):
        raise StoreError(StoreFailure.INVALID_INPUT)
    try:
        with store.write_tx() as conn:
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=boot_id,
                event_type=AuditEventType.TOOL_FINGERPRINT_MISMATCH,
                actor_kind=ActorKind.SYSTEM,
                payload=ToolFingerprintMismatchPayload(
                    expected_tool_set_fingerprint=expected_tool_set_fingerprint,
                    actual_tool_set_fingerprint=actual_tool_set_fingerprint,
                    mismatched_tools=tuple(sorted(mismatched_tools)),
                ),
            )
    except BaseException as error:
        raise _store_error(error) from None


def register_verified_boot(
    store: StateStore,
    record: BootRecord,
    *,
    tool_fingerprints: dict[str, str],
    workspace_root_path: str,
) -> bool:
    """Atomically register a verified boot: registry, boot row, tool rows, audit.

    One ``BEGIN IMMEDIATE`` transaction covers the workspace-registry insert or
    last-seen confirmation, the boot row, exactly three per-tool fingerprint rows
    and the ``workspace_instance_registered`` (first registration only),
    ``tool_fingerprints_verified`` and ``boot_started`` audit events. Any failure
    rolls everything back: a partial boot can never exist.

    Returns True when the workspace was newly registered, False when an unchanged
    workspace was re-verified. If the registry holds a different instance or
    canonical path for this workspace ID, nothing commits and the failure is
    closed — the caller audits the mismatch independently with full details.
    """
    boot_id = _uuid(record.boot_id)
    if type(tool_fingerprints) is not dict or len(tool_fingerprints) != 3:
        raise StoreError(StoreFailure.INVALID_INPUT)
    if not all(
        type(name) is str and name and canonical.is_digest(fingerprint)
        for name, fingerprint in tool_fingerprints.items()
    ):
        raise StoreError(StoreFailure.INVALID_INPUT)
    if not canonical.is_digest(record.workspace_instance_id):
        raise StoreError(StoreFailure.INVALID_INPUT)
    if type(workspace_root_path) is not str or not workspace_root_path:
        raise StoreError(StoreFailure.INVALID_INPUT)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT workspace_instance_id, root_path FROM workspace_registry"
                " WHERE workspace_id = ?",
                (record.workspace_id,),
            ).fetchone()
            fresh = row is None
            if fresh:
                conn.execute(
                    "INSERT INTO workspace_registry"
                    " (workspace_id, workspace_instance_id, root_path, first_seen_at, last_seen_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (
                        record.workspace_id,
                        record.workspace_instance_id,
                        workspace_root_path,
                        now,
                        now,
                    ),
                )
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.WORKSPACE_INSTANCE_REGISTERED,
                    actor_kind=ActorKind.SYSTEM,
                    payload=WorkspaceInstanceRegisteredPayload(
                        workspace_id=record.workspace_id,
                        workspace_instance_id=record.workspace_instance_id,
                    ),
                )
            else:
                if (
                    str(row[0]) != record.workspace_instance_id
                    or str(row[1]) != workspace_root_path
                ):
                    raise StoreError(StoreFailure.WORKSPACE_MISMATCH)
                cursor = conn.execute(
                    "UPDATE workspace_registry SET last_seen_at = ?"
                    " WHERE workspace_id = ? AND workspace_instance_id = ? AND root_path = ?",
                    (now, record.workspace_id, record.workspace_instance_id, workspace_root_path),
                )
                if cursor.rowcount != 1:
                    raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
            conn.execute(
                "INSERT INTO boots (boot_id, started_at, ended_at, gateway_id, workspace_id,"
                " workspace_instance_id, policy_revision, tool_set_fingerprint,"
                " miku_version, mcp_version) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)",
                (
                    boot_id,
                    record.started_at,
                    record.gateway_id,
                    record.workspace_id,
                    record.workspace_instance_id,
                    record.policy_revision,
                    record.tool_set_fingerprint,
                    record.miku_version,
                    record.mcp_version,
                ),
            )
            for name in sorted(tool_fingerprints):
                conn.execute(
                    "INSERT INTO tool_fingerprints (boot_id, tool, fingerprint) VALUES (?, ?, ?)",
                    (boot_id, name, tool_fingerprints[name]),
                )
            append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.TOOL_FINGERPRINTS_VERIFIED,
                actor_kind=ActorKind.SYSTEM,
                payload=ToolFingerprintsVerifiedPayload(
                    tool_set_fingerprint=record.tool_set_fingerprint
                ),
            )
            append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.BOOT_STARTED,
                actor_kind=ActorKind.SYSTEM,
                payload=BootStartedPayload(
                    gateway_id=record.gateway_id,
                    workspace_id=record.workspace_id,
                    workspace_instance_id=record.workspace_instance_id,
                    policy_revision=record.policy_revision,
                    tool_set_fingerprint=record.tool_set_fingerprint,
                ),
            )
    except BaseException as error:
        raise _store_error(error) from None
    return fresh
