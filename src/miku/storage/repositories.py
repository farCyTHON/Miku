"""Typed storage operations: one function per legal transition, explicit transactions.

Security-sensitive (M4.1, spec 7.4/7.5/8.4). Every security-relevant state change
commits atomically with its audit event: any failure — state, audit, hashing or
constraint — rolls the whole transaction back. There is no generic state setter.
Raw sqlite errors never escape: public failures are closed ``StoreError`` codes.
"""

import sqlite3
import time
from dataclasses import dataclass
from typing import Literal, cast

from pydantic import TypeAdapter, ValidationError

from miku.audit.chain import (
    ActorKind,
    ApprovalCancelledPayload,
    ApprovalQueueFullPayload,
    ApprovalRejectedPayload,
    AttemptAnnotatedPayload,
    AttemptAnnotationReason,
    AuditEventType,
    AuditPayload,
    BootStartedPayload,
    CommitIssuedPayload,
    ControlReadPayload,
    ControlResource,
    EmptyPayload,
    ExecutionCommittedPayload,
    ExecutionFailedPayload,
    ExecutionIndeterminatePayload,
    OperatorAnnotationReason,
    PermitReservedPayload,
    PermitRevokedPayload,
    PermitUnavailablePayload,
    PolicyDecidedPayload,
    PolicyPhase,
    PolicyRevisionMismatchPayload,
    QueueScope,
    RecoveryCompletedPayload,
    RecoveryStartedPayload,
    RejectReason,
    RequestReceivedPayload,
    RequestRejectedPayload,
    StagingOrphanDeletedPayload,
    StagingOrphanFoundPayload,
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


@dataclass(frozen=True)
class BootRow:
    """Durable boot lifecycle metadata used by startup recovery."""

    boot_id: str
    started_at: int
    ended_at: int | None


@dataclass(frozen=True)
class RecoveryAttemptRow:
    """The durable evidence needed to reconcile one unfinished attempt."""

    attempt_id: str
    permit_id: str
    boot_id: str
    phase: AttemptPhase
    parent_path: str
    target_name: str
    staging_name: str
    staging_file_id: str | None
    """Commit-gate identity F (spec P5); never written by recovery."""
    cleanup_staging_file_id: str | None = None
    """Identity bound by a recovery deletion intent (RA-2); NULL without an intent."""


def list_boots(store: StateStore) -> tuple[BootRow, ...]:
    """Read all boot rows in stable startup order."""
    conn = store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT boot_id, started_at, ended_at FROM boots ORDER BY started_at, boot_id"
        ).fetchall()
        return tuple(
            BootRow(
                boot_id=str(row[0]),
                started_at=int(row[1]),
                ended_at=int(row[2]) if row[2] is not None else None,
            )
            for row in rows
        )
    except sqlite3.Error as error:
        raise _store_error(error) from None
    finally:
        conn.close()


def close_boot(store: StateStore, *, boot_id: str) -> bool:
    """Mark one live boot cleanly stopped and audit that fact atomically.

    Returns False when the boot was already closed; repeated shutdown cleanup is
    therefore idempotent and never duplicates a terminal lifecycle event.
    """
    boot_id = _uuid(boot_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT ended_at FROM boots WHERE boot_id = ?", (boot_id,)
            ).fetchone()
            if row is None:
                raise StoreError(StoreFailure.INVALID_INPUT)
            if row[0] is not None:
                return False
            cursor = conn.execute(
                "UPDATE boots SET ended_at = ? WHERE boot_id = ? AND ended_at IS NULL",
                (now, boot_id),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
            append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.BOOT_STOPPED,
                actor_kind=ActorKind.SYSTEM,
                payload=EmptyPayload(),
            )
        return True
    except BaseException as error:
        raise _store_error(error) from None


def audit_recovery_started(store: StateStore, *, boot_id: str, prior_boot_id: str) -> None:
    """Append recovery-started evidence for one unclean prior boot."""
    boot_id, prior_boot_id = _uuid(boot_id), _uuid(prior_boot_id)
    try:
        with store.write_tx() as conn:
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=boot_id,
                event_type=AuditEventType.RECOVERY_STARTED,
                actor_kind=ActorKind.RECOVERY,
                payload=RecoveryStartedPayload(prior_boot_id=prior_boot_id),
            )
    except BaseException as error:
        raise _store_error(error) from None


def audit_recovery_completed(store: StateStore, *, boot_id: str, prior_boot_id: str) -> None:
    """Append the durable completion marker for one reconciled prior boot."""
    boot_id, prior_boot_id = _uuid(boot_id), _uuid(prior_boot_id)
    try:
        with store.write_tx() as conn:
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=boot_id,
                event_type=AuditEventType.RECOVERY_COMPLETED,
                actor_kind=ActorKind.RECOVERY,
                payload=RecoveryCompletedPayload(prior_boot_id=prior_boot_id),
            )
    except BaseException as error:
        raise _store_error(error) from None


def recovered_boot_ids(store: StateStore) -> frozenset[str]:
    """Prior boot IDs with a durable recovery-completed marker."""
    conn = store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT payload_mj1 FROM audit_events WHERE event_type = 'recovery_completed'"
        ).fetchall()
    except sqlite3.Error as error:
        conn.close()
        raise _store_error(error) from None
    conn.close()
    result: set[str] = set()
    try:
        for row in rows:
            parsed = canonical.parse_mj1(bytes(row[0]))
            payload = RecoveryCompletedPayload.model_validate(parsed)
            result.add(str(_UUID.validate_python(payload.prior_boot_id)))
        return frozenset(result)
    except (canonical.CanonicalError, ValidationError, TypeError):
        raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED) from None


def list_unfinished_recovery_attempts(
    store: StateStore, *, current_boot_id: str
) -> tuple[RecoveryAttemptRow, ...]:
    """Every non-current REDEEMING attempt, oldest first, for independent recovery."""
    current_boot_id = _uuid(current_boot_id)
    conn = store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT a.attempt_id, a.permit_id, p.boot_id, a.phase, a.parent_path,"
            " a.target_name, a.staging_name, a.staging_file_id, a.cleanup_staging_file_id"
            " FROM execution_attempts a JOIN permits p ON p.permit_id = a.permit_id"
            " WHERE p.state = 'REDEEMING' AND a.phase != 'DONE' AND p.boot_id != ?"
            " ORDER BY a.started_at, a.attempt_id",
            (current_boot_id,),
        ).fetchall()
        return tuple(
            RecoveryAttemptRow(
                attempt_id=str(row[0]),
                permit_id=str(row[1]),
                boot_id=str(row[2]),
                phase=AttemptPhase(str(row[3])),
                parent_path=str(row[4]),
                target_name=str(row[5]),
                staging_name=str(row[6]),
                staging_file_id=str(row[7]) if row[7] is not None else None,
                cleanup_staging_file_id=str(row[8]) if row[8] is not None else None,
            )
            for row in rows
        )
    except sqlite3.Error as error:
        raise _store_error(error) from None
    finally:
        conn.close()


def list_live_committed_attempts_for_boot(
    store: StateStore, *, prior_boot_id: str
) -> tuple[RecoveryAttemptRow, ...]:
    """COMMITTED live outcomes from one boot that need post-crash re-verification."""
    prior_boot_id = _uuid(prior_boot_id)
    conn = store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT a.attempt_id, a.permit_id, p.boot_id, a.phase, a.parent_path,"
            " a.target_name, a.staging_name, a.staging_file_id"
            " FROM execution_attempts a JOIN permits p ON p.permit_id = a.permit_id"
            " WHERE p.boot_id = ? AND a.phase = 'DONE' AND a.outcome = 'COMMITTED'"
            " AND a.outcome_source = 'live' ORDER BY a.started_at, a.attempt_id",
            (prior_boot_id,),
        ).fetchall()
        return tuple(
            RecoveryAttemptRow(
                attempt_id=str(row[0]),
                permit_id=str(row[1]),
                boot_id=str(row[2]),
                phase=AttemptPhase(str(row[3])),
                parent_path=str(row[4]),
                target_name=str(row[5]),
                staging_name=str(row[6]),
                staging_file_id=str(row[7]) if row[7] is not None else None,
            )
            for row in rows
        )
    except sqlite3.Error as error:
        raise _store_error(error) from None
    finally:
        conn.close()


def all_attempt_staging_locations(store: StateStore) -> frozenset[tuple[str, str]]:
    """``(parent_path, staging_name)`` pairs linked to recorded attempts."""
    conn = store.connect(read_only=True)
    try:
        rows = conn.execute("SELECT parent_path, staging_name FROM execution_attempts").fetchall()
        return frozenset((str(row[0]), str(row[1])) for row in rows)
    except sqlite3.Error as error:
        raise _store_error(error) from None
    finally:
        conn.close()


def finalize_recovery_attempt(
    store: StateStore,
    *,
    attempt_id: str,
    permit_id: str,
    owner_boot_id: str,
    recovery_boot_id: str,
    outcome: AttemptOutcome,
    error_code: AttemptError | None,
    staging_deleted: bool = False,
    annotation_reason: AttemptAnnotationReason | None = None,
) -> None:
    """Finalize one prior-boot attempt, with recovery audit in one transaction.

    ``owner_boot_id`` is a precondition on the interrupted permit. The event is
    written under ``recovery_boot_id`` because recovery is the activity happening
    now. ``staging_deleted`` is the completion record of the write-ahead deletion
    protocol: it is passed only after this process observed its own delete-by-
    handle succeed, following a committed ``staging_deletion_intended``
    annotation. Otherwise no deletion event is invented.
    """
    attempt_id, permit_id, owner_boot_id, recovery_boot_id = (
        _uuid(attempt_id),
        _uuid(permit_id),
        _uuid(owner_boot_id),
        _uuid(recovery_boot_id),
    )
    if (
        type(outcome) is not AttemptOutcome
        or (error_code is not None and type(error_code) is not AttemptError)
        or (
            annotation_reason is not None and type(annotation_reason) is not AttemptAnnotationReason
        )
    ):
        raise StoreError(StoreFailure.INVALID_INPUT)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT a.phase, p.state FROM execution_attempts a"
                " JOIN permits p ON p.permit_id = a.permit_id"
                " WHERE a.attempt_id = ? AND p.permit_id = ? AND p.boot_id = ?",
                (attempt_id, permit_id, owner_boot_id),
            ).fetchone()
            if row is None or row[1] != "REDEEMING":
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            try:
                permit_terminal = check_attempt_outcome(AttemptPhase(row[0]), outcome)
            except PermitDomainError:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION) from None
            cursor = conn.execute(
                "UPDATE execution_attempts SET phase = 'DONE', outcome = ?,"
                " outcome_source = 'recovery', error_code = ?, updated_at = ?"
                " WHERE attempt_id = ? AND phase = ?",
                (
                    str(outcome),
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
            if annotation_reason is not None:
                append_event(
                    conn,
                    at=now,
                    boot_id=recovery_boot_id,
                    event_type=AuditEventType.ATTEMPT_ANNOTATED,
                    actor_kind=ActorKind.RECOVERY,
                    payload=AttemptAnnotatedPayload(
                        attempt_id=attempt_id, reason=annotation_reason
                    ),
                    permit_id=permit_id,
                )
            if staging_deleted:
                append_event(
                    conn,
                    at=now,
                    boot_id=recovery_boot_id,
                    event_type=AuditEventType.STAGING_ORPHAN_DELETED,
                    actor_kind=ActorKind.RECOVERY,
                    payload=StagingOrphanDeletedPayload(attempt_id=attempt_id),
                    permit_id=permit_id,
                )
            event_type = {
                AttemptOutcome.COMMITTED: AuditEventType.EXECUTION_COMMITTED,
                AttemptOutcome.FAILED: AuditEventType.EXECUTION_FAILED,
                AttemptOutcome.INDETERMINATE: AuditEventType.EXECUTION_INDETERMINATE,
            }[outcome]
            payload: AuditPayload
            if outcome is AttemptOutcome.COMMITTED:
                payload = ExecutionCommittedPayload(
                    attempt_id=attempt_id, outcome_source=OutcomeSource.RECOVERY
                )
            elif outcome is AttemptOutcome.FAILED:
                if error_code is None:
                    raise StoreError(StoreFailure.INVALID_INPUT)
                payload = ExecutionFailedPayload(
                    attempt_id=attempt_id,
                    outcome_source=OutcomeSource.RECOVERY,
                    error_code=error_code,
                )
            else:
                payload = ExecutionIndeterminatePayload(
                    attempt_id=attempt_id, outcome_source=OutcomeSource.RECOVERY
                )
            audit_seq = append_event(
                conn,
                at=now,
                boot_id=recovery_boot_id,
                event_type=event_type,
                actor_kind=ActorKind.RECOVERY,
                payload=payload,
                permit_id=permit_id,
            )
            conn.execute(
                "INSERT INTO permit_transitions"
                " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason, audit_seq)"
                " VALUES (?, 'REDEEMING', ?, ?, 'recovery', NULL, ?, ?)",
                (
                    permit_id,
                    str(permit_terminal),
                    now,
                    str(error_code) if error_code else None,
                    audit_seq,
                ),
            )
            conn.execute(
                "DELETE FROM pending_contents WHERE approval_id ="
                " (SELECT approval_id FROM permits WHERE permit_id = ?)",
                (permit_id,),
            )
    except BaseException as error:
        raise _store_error(error) from None


def _valid_file_identity_text(value: str) -> bool:
    """The durable ``vol:index`` lowercase-hex identity form, bounded."""
    if type(value) is not str or len(value) > 64:
        return False
    volume, separator, index = value.partition(":")
    hex_digits = frozenset("0123456789abcdef")
    return bool(separator and volume and index) and set(volume + index) <= hex_digits


def record_staging_deletion_intent(
    store: StateStore,
    *,
    attempt_id: str,
    permit_id: str,
    owner_boot_id: str,
    recovery_boot_id: str,
    cleanup_staging_file_id: str,
) -> None:
    """Durably record that recovery is about to delete one verified staging file.

    Write-ahead step of the recovery deletion protocol (ADR-052 amendment). It
    commits *before* the irreversible delete-by-handle, so a failure here means
    no deletion may happen. The transaction binds the identity of the exact
    staging object recovery verified to the attempt's ``cleanup_staging_file_id``
    (RA-2), never to ``staging_file_id``, which remains exclusively the commit-gate
    identity:

    - ``COMMIT_ISSUED``: the cleanup identity must equal the commit-gate identity;
    - ``RESERVED``: the commit gate never ran, so ``staging_file_id`` must still
      be NULL and stays NULL — recording a cleanup identity never implies that a
      commit was issued.

    An attempt receives at most one cleanup identity (schema write-once trigger).
    The appended ``attempt_annotated`` event states an intent only — it never
    claims that a deletion happened. The attempt and permit states are not changed.
    """
    attempt_id, permit_id, owner_boot_id, recovery_boot_id = (
        _uuid(attempt_id),
        _uuid(permit_id),
        _uuid(owner_boot_id),
        _uuid(recovery_boot_id),
    )
    if not _valid_file_identity_text(cleanup_staging_file_id):
        raise StoreError(StoreFailure.INVALID_INPUT)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT a.phase, a.staging_file_id, a.cleanup_staging_file_id, p.state"
                " FROM execution_attempts a JOIN permits p ON p.permit_id = a.permit_id"
                " WHERE a.attempt_id = ? AND p.permit_id = ? AND p.boot_id = ?",
                (attempt_id, permit_id, owner_boot_id),
            ).fetchone()
            if row is None or row[3] != "REDEEMING" or row[0] not in ("RESERVED", "COMMIT_ISSUED"):
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            if row[2] is not None:
                # An intent already exists; recovery never records a second one.
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            if row[0] == "COMMIT_ISSUED":
                if row[1] != cleanup_staging_file_id:
                    raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            elif row[1] is not None:
                # A commit-gate identity on a RESERVED attempt is corruption.
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            cursor = conn.execute(
                "UPDATE execution_attempts SET cleanup_staging_file_id = ?"
                " WHERE attempt_id = ? AND phase = ? AND cleanup_staging_file_id IS NULL",
                (cleanup_staging_file_id, attempt_id, row[0]),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            append_event(
                conn,
                at=now,
                boot_id=recovery_boot_id,
                event_type=AuditEventType.ATTEMPT_ANNOTATED,
                actor_kind=ActorKind.RECOVERY,
                payload=AttemptAnnotatedPayload(
                    attempt_id=attempt_id,
                    reason=AttemptAnnotationReason.STAGING_DELETION_INTENDED,
                ),
                permit_id=permit_id,
            )
    except BaseException as error:
        raise _store_error(error) from None


def staging_deletion_intent_attempts(store: StateStore) -> frozenset[str]:
    """Attempt IDs that carry a durable ``staging_deletion_intended`` annotation."""
    conn = store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT payload_mj1 FROM audit_events WHERE event_type = 'attempt_annotated'"
        ).fetchall()
    except sqlite3.Error as error:
        conn.close()
        raise _store_error(error) from None
    conn.close()
    result: set[str] = set()
    try:
        for row in rows:
            parsed = canonical.parse_mj1(bytes(row[0]))
            # JSON-mode payloads store closed enums as strings (as chain.verify does).
            payload = AttemptAnnotatedPayload.model_validate(parsed, strict=False)
            if payload.reason is AttemptAnnotationReason.STAGING_DELETION_INTENDED:
                result.add(payload.attempt_id)
        return frozenset(result)
    except (canonical.CanonicalError, ValidationError, TypeError):
        raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED) from None


def audit_committed_identity_mismatch(
    store: StateStore, *, recovery_boot_id: str, attempt_id: str, permit_id: str
) -> None:
    """Append the D-10 post-crash uncertainty annotation without changing state."""
    recovery_boot_id, attempt_id, permit_id = (
        _uuid(recovery_boot_id),
        _uuid(attempt_id),
        _uuid(permit_id),
    )
    try:
        with store.write_tx() as conn:
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=recovery_boot_id,
                event_type=AuditEventType.EXECUTION_INDETERMINATE,
                actor_kind=ActorKind.RECOVERY,
                payload=ExecutionIndeterminatePayload(
                    attempt_id=attempt_id, outcome_source=OutcomeSource.RECOVERY
                ),
                permit_id=permit_id,
            )
    except BaseException as error:
        raise _store_error(error) from None


def has_committed_indeterminate_annotation(store: StateStore, *, permit_id: str) -> bool:
    """Whether a terminal COMMITTED permit already carries a D-10 annotation."""
    permit_id = _uuid(permit_id)
    conn = store.connect(read_only=True)
    try:
        row = conn.execute(
            "SELECT 1 FROM audit_events WHERE event_type = 'execution_indeterminate'"
            " AND permit_id = ? LIMIT 1",
            (permit_id,),
        ).fetchone()
        return row is not None
    except sqlite3.Error as error:
        raise _store_error(error) from None
    finally:
        conn.close()


def get_attempt_row(store: StateStore, *, attempt_id: str) -> dict[str, object] | None:
    """Attempt metadata for the control plane; never paths or staging names."""
    attempt_id = _uuid(attempt_id)
    try:
        with store.read_tx() as conn:
            row = conn.execute(
                "SELECT attempt_id, permit_id, phase, outcome, outcome_source,"
                " started_at, updated_at FROM execution_attempts WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "attempt_id": row[0],
            "permit_id": row[1],
            "phase": row[2],
            "outcome": row[3],
            "outcome_source": row[4],
            "started_at": row[5],
            "updated_at": row[6],
        }
    except BaseException as error:
        raise _store_error(error) from None


def annotate_attempt_operator(
    store: StateStore,
    *,
    attempt_id: str,
    operator_id: str,
    boot_id: str,
    reason: OperatorAnnotationReason,
) -> None:
    """D5 operator annotation: strictly additive, audit-only, one transaction.

    The attempt must already be terminal-INDETERMINATE — because that outcome is
    terminal it can never race away, and the in-transaction recheck is the
    authoritative fail-closed guard regardless. This function deliberately
    contains no UPDATE statement at all: the attempt row, the permit row and
    every other table are byte-identical before and after. The only effect is
    one ``attempt_annotated`` event with actor OPERATOR. Repeated annotations
    are permitted and additive: each is independent operator evidence in chain
    order, and none of them alters state (documented D5 semantics).

    The exact-type check on ``reason`` is load-bearing: it makes smuggling a
    recovery vocabulary value into an operator annotation a type error, keeping
    the two actors' vocabularies disjoint by construction.
    """
    if type(reason) is not OperatorAnnotationReason:
        raise StoreError(StoreFailure.INVALID_INPUT)
    attempt_id, operator_id, boot_id = (
        _uuid(attempt_id),
        _uuid(operator_id),
        _uuid(boot_id),
    )
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT outcome, permit_id FROM execution_attempts WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
            if row is None or row[0] != "INDETERMINATE":
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=boot_id,
                event_type=AuditEventType.ATTEMPT_ANNOTATED,
                actor_kind=ActorKind.OPERATOR,
                payload=AttemptAnnotatedPayload(attempt_id=attempt_id, reason=reason),
                actor_id=operator_id,
                permit_id=str(row[1]),
            )
    except BaseException as error:
        raise _store_error(error) from None


def _safe_recovery_parent_path(value: str) -> bool:
    if type(value) is not str or len(value) > 1024:
        return False
    if value == "":
        return True
    parts = value.split("/")
    characters = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_. -")
    devices = {"CON", "PRN", "AUX", "NUL"}
    devices.update(f"COM{i}" for i in range(10))
    devices.update(f"LPT{i}" for i in range(10))
    return len(parts) <= 16 and all(
        part
        and part not in (".", "..")
        and len(part) <= 255
        and not part.startswith(" ")
        and not part.endswith((" ", "."))
        and not part.casefold().startswith(".miku-")
        and part.split(".", 1)[0].rstrip(" ").upper() not in devices
        and set(part) <= characters
        for part in parts
    )


def _safe_recovery_orphan_metadata(parent_path: str, name: str, file_id: str) -> bool:
    characters = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_. -")
    volume, separator, index = file_id.partition(":")
    return (
        _safe_recovery_parent_path(parent_path)
        and name.startswith(".miku-stage-")
        and bool(name.removeprefix(".miku-stage-"))
        and len(name) <= 255
        and set(name) <= characters
        and bool(separator)
        and bool(volume)
        and bool(index)
        and set(volume + index) <= frozenset("0123456789abcdef")
    )


def audit_staging_orphan_found(
    store: StateStore,
    *,
    recovery_boot_id: str,
    parent_path: str,
    name: str,
    size: int,
    file_id: str,
) -> None:
    """Record one unknown staging-like file; recovery never deletes it."""
    recovery_boot_id = _uuid(recovery_boot_id)
    if (
        type(size) is not int
        or size < 0
        or not _safe_recovery_orphan_metadata(parent_path, name, file_id)
    ):
        raise StoreError(StoreFailure.INVALID_INPUT)
    try:
        with store.write_tx() as conn:
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=recovery_boot_id,
                event_type=AuditEventType.STAGING_ORPHAN_FOUND,
                actor_kind=ActorKind.RECOVERY,
                payload=StagingOrphanFoundPayload(
                    parent_path=parent_path, name=name, size=size, file_id=file_id
                ),
            )
    except BaseException as error:
        raise _store_error(error) from None


def reported_staging_orphans(store: StateStore) -> frozenset[tuple[str, str, str]]:
    """Already-reported orphan ``(parent_path, name, file_id)`` triples."""
    conn = store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT payload_mj1 FROM audit_events WHERE event_type = 'staging_orphan_found'"
        ).fetchall()
    except sqlite3.Error as error:
        conn.close()
        raise _store_error(error) from None
    conn.close()
    result: set[tuple[str, str, str]] = set()
    try:
        for row in rows:
            parsed = canonical.parse_mj1(bytes(row[0]))
            payload = StagingOrphanFoundPayload.model_validate(parsed)
            result.add((payload.parent_path, payload.name, payload.file_id))
        return frozenset(result)
    except (canonical.CanonicalError, ValidationError, TypeError):
        raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED) from None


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
) -> None:
    """P1: conditional ISSUED→REDEEMING reservation, attempt row and audit, atomically.

    The conditional update must affect exactly one row. On a miss the cause is
    classified from the row as seen inside this same write transaction, a due
    permit is expired through P2 (``permit_expired``, transition row, content
    deletion), and the ``permit_unavailable`` event commits as durable evidence
    of the refused redemption. Secret verification against the in-memory
    registry happens in the M4.4 service above this storage primitive.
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
                # The reservation did not happen: the refusal itself is the outcome,
                # and its audit event commits as durable evidence (spec 7.5). The only
                # state change possible here is a genuine P2 for a due permit.
                reason = _classify_reservation_miss(
                    conn,
                    permit_id=permit_id,
                    boot_id=boot_id,
                    secret_hash=secret_hash,
                    intent_hash=intent_hash,
                    now=now,
                )
                _refuse_redemption_tx(
                    conn,
                    permit_id=permit_id,
                    boot_id=boot_id,
                    request_id=request_id,
                    reason=reason,
                    now=now,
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
    deadline_monotonic: float | None = None,
) -> None:
    """P5: attempt RESERVED→COMMIT_ISSUED at the commit gate, with audit, atomically.

    Refusal mutates nothing: the caller discards the staging file and finalizes
    the attempt as FAILED through ``finalize_attempt``. The execution deadline is
    re-checked inside the write transaction itself, so a commit gate evaluated
    after the deadline cannot issue a commit (spec 13.5): no rename may follow.
    """
    attempt_id, permit_id, boot_id = _uuid(attempt_id), _uuid(permit_id), _uuid(boot_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                raise StoreError(StoreFailure.COMMIT_GATE_REFUSED)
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
    rule ``check_attempt_outcome``. This live-executor function additionally
    refuses ``RESERVED`` + ``INDETERMINATE``: that combination exists only for
    fail-closed startup recovery when the workspace cannot be inspected.
    Exactly one row must change per update.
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
                phase = AttemptPhase(row[0])
                permit_terminal = check_attempt_outcome(phase, outcome)
            except PermitDomainError:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION) from None
            if (
                outcome_source is OutcomeSource.LIVE
                and phase is AttemptPhase.RESERVED
                and outcome is AttemptOutcome.INDETERMINATE
            ):
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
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
            # The permit is now terminal and its approval necessarily APPROVED
            # (terminal), so the spec 8.3 deletion guard is satisfied. Content
            # deletion is part of THIS transaction: an audit or insert failure
            # above rolls the deletion back with the transition (M4.4, I9).
            conn.execute(
                "DELETE FROM pending_contents WHERE approval_id ="
                " (SELECT approval_id FROM permits WHERE permit_id = ?)",
                (permit_id,),
            )
    except BaseException as error:
        raise _store_error(error) from None


def expire_permit(store: StateStore, *, permit_id: str, boot_id: str) -> None:
    """P2: lazy expiry of one ISSUED permit whose deadline has passed."""
    permit_id, boot_id = _uuid(permit_id), _uuid(boot_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            if not _expire_permit_tx(conn, permit_id=permit_id, boot_id=boot_id, now=now):
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
    except BaseException as error:
        raise _store_error(error) from None


def _expire_permit_tx(conn: sqlite3.Connection, *, permit_id: str, boot_id: str, now: int) -> bool:
    """P2 inside the caller's write transaction; returns whether it applied.

    The conditional update is the whole precondition: only an ``ISSUED`` permit
    whose wall-clock deadline has passed changes. When it applies, the
    ``permit_expired`` event, the terminal content deletion and the transition
    row are written in the same transaction, so P2 is never half-recorded.
    """
    cursor = conn.execute(
        "UPDATE permits SET state = 'EXPIRED', state_changed_at = ?"
        " WHERE permit_id = ? AND state = 'ISSUED' AND expires_at <= ?",
        (now, permit_id, now),
    )
    if cursor.rowcount != 1:
        return False
    audit_seq = append_event(
        conn,
        at=now,
        boot_id=boot_id,
        event_type=AuditEventType.PERMIT_EXPIRED,
        actor_kind=ActorKind.SYSTEM,
        payload=EmptyPayload(),
        permit_id=permit_id,
    )
    # The permit is now terminal, so spec 8.3 permits content deletion:
    # the approval is necessarily APPROVED (terminal) whenever a permit
    # exists, and no active permit references it after the update above.
    conn.execute(
        "DELETE FROM pending_contents WHERE approval_id ="
        " (SELECT approval_id FROM permits WHERE permit_id = ?)",
        (permit_id,),
    )
    conn.execute(
        "INSERT INTO permit_transitions"
        " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason, audit_seq)"
        " VALUES (?, 'ISSUED', 'EXPIRED', ?, 'system', NULL, NULL, ?)",
        (permit_id, now, audit_seq),
    )
    return True


def _classify_reservation_miss(
    conn: sqlite3.Connection,
    *,
    permit_id: str,
    boot_id: str,
    secret_hash: str,
    intent_hash: str,
    now: int,
) -> PermitUnavailableReason:
    """The verified cause of a P1 conditional-update miss, read inside the same TX.

    The checks mirror the conditional update's own predicates, so the reason is
    the one the database actually refused on. ``no_active_permit`` is reported
    only when the row is absent or no longer ``ISSUED``.
    """
    row = conn.execute(
        "SELECT state, boot_id, expires_at, secret_hash, intent_hash FROM permits"
        " WHERE permit_id = ?",
        (permit_id,),
    ).fetchone()
    if row is None or row[0] != "ISSUED":
        return PermitUnavailableReason.NO_ACTIVE_PERMIT
    if row[1] != boot_id:
        return PermitUnavailableReason.BOOT_MISMATCH
    if int(row[2]) <= now:
        return PermitUnavailableReason.EXPIRED
    if row[3] != secret_hash:
        return PermitUnavailableReason.SECRET_MISMATCH
    if row[4] != intent_hash:
        return PermitUnavailableReason.INTENT_MISMATCH
    # Every predicate matches on re-read yet the update missed: nothing more
    # specific is provable, so the generic closed reason is recorded.
    return PermitUnavailableReason.NO_ACTIVE_PERMIT


def _refuse_redemption_tx(
    conn: sqlite3.Connection,
    *,
    permit_id: str,
    boot_id: str,
    request_id: str,
    reason: PermitUnavailableReason,
    now: int,
) -> None:
    """Record one refused redemption inside the caller's write transaction.

    A due ``ISSUED`` permit is expired through the real P2 first, so the durable
    state never contradicts an ``expired`` refusal. The ``permit_unavailable``
    payload is the closed reason only: no secret, hash, content or native text.
    """
    _expire_permit_tx(conn, permit_id=permit_id, boot_id=boot_id, now=now)
    append_event(
        conn,
        at=now,
        boot_id=boot_id,
        event_type=AuditEventType.PERMIT_UNAVAILABLE,
        actor_kind=ActorKind.EXECUTOR,
        payload=PermitUnavailablePayload(reason=reason),
        permit_id=permit_id,
        request_id=request_id,
    )


def refuse_redemption(
    store: StateStore,
    *,
    permit_id: str,
    boot_id: str,
    request_id: str,
    reason: PermitUnavailableReason,
) -> None:
    """Durably audit a redemption refused before P1, in one write transaction.

    Used by the permit service for every pre-reservation refusal (spec 12.2,
    13.4). If the audit append fails, the whole transaction — including any P2
    it began — rolls back and the caller must deny with ``audit_unavailable``
    (spec 12.5). The caller has already consumed the registry secret and must
    never restore it, whatever this function's outcome.
    """
    permit_id, boot_id, request_id = _uuid(permit_id), _uuid(boot_id), _uuid(request_id)
    if type(reason) is not PermitUnavailableReason:
        raise StoreError(StoreFailure.INVALID_INPUT)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            _refuse_redemption_tx(
                conn,
                permit_id=permit_id,
                boot_id=boot_id,
                request_id=request_id,
                reason=reason,
                now=now,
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
            # Terminal revocation satisfies the spec 8.3 deletion guard.
            conn.execute(
                "DELETE FROM pending_contents WHERE approval_id ="
                " (SELECT approval_id FROM permits WHERE permit_id = ?)",
                (permit_id,),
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
        if not _expire_permit_tx(conn, permit_id=permit_id, boot_id=boot_id, now=now):
            raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)


def decide_admission(
    store: StateStore,
    *,
    session_id: str,
    intent_hash: str,
    boot_id: str,
    entry_request_id: str | None = None,
    entry_revision: str | None = None,
) -> AdmissionDecision:
    """The admission rules of spec 7.6 inside one BEGIN IMMEDIATE transaction.

    Lazy expiry runs first, audited, in the same transaction. ``admission_for``
    remains the decision authority; the database supplies the consistent rows.
    Approval creation itself is M4.3; a CREATE_APPROVAL result only licenses that
    later transaction, which must re-check under its own write lock.

    When the permit gate supplies ``entry_request_id`` and ``entry_revision``
    (M4.4), the call's request-entry Allow is recorded as ``policy_decided`` in
    this same transaction. Its phase is ``redeem`` exactly when this admission
    decision is to redeem an issued permit and ``initial`` otherwise, so the
    phase is never guessed. An audit failure rolls back the whole admission.
    """
    boot_id = _uuid(boot_id)
    if (entry_request_id is None) != (entry_revision is None):
        raise StoreError(StoreFailure.INVALID_INPUT)
    if entry_request_id is not None:
        entry_request_id = _uuid(entry_request_id)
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
            if entry_request_id is not None:
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.POLICY_DECIDED,
                    actor_kind=ActorKind.EXECUTOR,
                    payload=PolicyDecidedPayload(
                        phase=(
                            PolicyPhase.REDEEM
                            if decision is Admission.REDEEM_ISSUED_PERMIT
                            else PolicyPhase.INITIAL
                        ),
                        effect="allow",
                        reason="policy_allowed",
                        policy_revision=cast(str, entry_revision),
                    ),
                    request_id=entry_request_id,
                )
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
                    "DELETE FROM pending_contents WHERE approval_id ="
                    " (SELECT approval_id FROM permits WHERE permit_id = ?)",
                    (permit_id,),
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


# --- M4.3 operator provisioning and sessions -----------------------------------

_OPERATOR_COLS = "operator_id, display_name, roles, credential_hash, created_at, disabled_at"


@dataclass(frozen=True)
class OperatorRow:
    """Durable operator metadata; the credential hash never leaves the store layer."""

    operator_id: str
    display_name: str
    roles: int
    credential_hash: str
    created_at: int
    disabled_at: int | None


def _operator_row(row: tuple[object, ...]) -> OperatorRow:
    return OperatorRow(
        operator_id=str(row[0]),
        display_name=str(row[1]),
        roles=int(cast(int, row[2])),
        credential_hash=str(row[3]),
        created_at=int(cast(int, row[4])),
        disabled_at=int(cast(int, row[5])) if row[5] is not None else None,
    )


def add_operator(
    store: StateStore, *, operator_id: str, display_name: str, roles: int, credential_hash: str
) -> None:
    """Provision one operator. CLI-only, while the gateway is stopped; no audit
    event exists because provisioning happens outside any boot (ADR-042)."""
    _uuid(operator_id)
    if not 1 <= roles <= 15 or not display_name or len(display_name) > 128:
        raise StoreError(StoreFailure.INVALID_INPUT)
    try:
        with store.write_tx() as conn:
            conn.execute(
                "INSERT INTO operators"
                " (operator_id, display_name, roles, credential_hash, created_at, disabled_at)"
                " VALUES (?, ?, ?, ?, ?, NULL)",
                (operator_id, display_name, roles, credential_hash, store.now_ms()),
            )
    except BaseException as error:
        raise _store_error(error) from None


def disable_operator(store: StateStore, *, operator_id: str) -> int:
    """Disable one operator and revoke every live session in one transaction."""
    operator_id = _uuid(operator_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            cursor = conn.execute(
                "UPDATE operators SET disabled_at = ?"
                " WHERE operator_id = ? AND disabled_at IS NULL",
                (now, operator_id),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.INVALID_INPUT)
            revoked = conn.execute(
                "UPDATE operator_sessions SET revoked_at = ?"
                " WHERE operator_id = ? AND revoked_at IS NULL",
                (now, operator_id),
            ).rowcount
        return int(revoked)
    except BaseException as error:
        raise _store_error(error) from None


def find_operator_by_credential(store: StateStore, *, credential_hash: str) -> OperatorRow | None:
    """Read-only lookup for the login path; never compares plaintext."""
    try:
        with store.read_tx() as conn:
            row = conn.execute(
                f"SELECT {_OPERATOR_COLS} FROM operators WHERE credential_hash = ?",
                (credential_hash,),
            ).fetchone()
        return _operator_row(row) if row is not None else None
    except BaseException as error:
        raise _store_error(error) from None


def get_operator(store: StateStore, *, operator_id: str) -> OperatorRow | None:
    operator_id = _uuid(operator_id)
    try:
        with store.read_tx() as conn:
            row = conn.execute(
                f"SELECT {_OPERATOR_COLS} FROM operators WHERE operator_id = ?", (operator_id,)
            ).fetchone()
        return _operator_row(row) if row is not None else None
    except BaseException as error:
        raise _store_error(error) from None


def insert_operator_session_tx(
    conn: sqlite3.Connection,
    *,
    session_hash: str,
    operator_id: str,
    boot_id: str,
    created_at: int,
    expires_at: int,
) -> None:
    """Insert one operator session row inside the caller's login transaction."""
    conn.execute(
        "INSERT INTO operator_sessions"
        " (session_hash, operator_id, boot_id, created_at, last_seen_at, expires_at, revoked_at)"
        " VALUES (?, ?, ?, ?, ?, ?, NULL)",
        (session_hash, operator_id, boot_id, created_at, created_at, expires_at),
    )


@dataclass(frozen=True)
class SessionAuthentication:
    """A valid, boot-bound operator session after transactional touch."""

    operator_id: str
    roles: int


def authenticate_operator_session(
    store: StateStore, *, session_hash: str, boot_id: str, idle_ms: int
) -> SessionAuthentication:
    """Validate one session token hash and touch activity in one transaction.

    Fails closed on unknown, revoked, disabled, wrong-boot, idle-expired or
    absolute-expired sessions. Expiry is legitimate state: the revocation and
    its audit commit in their own transaction before the failure surfaces,
    never rolled back by the denial they cause.
    """
    boot_id = _uuid(boot_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT s.operator_id, s.created_at, s.last_seen_at, s.expires_at,"
                " s.revoked_at, s.boot_id, o.roles, o.disabled_at"
                " FROM operator_sessions s JOIN operators o USING (operator_id)"
                " WHERE s.session_hash = ?",
                (session_hash,),
            ).fetchone()
            if row is None or row[4] is not None or row[5] != boot_id or row[7] is not None:
                raise StoreError(StoreFailure.INVALID_INPUT)
            idle_deadline = int(cast(int, row[2])) + idle_ms
            absolute_deadline = min(
                int(cast(int, row[3])), int(cast(int, row[1])) + 8 * 60 * 60 * 1000
            )
            if now >= idle_deadline or now >= absolute_deadline:
                conn.execute(
                    "UPDATE operator_sessions SET revoked_at = ?"
                    " WHERE session_hash = ? AND revoked_at IS NULL",
                    (now, session_hash),
                )
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.OPERATOR_SESSION_EXPIRED,
                    actor_kind=ActorKind.OPERATOR,
                    payload=EmptyPayload(),
                    actor_id=str(row[0]),
                )
                pass  # expiry commits here; the denial surfaces after the block
            else:
                conn.execute(
                    "UPDATE operator_sessions SET last_seen_at = ? WHERE session_hash = ?",
                    (now, session_hash),
                )
                return SessionAuthentication(operator_id=str(row[0]), roles=int(cast(int, row[6])))
    except BaseException as error:
        raise _store_error(error) from None
    # The expiry transaction committed; only now does the denial surface.
    raise StoreError(StoreFailure.INVALID_INPUT)


def revoke_operator_session(store: StateStore, *, session_hash: str, boot_id: str) -> str | None:
    """Logout: revoke one session and audit it in the same transaction."""
    boot_id = _uuid(boot_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT operator_id FROM operator_sessions"
                " WHERE session_hash = ? AND revoked_at IS NULL",
                (session_hash,),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE operator_sessions SET revoked_at = ? WHERE session_hash = ?",
                (now, session_hash),
            )
            append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.OPERATOR_LOGOUT,
                actor_kind=ActorKind.OPERATOR,
                payload=EmptyPayload(),
                actor_id=str(row[0]),
            )
            return str(row[0])
    except BaseException as error:
        raise _store_error(error) from None


# --- M4.3 approval creation (A1) and queries ------------------------------------

PENDING_PER_SESSION_LIMIT: int = 8
PENDING_GLOBAL_LIMIT: int = 64


@dataclass(frozen=True)
class ApprovalCreation:
    """The outcome of one A1 admission transaction."""

    approval_id: str
    deduplicated: bool
    queue_full: str | None = None


@dataclass(frozen=True)
class ApprovalWriteFields:
    """Trusted, already-validated A1 inputs. Identities are never client-supplied."""

    approval_id: str
    boot_id: str
    origin_request_id: str
    intent_hash: str
    intent_mj1: bytes
    gateway_id: str
    agent_id: str
    session_id: str
    workspace_id: str
    workspace_instance_id: str
    resource_kind: str
    resource_path: str
    resource_path_key: str
    policy_revision: str
    tool_fingerprint: str
    tool_set_fingerprint: str
    content_sha256: str
    content_bytes: int
    created_at: int
    expires_at: int


def _expire_overdue_approvals_tx(conn: sqlite3.Connection, *, now: int, boot_id: str) -> int:
    """Admission-time lazy expiry of every overdue pending approval, audited.

    Runs inside the caller's write transaction so caps are always computed over
    live rows only: an overdue row still holding PENDING_APPROVAL can never
    block a fresh submission. Deletion order follows the spec 8.3 guard — the
    approval is terminal first, and a pending approval can never have a permit.
    """
    expired = 0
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
        expired += 1
    return expired


def create_approval(
    store: StateStore, *, fields: ApprovalWriteFields, protected_content: bytes
) -> ApprovalCreation:
    """A1: insert one pending approval and its protected content, atomically audited.

    Caps are enforced inside the same BEGIN IMMEDIATE transaction — never as a
    non-transactional count. A uniqueness race on the partial index resolves to
    the deduplication outcome with its own audit event, not an exception.
    """
    approval_id = _uuid(fields.approval_id)
    boot_id = _uuid(fields.boot_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            # Lazy expiry precedes cap accounting (F3): overdue rows are expired
            # globally — the session scope alone would leave the global cap
            # permanently saturated by stale rows of other sessions.
            _expire_overdue_approvals_tx(conn, now=now, boot_id=boot_id)
            per_session = int(
                conn.execute(
                    "SELECT count(*) FROM approval_requests"
                    " WHERE session_id = ? AND state = 'PENDING_APPROVAL'",
                    (fields.session_id,),
                ).fetchone()[0]
            )
            global_count = int(
                conn.execute(
                    "SELECT count(*) FROM approval_requests WHERE state = 'PENDING_APPROVAL'"
                ).fetchone()[0]
            )
            full: QueueScope | None = None
            if per_session >= PENDING_PER_SESSION_LIMIT:
                full = QueueScope.PER_SESSION
            elif global_count >= PENDING_GLOBAL_LIMIT:
                full = QueueScope.GLOBAL
            if full is not None:
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.APPROVAL_QUEUE_FULL,
                    actor_kind=ActorKind.EXECUTOR,
                    payload=ApprovalQueueFullPayload(scope=full),
                    request_id=fields.origin_request_id,
                )
                return ApprovalCreation(approval_id="", deduplicated=False, queue_full=str(full))
            try:
                conn.execute(
                    "INSERT INTO approval_requests"
                    " (approval_id, boot_id, origin_request_id, intent_hash, intent_mj1,"
                    " gateway_id, agent_id, session_id, workspace_id, workspace_instance_id,"
                    " tool, resource_kind, resource_path, resource_path_key, policy_revision,"
                    " tool_fingerprint, tool_set_fingerprint, content_sha256, content_bytes,"
                    " state, created_at, expires_at, decided_at, decided_by, reason_code)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?, 'write_file',?,?,?,?,?,?,?,?,"
                    " 'PENDING_APPROVAL',?,?,NULL,NULL,NULL)",
                    (
                        approval_id,
                        boot_id,
                        fields.origin_request_id,
                        fields.intent_hash,
                        fields.intent_mj1,
                        fields.gateway_id,
                        fields.agent_id,
                        fields.session_id,
                        fields.workspace_id,
                        fields.workspace_instance_id,
                        fields.resource_kind,
                        fields.resource_path,
                        fields.resource_path_key,
                        fields.policy_revision,
                        fields.tool_fingerprint,
                        fields.tool_set_fingerprint,
                        fields.content_sha256,
                        fields.content_bytes,
                        fields.created_at,
                        fields.expires_at,
                    ),
                )
            except sqlite3.IntegrityError:
                existing = conn.execute(
                    "SELECT approval_id FROM approval_requests"
                    " WHERE session_id = ? AND intent_hash = ? AND state = 'PENDING_APPROVAL'",
                    (fields.session_id, fields.intent_hash),
                ).fetchone()
                if existing is None:
                    raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED) from None
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=AuditEventType.APPROVAL_REQUEST_DEDUPLICATED,
                    actor_kind=ActorKind.EXECUTOR,
                    payload=EmptyPayload(),
                    approval_id=str(existing[0]),
                    request_id=fields.origin_request_id,
                )
                return ApprovalCreation(approval_id=str(existing[0]), deduplicated=True)
            conn.execute(
                "INSERT INTO pending_contents (approval_id, content, content_sha256)"
                " VALUES (?, ?, ?)",
                (approval_id, protected_content, fields.content_sha256),
            )
            append_event(
                conn,
                at=now,
                boot_id=boot_id,
                event_type=AuditEventType.APPROVAL_REQUESTED,
                actor_kind=ActorKind.EXECUTOR,
                payload=EmptyPayload(),
                approval_id=approval_id,
                request_id=fields.origin_request_id,
            )
            return ApprovalCreation(approval_id=approval_id, deduplicated=False)
    except BaseException as error:
        raise _store_error(error) from None


_APPROVAL_DETAIL_COLS = (
    "approval_id",
    "boot_id",
    "origin_request_id",
    "intent_hash",
    "intent_mj1",
    "gateway_id",
    "agent_id",
    "session_id",
    "workspace_id",
    "workspace_instance_id",
    "tool",
    "resource_kind",
    "resource_path",
    "resource_path_key",
    "policy_revision",
    "tool_fingerprint",
    "tool_set_fingerprint",
    "content_sha256",
    "content_bytes",
    "state",
    "created_at",
    "expires_at",
    "decided_at",
    "decided_by",
    "reason_code",
)

_APPROVAL_LIST_COLS = (
    "approval_id",
    "intent_hash",
    "session_id",
    "resource_path",
    "content_sha256",
    "content_bytes",
    "state",
    "created_at",
    "expires_at",
    "decided_at",
    "decided_by",
    "reason_code",
)


def get_approval_row(store: StateStore, *, approval_id: str) -> dict[str, object] | None:
    """Read one approval's full metadata (never content) for the control plane."""
    approval_id = _uuid(approval_id)
    try:
        with store.read_tx() as conn:
            row = conn.execute(
                "SELECT "
                + ", ".join(_APPROVAL_DETAIL_COLS)
                + " FROM approval_requests WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        if row is None:
            return None
        return dict(zip(_APPROVAL_DETAIL_COLS, row, strict=True))
    except BaseException as error:
        raise _store_error(error) from None


def list_approval_rows(
    store: StateStore, *, state: str | None, after: str | None, limit: int
) -> list[dict[str, object]]:
    """List approval metadata, newest-first after an optional cursor; no content."""
    if state is not None and state not in (
        "PENDING_APPROVAL",
        "APPROVED",
        "REJECTED",
        "EXPIRED",
        "CANCELLED",
    ):
        raise StoreError(StoreFailure.INVALID_INPUT)
    if not 1 <= limit <= 500:
        raise StoreError(StoreFailure.INVALID_INPUT)
    query = "SELECT " + ", ".join(_APPROVAL_LIST_COLS) + " FROM approval_requests"
    clauses: list[str] = []
    params: list[object] = []
    if state is not None:
        clauses.append("state = ?")
        params.append(state)
    if after is not None:
        clauses.append(
            "created_at < (SELECT created_at FROM approval_requests WHERE approval_id = ?)"
        )
        params.append(_uuid(after))
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY created_at DESC, approval_id DESC LIMIT ?"
    params.append(limit)
    try:
        with store.read_tx() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(zip(_APPROVAL_LIST_COLS, row, strict=True)) for row in rows]
    except BaseException as error:
        raise _store_error(error) from None


def get_pending_content_row(store: StateStore, *, approval_id: str) -> tuple[bytes, str] | None:
    """Return the stored protected blob and recorded digest for one approval."""
    approval_id = _uuid(approval_id)
    try:
        with store.read_tx() as conn:
            row = conn.execute(
                "SELECT content, content_sha256 FROM pending_contents WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        if row is None:
            return None
        return bytes(row[0]), str(row[1])
    except BaseException as error:
        raise _store_error(error) from None


# --- M4.3 approval decisions (A2/A3), permit queries and restart sweep -----------


def _content_retrieval_payload() -> ControlReadPayload:
    """The one payload that records a successful pending-content retrieval."""
    return ControlReadPayload(resource=ControlResource.APPROVAL_CONTENT, result_count=1)


def record_content_retrieval(
    store: StateStore, *, approval_id: str, operator_id: str, boot_id: str
) -> None:
    """Durably record that one operator was served one approval's content.

    This event is the evidence A2 requires (ADR-058): a ``control_read`` of
    ``approval_content`` carrying the approval, the operator and the boot. It
    is appended only after the caller unprotected the content and verified its
    digest, and it must commit before the content is returned: if it cannot be
    written, nothing was retrieved. It records that the content was served to
    the operator's session — never that a human read or understood it.
    """
    approval_id, operator_id, boot_id = _uuid(approval_id), _uuid(operator_id), _uuid(boot_id)
    try:
        with store.write_tx() as conn:
            row = conn.execute(
                "SELECT 1 FROM approval_requests WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise StoreError(StoreFailure.INVALID_INPUT)
            append_event(
                conn,
                at=store.now_ms(),
                boot_id=boot_id,
                event_type=AuditEventType.CONTROL_READ,
                actor_kind=ActorKind.OPERATOR,
                payload=_content_retrieval_payload(),
                actor_id=operator_id,
                approval_id=approval_id,
            )
    except BaseException as error:
        raise _store_error(error) from None


def _content_retrieval_recorded(
    conn: sqlite3.Connection, *, approval_id: str, operator_id: str
) -> bool:
    """Whether this operator retrieved exactly this approval's content this boot.

    Every column that matters is bound: the event type and the exact canonical
    payload separate a content retrieval from every other read (metadata views
    carry a different resource and no approval id); ``approval_id`` separates
    approvals; ``actor_id`` separates operators; and the boot must be the
    approval's own boot, so nothing recorded before a restart counts. Pending
    content is immutable per approval, so a retrieval of this approval is a
    retrieval of the content being decided.
    """
    payload = canonical.canonical_mj1(_content_retrieval_payload().model_dump(mode="json"))
    row = conn.execute(
        "SELECT 1 FROM audit_events e JOIN approval_requests a ON a.approval_id = e.approval_id"
        " WHERE e.approval_id = ? AND e.event_type = 'control_read'"
        " AND e.actor_kind = 'operator' AND e.actor_id = ?"
        " AND e.boot_id = a.boot_id AND e.payload_mj1 = ? LIMIT 1",
        (approval_id, operator_id, payload),
    ).fetchone()
    return row is not None


@dataclass(frozen=True)
class PermitInsertFields:
    """Trusted inputs for the single permit an A2 approval may create."""

    permit_id: str
    binding_digest: str
    secret_hash: str
    issued_at: int
    expires_at: int


def approve_approval(
    store: StateStore,
    *,
    approval_id: str,
    operator_id: str,
    permit: PermitInsertFields,
) -> None:
    """A2 success path: one transaction decides the approval and issues the permit.

    The conditional UPDATE is the race authority: anything other than exactly
    one row transitioning out of PENDING_APPROVAL is an illegal transition and
    rolls back, so two simultaneous decisions can never produce two permits.
    Echo verification, expiry and staleness are the service layer's job; this
    transaction additionally re-checks expiry against the database clock and
    requires the deciding operator's recorded retrieval of this approval's
    content (ADR-058) — the authoritative check, not the HTTP route.
    """
    approval_id = _uuid(approval_id)
    operator_id = _uuid(operator_id)
    permit_id = _uuid(permit.permit_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            cursor = conn.execute(
                "UPDATE approval_requests SET state = 'APPROVED', decided_at = ?, decided_by = ?"
                " WHERE approval_id = ? AND state = 'PENDING_APPROVAL' AND expires_at > ?",
                (now, operator_id, approval_id, now),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            # ADR-058: inside the deciding transaction, so the evidence and
            # the decision are judged against the same durable state. A miss
            # rolls the transition back; the approval stays pending.
            if not _content_retrieval_recorded(
                conn, approval_id=approval_id, operator_id=operator_id
            ):
                raise StoreError(StoreFailure.CONTENT_NOT_RETRIEVED)
            row = conn.execute(
                "SELECT boot_id, intent_hash, gateway_id, agent_id, session_id, workspace_id,"
                " workspace_instance_id, tool, tool_fingerprint, tool_set_fingerprint,"
                " policy_revision FROM approval_requests WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
            # Spec 8.3: review content is deliberately retained while the permit
            # is live. It is deleted only when the permit reaches a terminal
            # state (expiry, revocation), never here.
            conn.execute(
                "INSERT INTO permits"
                " (permit_id, approval_id, boot_id, intent_hash, binding_digest, secret_hash,"
                " gateway_id, agent_id, session_id, workspace_id, workspace_instance_id, tool,"
                " tool_fingerprint, tool_set_fingerprint, policy_revision, issued_at, expires_at,"
                " state, state_changed_at, terminal_reason)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'ISSUED', ?, NULL)",
                (
                    permit_id,
                    approval_id,
                    row[0],
                    row[1],
                    permit.binding_digest,
                    permit.secret_hash,
                    row[2],
                    row[3],
                    row[4],
                    row[5],
                    row[6],
                    row[7],
                    row[8],
                    row[9],
                    row[10],
                    permit.issued_at,
                    permit.expires_at,
                    now,
                ),
            )
            append_event(
                conn,
                at=now,
                boot_id=str(row[0]),
                event_type=AuditEventType.APPROVAL_GRANTED,
                actor_kind=ActorKind.OPERATOR,
                payload=EmptyPayload(),
                actor_id=operator_id,
                approval_id=approval_id,
            )
            audit_seq = append_event(
                conn,
                at=now,
                boot_id=str(row[0]),
                event_type=AuditEventType.PERMIT_ISSUED,
                actor_kind=ActorKind.OPERATOR,
                payload=EmptyPayload(),
                actor_id=operator_id,
                approval_id=approval_id,
                permit_id=permit_id,
            )
            conn.execute(
                "INSERT INTO permit_transitions"
                " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason, audit_seq)"
                " VALUES (?, NULL, 'ISSUED', ?, 'operator', ?, NULL, ?)",
                (permit_id, now, operator_id, audit_seq),
            )
    except BaseException as error:
        raise _store_error(error) from None


def reject_approval(
    store: StateStore,
    *,
    approval_id: str,
    operator_id: str,
    reason: RejectReason,
) -> None:
    """A3: terminal rejection with a closed reason, content deletion and audit,
    atomically. Only a live pending approval can transition; anything else is an
    illegal transition and the whole transaction rolls back."""
    approval_id = _uuid(approval_id)
    operator_id = _uuid(operator_id)
    if type(reason) is not RejectReason:
        raise StoreError(StoreFailure.INVALID_INPUT)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            cursor = conn.execute(
                "UPDATE approval_requests"
                " SET state = 'REJECTED', decided_at = ?, decided_by = ?, reason_code = ?"
                " WHERE approval_id = ? AND state = 'PENDING_APPROVAL' AND expires_at > ?",
                (now, operator_id, str(reason), approval_id, now),
            )
            if cursor.rowcount != 1:
                raise StoreError(StoreFailure.ILLEGAL_TRANSITION)
            boot = conn.execute(
                "SELECT boot_id FROM approval_requests WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if boot is None:
                raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
            conn.execute("DELETE FROM pending_contents WHERE approval_id = ?", (approval_id,))
            append_event(
                conn,
                at=now,
                boot_id=str(boot[0]),
                event_type=AuditEventType.APPROVAL_REJECTED,
                actor_kind=ActorKind.OPERATOR,
                payload=ApprovalRejectedPayload(reason=reason),
                actor_id=operator_id,
                approval_id=approval_id,
            )
    except BaseException as error:
        raise _store_error(error) from None


def cancel_prior_boot_rows(store: StateStore, *, boot_id: str) -> tuple[int, int]:
    """A5 restart sweep: cancel prior-boot pending approvals, revoke their permits.

    Every prior PENDING_APPROVAL becomes CANCELLED/boot_changed and every prior
    ISSUED permit becomes REVOKED/boot_changed, each with its own audited
    transition inside one transaction. The current boot is never touched.
    Returns (cancelled_approvals, revoked_permits).
    """
    boot_id = _uuid(boot_id)
    now = store.now_ms()
    cancelled = 0
    revoked = 0
    try:
        with store.write_tx() as conn:
            for row in conn.execute(
                "SELECT approval_id, boot_id FROM approval_requests"
                " WHERE state = 'PENDING_APPROVAL' AND boot_id != ?",
                (boot_id,),
            ).fetchall():
                cursor = conn.execute(
                    "UPDATE approval_requests SET state = 'CANCELLED', reason_code = ?"
                    " WHERE approval_id = ? AND state = 'PENDING_APPROVAL'",
                    (str(CancelReason.BOOT_CHANGED), row[0]),
                )
                if cursor.rowcount != 1:
                    raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
                conn.execute("DELETE FROM pending_contents WHERE approval_id = ?", (row[0],))
                append_event(
                    conn,
                    at=now,
                    boot_id=str(row[1]),
                    event_type=AuditEventType.APPROVAL_CANCELLED,
                    actor_kind=ActorKind.SYSTEM,
                    payload=ApprovalCancelledPayload(reason=CancelReason.BOOT_CHANGED),
                    approval_id=str(row[0]),
                )
                cancelled += 1
            for row in conn.execute(
                "SELECT permit_id, boot_id FROM permits WHERE state = 'ISSUED' AND boot_id != ?",
                (boot_id,),
            ).fetchall():
                cursor = conn.execute(
                    "UPDATE permits SET state = 'REVOKED', state_changed_at = ?,"
                    " terminal_reason = ? WHERE permit_id = ? AND state = 'ISSUED'",
                    (now, str(RevokeReason.BOOT_CHANGED), row[0]),
                )
                if cursor.rowcount != 1:
                    raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
                audit_seq = append_event(
                    conn,
                    at=now,
                    boot_id=str(row[1]),
                    event_type=AuditEventType.PERMIT_REVOKED,
                    actor_kind=ActorKind.SYSTEM,
                    payload=PermitRevokedPayload(reason=RevokeReason.BOOT_CHANGED),
                    permit_id=str(row[0]),
                )
                conn.execute(
                    "DELETE FROM pending_contents WHERE approval_id ="
                    " (SELECT approval_id FROM permits WHERE permit_id = ?)",
                    (row[0],),
                )
                conn.execute(
                    "INSERT INTO permit_transitions"
                    " (permit_id, from_state, to_state, at, actor_kind, actor_id, reason,"
                    " audit_seq) VALUES (?, 'ISSUED', 'REVOKED', ?, 'system', NULL, ?, ?)",
                    (row[0], now, str(RevokeReason.BOOT_CHANGED), audit_seq),
                )
                revoked += 1
        return cancelled, revoked
    except BaseException as error:
        raise _store_error(error) from None


_PERMIT_COLS = (
    "permit_id",
    "approval_id",
    "boot_id",
    "intent_hash",
    "binding_digest",
    "gateway_id",
    "agent_id",
    "session_id",
    "workspace_id",
    "workspace_instance_id",
    "tool",
    "tool_fingerprint",
    "tool_set_fingerprint",
    "policy_revision",
    "issued_at",
    "expires_at",
    "state",
    "state_changed_at",
    "terminal_reason",
)


# --- M4.4 executor-path audit events (spec 12.2, 13.3) ---------------------------------
#
# These events record facts that change no permit or approval state, so each is
# appended in its own write transaction (two related events share one). Every
# function is bound to one event type and one frozen payload model; there is no
# generic event or payload setter. Failure raises a closed StoreError and the
# caller must deny (spec 12.5).


def _append_executor_events(
    store: StateStore,
    *,
    boot_id: str,
    request_id: str | None,
    permit_id: str | None,
    events: tuple[tuple[AuditEventType, AuditPayload], ...],
) -> None:
    boot_id = _uuid(boot_id)
    if request_id is not None:
        request_id = _uuid(request_id)
    if permit_id is not None:
        permit_id = _uuid(permit_id)
    now = store.now_ms()
    try:
        with store.write_tx() as conn:
            for event_type, payload in events:
                append_event(
                    conn,
                    at=now,
                    boot_id=boot_id,
                    event_type=event_type,
                    actor_kind=ActorKind.EXECUTOR,
                    payload=payload,
                    permit_id=permit_id,
                    request_id=request_id,
                )
    except BaseException as error:
        raise _store_error(error) from None


def audit_request_received(
    store: StateStore, *, boot_id: str, request_id: str, payload: RequestReceivedPayload
) -> None:
    """``request_received`` for one revalidated executor request."""
    if type(payload) is not RequestReceivedPayload:
        raise StoreError(StoreFailure.INVALID_INPUT)
    _append_executor_events(
        store,
        boot_id=boot_id,
        request_id=request_id,
        permit_id=None,
        events=((AuditEventType.REQUEST_RECEIVED, payload),),
    )


def audit_request_rejected(
    store: StateStore, *, boot_id: str, request_id: str | None, payload: RequestRejectedPayload
) -> None:
    """``request_rejected``; ``request_id`` is None only when no trusted id exists."""
    if type(payload) is not RequestRejectedPayload:
        raise StoreError(StoreFailure.INVALID_INPUT)
    _append_executor_events(
        store,
        boot_id=boot_id,
        request_id=request_id,
        permit_id=None,
        events=((AuditEventType.REQUEST_REJECTED, payload),),
    )


def audit_policy_decided(
    store: StateStore,
    *,
    boot_id: str,
    request_id: str,
    payload: PolicyDecidedPayload,
    permit_id: str | None = None,
) -> None:
    """``policy_decided`` recorded by the executor (phases ``initial`` and ``pre_io``).

    ``redeem`` is refused here: it is recorded only by ``decide_admission``, in
    the transaction that decides the call redeems.
    """
    if type(payload) is not PolicyDecidedPayload or payload.phase is PolicyPhase.REDEEM:
        raise StoreError(StoreFailure.INVALID_INPUT)
    _append_executor_events(
        store,
        boot_id=boot_id,
        request_id=request_id,
        permit_id=permit_id,
        events=((AuditEventType.POLICY_DECIDED, payload),),
    )


def audit_policy_revision_mismatch(
    store: StateStore,
    *,
    boot_id: str,
    request_id: str,
    mismatch: PolicyRevisionMismatchPayload,
    decision: PolicyDecidedPayload | None = None,
    permit_id: str | None = None,
) -> None:
    """``policy_revision_mismatch``, optionally preceded in the same transaction
    by the ``policy_decided`` event of the evaluation that produced it."""
    if type(mismatch) is not PolicyRevisionMismatchPayload:
        raise StoreError(StoreFailure.INVALID_INPUT)
    if mismatch.observed_revision == mismatch.expected_revision:
        raise StoreError(StoreFailure.INVALID_INPUT)
    events: tuple[tuple[AuditEventType, AuditPayload], ...] = (
        (AuditEventType.POLICY_REVISION_MISMATCH, mismatch),
    )
    if decision is not None:
        if type(decision) is not PolicyDecidedPayload or decision.phase is not mismatch.phase:
            raise StoreError(StoreFailure.INVALID_INPUT)
        events = ((AuditEventType.POLICY_DECIDED, decision), *events)
    _append_executor_events(
        store, boot_id=boot_id, request_id=request_id, permit_id=permit_id, events=events
    )


def audit_intent_rejected(
    store: StateStore,
    *,
    boot_id: str,
    request_id: str,
    decision: PolicyDecidedPayload,
    rejection: RequestRejectedPayload,
) -> None:
    """The request-entry Allow and the intent-construction rejection that
    followed it, in one transaction."""
    if type(decision) is not PolicyDecidedPayload or type(rejection) is not RequestRejectedPayload:
        raise StoreError(StoreFailure.INVALID_INPUT)
    _append_executor_events(
        store,
        boot_id=boot_id,
        request_id=request_id,
        permit_id=None,
        events=(
            (AuditEventType.POLICY_DECIDED, decision),
            (AuditEventType.REQUEST_REJECTED, rejection),
        ),
    )


def get_permit_redemption_row(store: StateStore, *, permit_id: str) -> dict[str, object] | None:
    """Redemption-time verification fields for the permit service ONLY (M4.4).

    Unlike the control-plane query this selects ``secret_hash`` and
    ``binding_digest`` — never for display, only for in-process recomputation
    inside the redemption path. It must never be wired to any API surface.
    """
    columns = (
        "permit_id",
        "state",
        "boot_id",
        "intent_hash",
        "binding_digest",
        "secret_hash",
        "policy_revision",
        "tool_fingerprint",
        "tool_set_fingerprint",
        "workspace_instance_id",
        "expires_at",
    )
    permit_id = _uuid(permit_id)
    try:
        with store.read_tx() as conn:
            row = conn.execute(
                "SELECT " + ", ".join(columns) + " FROM permits WHERE permit_id = ?",
                (permit_id,),
            ).fetchone()
        if row is None:
            return None
        return dict(zip(columns, row, strict=True))
    except BaseException as error:
        raise _store_error(error) from None


def get_permit_row(store: StateStore, *, permit_id: str) -> dict[str, object] | None:
    """Permit metadata for the control plane. ``secret_hash`` is never selected."""
    permit_id = _uuid(permit_id)
    try:
        with store.read_tx() as conn:
            row = conn.execute(
                "SELECT " + ", ".join(_PERMIT_COLS) + " FROM permits WHERE permit_id = ?",
                (permit_id,),
            ).fetchone()
        if row is None:
            return None
        return dict(zip(_PERMIT_COLS, row, strict=True))
    except BaseException as error:
        raise _store_error(error) from None


def list_permit_rows(
    store: StateStore, *, state: str | None, limit: int
) -> list[dict[str, object]]:
    """List permit metadata; never selects ``secret_hash``."""
    if state is not None and state not in (
        "ISSUED",
        "REDEEMING",
        "COMMITTED",
        "FAILED",
        "INDETERMINATE",
        "EXPIRED",
        "REVOKED",
    ):
        raise StoreError(StoreFailure.INVALID_INPUT)
    if not 1 <= limit <= 500:
        raise StoreError(StoreFailure.INVALID_INPUT)
    query = "SELECT " + ", ".join(_PERMIT_COLS) + " FROM permits"
    params: list[object] = []
    if state is not None:
        query += " WHERE state = ?"
        params.append(state)
    query += " ORDER BY issued_at DESC, permit_id DESC LIMIT ?"
    params.append(limit)
    try:
        with store.read_tx() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(zip(_PERMIT_COLS, row, strict=True)) for row in rows]
    except BaseException as error:
        raise _store_error(error) from None


def list_audit_rows(store: StateStore, *, after_seq: int, limit: int) -> list[dict[str, object]]:
    """Audit events after a sequence cursor; payloads are already redacted MJ1."""
    if after_seq < 0 or not 1 <= limit <= 500:
        raise StoreError(StoreFailure.INVALID_INPUT)
    cols = (
        "seq",
        "event_id",
        "at",
        "boot_id",
        "event_type",
        "actor_kind",
        "actor_id",
        "approval_id",
        "permit_id",
        "request_id",
        "payload_mj1",
        "prev_hash",
        "event_hash",
    )
    try:
        with store.read_tx() as conn:
            rows = conn.execute(
                "SELECT " + ", ".join(cols) + " FROM audit_events WHERE seq > ?"
                " ORDER BY seq LIMIT ?",
                (after_seq, limit),
            ).fetchall()
        result: list[dict[str, object]] = []
        for row in rows:
            item = dict(zip(cols, row, strict=True))
            item["payload_mj1"] = bytes(row[10]).decode("utf-8", errors="strict")
            result.append(item)
        return result
    except (UnicodeDecodeError, sqlite3.Error) as error:
        raise _store_error(error) from None
    except BaseException as error:
        raise _store_error(error) from None
