"""Append-only, hash-chained audit events (M4.1, spec section 12).

Security-sensitive. The chain is unkeyed in Milestone 4 (D-7): it detects accidental
corruption and naive edits, not a full rewrite by a same-user attacker. Every event
is a typed, frozen payload serialized with MJ1; the event hash covers the raw
previous-hash bytes concatenated with the canonical event document through the
single domain-separated helper ``canonical.audit_event_digest``. No secret, token,
credential or write content ever enters a payload (spec 12.4).
"""

import sqlite3
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Final, Literal, Self
from uuid import uuid4

from pydantic import Field, StringConstraints, TypeAdapter, ValidationError, model_validator

from miku.domain import canonical
from miku.domain.models import DecisionEffect, DecisionReason, Identifier, Revision, StrictModel
from miku.domain.permits import (
    AttemptError,
    CancelReason,
    Digest,
    IntentResource,
    OutcomeSource,
    PermitUnavailableReason,
    RevokeReason,
)


class AuditEventType(StrEnum):
    """The closed event vocabulary of spec section 12.2."""

    BOOT_STARTED = "boot_started"
    BOOT_STOPPED = "boot_stopped"
    RECOVERY_STARTED = "recovery_started"
    RECOVERY_COMPLETED = "recovery_completed"
    WORKSPACE_INSTANCE_REGISTERED = "workspace_instance_registered"
    WORKSPACE_INSTANCE_MISMATCH = "workspace_instance_mismatch"
    TOOL_FINGERPRINTS_VERIFIED = "tool_fingerprints_verified"
    TOOL_FINGERPRINT_MISMATCH = "tool_fingerprint_mismatch"
    REQUEST_RECEIVED = "request_received"
    REQUEST_REJECTED = "request_rejected"
    POLICY_DECIDED = "policy_decided"
    POLICY_REVISION_MISMATCH = "policy_revision_mismatch"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_REQUEST_DEDUPLICATED = "approval_request_deduplicated"
    APPROVAL_QUEUE_FULL = "approval_queue_full"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_REJECTED = "approval_rejected"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_CANCELLED = "approval_cancelled"
    PERMIT_ISSUED = "permit_issued"
    PERMIT_RESERVED = "permit_reserved"
    PERMIT_UNAVAILABLE = "permit_unavailable"
    PERMIT_EXPIRED = "permit_expired"
    PERMIT_REVOKED = "permit_revoked"
    REVOKE_TOO_LATE = "revoke_too_late"
    COMMIT_ISSUED = "commit_issued"
    EXECUTION_COMMITTED = "execution_committed"
    EXECUTION_FAILED = "execution_failed"
    EXECUTION_INDETERMINATE = "execution_indeterminate"
    ATTEMPT_ANNOTATED = "attempt_annotated"
    STAGING_ORPHAN_FOUND = "staging_orphan_found"
    STAGING_ORPHAN_DELETED = "staging_orphan_deleted"
    OPERATOR_LOGIN_SUCCEEDED = "operator_login_succeeded"
    OPERATOR_LOGIN_FAILED = "operator_login_failed"
    OPERATOR_LOGOUT = "operator_logout"
    OPERATOR_SESSION_EXPIRED = "operator_session_expired"
    OPERATOR_ACCESS_DENIED = "operator_access_denied"
    AUDIT_VERIFIED = "audit_verified"
    CONTROL_READ = "control_read"
    AUDIT_VERIFY_FAILED = "audit_verify_failed"


class ActorKind(StrEnum):
    EXECUTOR = "executor"
    OPERATOR = "operator"
    SYSTEM = "system"
    RECOVERY = "recovery"


# --- Typed payloads. Empty payloads are deliberate: the row columns already carry
# the bound identity, and nothing beyond the closed fields below may be audited. ---


class EmptyPayload(StrictModel):
    """An intentionally empty event payload."""


class BootStartedPayload(StrictModel):
    gateway_id: str
    workspace_id: str
    workspace_instance_id: str
    policy_revision: str
    tool_set_fingerprint: str


class RecoveryStartedPayload(StrictModel):
    """The current boot began reconciling one unclean prior boot."""

    prior_boot_id: str


class RecoveryCompletedPayload(StrictModel):
    """The current boot completed reconciliation of one unclean prior boot."""

    prior_boot_id: str


class StagingOrphanFoundPayload(StrictModel):
    """Safe location metadata for an unknown staging-like workspace file."""

    parent_path: str
    name: str
    size: int
    file_id: str


class AttemptAnnotationReason(StrEnum):
    """Closed recovery annotations that never alter a terminal outcome."""

    UNSAFE_STAGING_ENTRY = "unsafe_staging_entry"
    STAGING_CLEANUP_FAILED = "staging_cleanup_failed"
    TARGET_UNINSPECTED = "target_uninspected"
    STAGING_UNINSPECTED = "staging_uninspected"
    # Write-ahead staging deletion (ADR-052 amendment). The intent is durable
    # before the irreversible delete and never claims that a deletion happened;
    # ``staging_orphan_deleted`` is appended only after this process observed
    # its own delete-by-handle succeed.
    STAGING_DELETION_INTENDED = "staging_deletion_intended"
    # A later recovery found the intended object absent: Miku may have deleted
    # it, but the deletion cannot be attributed, so no deletion is claimed.
    STAGING_DELETION_UNCONFIRMED = "staging_deletion_unconfirmed"
    # A later recovery found a different object, or an uninspectable entry, at
    # the recorded name: nothing was deleted and the disposition is unresolved.
    STAGING_DELETION_UNRESOLVED = "staging_deletion_unresolved"


class OperatorAnnotationReason(StrEnum):
    """Closed operator reconciliation annotations for INDETERMINATE attempts.

    Deliberately separate from ``AttemptAnnotationReason``: recovery reasons
    describe staging-cleanup evidence produced by the recovery machine itself,
    while operator reasons record a human's manual reconciliation assessment.
    The vocabularies never mix so the actor of an annotation is unambiguous
    even if the actor column is ignored. An operator annotation is audit-only:
    it never alters the attempt, the permit, or any filesystem state (D5).
    """

    # The operator inspected the target; the write outcome is correct and
    # complete as the approved intent required. No further action needed.
    TARGET_VERIFIED_CORRECT = "target_verified_correct"
    # The operator inspected the target; its content is absent, partial, or
    # otherwise not what the approved intent required.
    TARGET_VERIFIED_INCORRECT = "target_verified_incorrect"
    # The operator manually restored or cleaned up outside Miku; the system
    # must not treat the workspace as carrying any Miku-managed residue.
    TARGET_RESTORED_MANUALLY = "target_restored_manually"
    # The operator investigated and deliberately took no action; the record
    # exists so the unreconciled outcome is visibly acknowledged, not silent.
    INVESTIGATED_NO_ACTION = "investigated_no_action"


class AttemptAnnotatedPayload(StrictModel):
    """A closed annotation attached to one execution attempt.

    Recovery annotations carry ``AttemptAnnotationReason`` with actor
    RECOVERY; operator annotations carry ``OperatorAnnotationReason`` with
    actor OPERATOR. The two vocabularies are disjoint by construction.
    """

    attempt_id: str
    reason: AttemptAnnotationReason | OperatorAnnotationReason


class StagingOrphanDeletedPayload(StrictModel):
    """A recorded staging file was deleted for the linked attempt."""

    attempt_id: str


class ApprovalCancelledPayload(StrictModel):
    reason: CancelReason


class PermitUnavailablePayload(StrictModel):
    reason: PermitUnavailableReason


class PermitRevokedPayload(StrictModel):
    reason: RevokeReason


class PermitReservedPayload(StrictModel):
    attempt_id: str


class CommitIssuedPayload(StrictModel):
    attempt_id: str


class ExecutionCommittedPayload(StrictModel):
    attempt_id: str
    outcome_source: OutcomeSource


class ExecutionFailedPayload(StrictModel):
    attempt_id: str
    outcome_source: OutcomeSource
    error_code: AttemptError


class ExecutionIndeterminatePayload(StrictModel):
    attempt_id: str
    outcome_source: OutcomeSource


# --- M4.4 executor-path events (spec 12.2, 13.3) -------------------------------------


class PolicyPhase(StrEnum):
    """Which Cedar evaluation a decision event records.

    ``initial``: the request-entry evaluation of a call that does not redeem a
    permit. ``redeem``: the request-entry evaluation of a call whose admission
    decision, taken in the same transaction as this event, is to redeem an
    issued permit. ``pre_io``: the evaluation in the executor's pre-I/O
    ``authorize()`` callback, after workspace handles are open.
    """

    INITIAL = "initial"
    REDEEM = "redeem"
    PRE_IO = "pre_io"


class RevisionMismatchReason(StrEnum):
    """Which revision comparison failed."""

    # Request-entry revision differs from the composition-fixed boot revision.
    BOOT_REVISION_MISMATCH = "boot_revision_mismatch"
    # Pre-I/O revision differs from the request-entry revision of the same call.
    EVALUATION_REVISION_DRIFT = "evaluation_revision_drift"


class RequestRejectStage(StrEnum):
    """Where validation stopped a request before any protected execution."""

    # The executor could not revalidate its input; no trusted request id exists.
    REQUEST = "request"
    # Executor checks after receipt: workspace, path, content, size, deadline.
    VALIDATION = "validation"
    # Canonical intent construction at the permit gate.
    INTENT = "intent"


class RequestRejectCode(StrEnum):
    """The closed subset of ``FailureCode`` a validation rejection can carry."""

    INVALID_REQUEST = "invalid_request"
    INVALID_PATH = "invalid_path"
    INVALID_CONTENT = "invalid_content"
    LIMIT_EXCEEDED = "limit_exceeded"
    WORKSPACE_MISMATCH = "workspace_mismatch"
    EXECUTION_TIMEOUT = "execution_timeout"


ABSENT_REVISION: Final = "absent"
"""Closed marker for a decision the policy engine returned without a revision
(for example deny-all, or a fail-closed engine error). The audit hash format
(``miku-audit/1`` over MJ1) admits no ``null``, and this marker can never be
mistaken for a revision, which must match ``sha256:<64 hex>``."""


class RequestReceivedPayload(StrictModel):
    """A revalidated request entered the executor. Trusted identities only:
    no arguments, path or content are recorded (spec 12.4)."""

    tool: Literal["list_files", "read_file", "write_file"]
    gateway_id: Identifier
    agent_id: Identifier
    session_id: Identifier
    workspace_id: Identifier


class RequestRejectedPayload(StrictModel):
    """Validation stopped the request; the closed code is the only detail."""

    stage: RequestRejectStage
    code: RequestRejectCode


class PolicyDecidedPayload(StrictModel):
    """One Cedar evaluation that actually returned a decision."""

    phase: PolicyPhase
    effect: DecisionEffect
    reason: DecisionReason
    policy_revision: Revision | Literal["absent"]
    # Omit rather than serialize null: earlier MJ1 records must round-trip unchanged.
    intent_hash: Digest | None = Field(default=None, exclude_if=lambda value: value is None)
    resource: IntentResource | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def validate_resource_binding(self) -> Self:
        """Legacy decisions can omit the target, but a target requires an initial digest."""
        if self.resource is not None and (
            self.phase is not PolicyPhase.INITIAL or self.intent_hash is None
        ):
            raise ValueError("resource requires an initial decision with an intent hash")
        return self


class PolicyRevisionMismatchPayload(StrictModel):
    """An observed revision comparison failure; both revisions are real values."""

    phase: PolicyPhase
    reason: RevisionMismatchReason
    expected_revision: Revision
    observed_revision: Revision


class WorkspaceMismatchReason(StrEnum):
    """Why a boot's workspace does not match the durable registry (M4.2)."""

    IDENTITY_MISMATCH = "identity_mismatch"
    PATH_MISMATCH = "path_mismatch"
    IDENTITY_AND_PATH_MISMATCH = "identity_and_path_mismatch"


class WorkspaceInstanceRegisteredPayload(StrictModel):
    """A verified workspace instance was recorded for the first time (M4.2)."""

    workspace_id: str
    workspace_instance_id: str


class WorkspaceInstanceMismatchPayload(StrictModel):
    """Startup refused a replaced, recreated or moved workspace (M4.2).

    Digests only: the registry row already holds the recorded path durably, and
    the operator knows the configured path; neither needs to be repeated here.
    """

    workspace_id: str
    reason: WorkspaceMismatchReason
    registered_instance_id: str
    actual_instance_id: str


class ToolFingerprintsVerifiedPayload(StrictModel):
    """The advertised and enforced tool contracts match the trusted manifest."""

    tool_set_fingerprint: str


class ToolFingerprintMismatchPayload(StrictModel):
    """Startup refused because the live contract differs from the manifest."""

    expected_tool_set_fingerprint: str
    actual_tool_set_fingerprint: str
    mismatched_tools: tuple[str, ...]


class ChainFailure(StrEnum):
    GENESIS_MISMATCH = "genesis_mismatch"
    SEQUENCE_GAP = "sequence_gap"
    PREV_HASH_MISMATCH = "prev_hash_mismatch"
    EVENT_HASH_MISMATCH = "event_hash_mismatch"
    PAYLOAD_INVALID = "payload_invalid"
    EVENT_TYPE_UNKNOWN = "event_type_unknown"


class QueueScope(StrEnum):
    """Which pending-approval cap rejected an approval creation."""

    PER_SESSION = "per_session"
    GLOBAL = "global"


class ApprovalQueueFullPayload(StrictModel):
    """A1 refused because a pending cap was reached; nothing was created."""

    scope: QueueScope


class RejectReason(StrEnum):
    """Closed operator rejection reasons for A3 (ADR-043)."""

    CONTENT_UNSAFE = "content_unsafe"
    PATH_UNSAFE = "path_unsafe"
    INTENT_SUSPICIOUS = "intent_suspicious"
    NO_LONGER_NEEDED = "no_longer_needed"
    OTHER = "other"


class ApprovalRejectedPayload(StrictModel):
    """A3 terminal rejection; the reason is a closed code, never free text."""

    reason: RejectReason


class LoginFailureReason(StrEnum):
    """Why an operator credential exchange failed."""

    UNKNOWN_CREDENTIAL = "unknown_credential"
    OPERATOR_DISABLED = "operator_disabled"
    RATE_LIMITED = "rate_limited"


class OperatorLoginFailedPayload(StrictModel):
    """Login failure summary; the credential itself is never recorded."""

    reason: LoginFailureReason


class ControlCapability(StrEnum):
    """The closed set of control-plane capabilities a role can be checked for."""

    VIEW_METADATA = "view_metadata"
    READ_CONTENT = "read_content"
    DECIDE_APPROVAL = "decide_approval"
    REVOKE_PERMIT = "revoke_permit"
    READ_AUDIT = "read_audit"
    VERIFY_AUDIT = "verify_audit"
    ANNOTATE_ATTEMPT = "annotate_attempt"


class OperatorAccessDeniedPayload(StrictModel):
    """An authenticated operator lacked the capability an endpoint requires."""

    capability: ControlCapability


class ControlResource(StrEnum):
    """The closed set of control-plane resources a successful read can touch."""

    STATUS = "status"
    APPROVALS = "approvals"
    APPROVAL = "approval"
    APPROVAL_CONTENT = "approval_content"
    PERMITS = "permits"
    AUDIT = "audit"


class ControlReadPayload(StrictModel):
    """Successful control-plane read summary (ADR-044); count only, no content."""

    resource: ControlResource
    result_count: int


class AuditVerifyFailedPayload(StrictModel):
    """On-demand chain verification failed; the failing point, never payloads."""

    seq: int
    reason: ChainFailure


AuditPayload = (
    EmptyPayload
    | BootStartedPayload
    | RecoveryStartedPayload
    | RecoveryCompletedPayload
    | StagingOrphanFoundPayload
    | StagingOrphanDeletedPayload
    | AttemptAnnotatedPayload
    | ApprovalCancelledPayload
    | PermitUnavailablePayload
    | PermitRevokedPayload
    | PermitReservedPayload
    | RequestReceivedPayload
    | RequestRejectedPayload
    | PolicyDecidedPayload
    | PolicyRevisionMismatchPayload
    | CommitIssuedPayload
    | ExecutionCommittedPayload
    | ExecutionFailedPayload
    | ExecutionIndeterminatePayload
    | WorkspaceInstanceRegisteredPayload
    | WorkspaceInstanceMismatchPayload
    | ToolFingerprintsVerifiedPayload
    | ToolFingerprintMismatchPayload
    | ApprovalQueueFullPayload
    | ApprovalRejectedPayload
    | OperatorLoginFailedPayload
    | OperatorAccessDeniedPayload
    | ControlReadPayload
    | AuditVerifyFailedPayload
)

# Only the event types on paths that exist in M4.1 have payload models. Appending
# any other type is rejected; later milestones extend this mapping together with
# the paths that produce those events, exactly as spec 12.8 requires.
PAYLOAD_MODELS: dict[AuditEventType, type[AuditPayload]] = {
    AuditEventType.BOOT_STARTED: BootStartedPayload,
    AuditEventType.BOOT_STOPPED: EmptyPayload,
    AuditEventType.RECOVERY_STARTED: RecoveryStartedPayload,
    AuditEventType.RECOVERY_COMPLETED: RecoveryCompletedPayload,
    AuditEventType.STAGING_ORPHAN_FOUND: StagingOrphanFoundPayload,
    AuditEventType.STAGING_ORPHAN_DELETED: StagingOrphanDeletedPayload,
    AuditEventType.ATTEMPT_ANNOTATED: AttemptAnnotatedPayload,
    AuditEventType.APPROVAL_REQUEST_DEDUPLICATED: EmptyPayload,
    AuditEventType.APPROVAL_EXPIRED: EmptyPayload,
    AuditEventType.APPROVAL_CANCELLED: ApprovalCancelledPayload,
    AuditEventType.PERMIT_RESERVED: PermitReservedPayload,
    AuditEventType.PERMIT_UNAVAILABLE: PermitUnavailablePayload,
    AuditEventType.PERMIT_EXPIRED: EmptyPayload,
    AuditEventType.PERMIT_REVOKED: PermitRevokedPayload,
    AuditEventType.REVOKE_TOO_LATE: EmptyPayload,
    AuditEventType.COMMIT_ISSUED: CommitIssuedPayload,
    AuditEventType.EXECUTION_COMMITTED: ExecutionCommittedPayload,
    AuditEventType.EXECUTION_FAILED: ExecutionFailedPayload,
    AuditEventType.EXECUTION_INDETERMINATE: ExecutionIndeterminatePayload,
    AuditEventType.AUDIT_VERIFIED: EmptyPayload,
    # M4.3 approval decision and operator control-plane events.
    AuditEventType.APPROVAL_REQUESTED: EmptyPayload,
    AuditEventType.APPROVAL_QUEUE_FULL: ApprovalQueueFullPayload,
    AuditEventType.APPROVAL_GRANTED: EmptyPayload,
    AuditEventType.APPROVAL_REJECTED: ApprovalRejectedPayload,
    AuditEventType.PERMIT_ISSUED: EmptyPayload,
    AuditEventType.OPERATOR_LOGIN_SUCCEEDED: EmptyPayload,
    AuditEventType.OPERATOR_LOGIN_FAILED: OperatorLoginFailedPayload,
    AuditEventType.OPERATOR_LOGOUT: EmptyPayload,
    AuditEventType.OPERATOR_SESSION_EXPIRED: EmptyPayload,
    AuditEventType.OPERATOR_ACCESS_DENIED: OperatorAccessDeniedPayload,
    AuditEventType.CONTROL_READ: ControlReadPayload,
    AuditEventType.AUDIT_VERIFY_FAILED: AuditVerifyFailedPayload,
    # M4.2 startup-integrity events.
    AuditEventType.WORKSPACE_INSTANCE_REGISTERED: WorkspaceInstanceRegisteredPayload,
    AuditEventType.WORKSPACE_INSTANCE_MISMATCH: WorkspaceInstanceMismatchPayload,
    AuditEventType.TOOL_FINGERPRINTS_VERIFIED: ToolFingerprintsVerifiedPayload,
    AuditEventType.TOOL_FINGERPRINT_MISMATCH: ToolFingerprintMismatchPayload,
    # M4.4 executor-path events.
    AuditEventType.REQUEST_RECEIVED: RequestReceivedPayload,
    AuditEventType.REQUEST_REJECTED: RequestRejectedPayload,
    AuditEventType.POLICY_DECIDED: PolicyDecidedPayload,
    AuditEventType.POLICY_REVISION_MISMATCH: PolicyRevisionMismatchPayload,
}

_UuidText = TypeAdapter(
    Annotated[
        str,
        StringConstraints(
            pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        ),
    ]
)
_ShortId = TypeAdapter(Annotated[str, StringConstraints(min_length=1, max_length=128)])


@dataclass(frozen=True)
class ChainVerificationError(Exception):
    """Startup chain verification failure: failing sequence and a closed reason."""

    seq: int
    reason: ChainFailure

    def __str__(self) -> str:
        return f"audit chain invalid at seq {self.seq}: {self.reason}"


@dataclass(frozen=True)
class ChainVerification:
    """Result of a successful full-chain verification."""

    events: int
    head_hash: str | None


def _validate_optional_ids(
    actor_id: str | None, approval_id: str | None, permit_id: str | None, request_id: str | None
) -> None:
    try:
        if actor_id is not None:
            _ShortId.validate_python(actor_id)
        for value in (approval_id, permit_id, request_id):
            if value is not None:
                _UuidText.validate_python(value)
    except ValidationError:
        raise canonical.CanonicalError("mj1_invalid_string") from None


def build_event_document(
    *,
    seq: int,
    event_id: str,
    at: int,
    boot_id: str,
    event_type: AuditEventType,
    actor_kind: ActorKind,
    actor_id: str | None,
    approval_id: str | None,
    permit_id: str | None,
    request_id: str | None,
    payload: dict[str, object],
) -> dict[str, object]:
    """The exact MJ1 document an event hash covers; absent fields are omitted."""
    document: dict[str, object] = {
        "seq": seq,
        "event_id": event_id,
        "at": at,
        "boot_id": boot_id,
        "event_type": str(event_type),
        "actor_kind": str(actor_kind),
        "payload": payload,
    }
    if actor_id is not None:
        document["actor_id"] = actor_id
    if approval_id is not None:
        document["approval_id"] = approval_id
    if permit_id is not None:
        document["permit_id"] = permit_id
    if request_id is not None:
        document["request_id"] = request_id
    return document


def append_event(
    conn: sqlite3.Connection,
    *,
    at: int,
    boot_id: str,
    event_type: AuditEventType,
    actor_kind: ActorKind,
    payload: AuditPayload,
    actor_id: str | None = None,
    approval_id: str | None = None,
    permit_id: str | None = None,
    request_id: str | None = None,
) -> int:
    """Append one hash-chained event inside the caller's write transaction.

    The caller must already hold ``BEGIN IMMEDIATE``: the read of the chain head
    and the insert are linearized by the database write lock, and the contiguity
    trigger rejects any gap. Any failure raises, so the caller's transaction —
    including the state change this event belongs to — must roll back.
    """
    model = PAYLOAD_MODELS.get(event_type)
    if model is None or type(payload) is not model or type(event_type) is not AuditEventType:
        raise canonical.CanonicalError("mj1_unsupported_type")
    if type(actor_kind) is not ActorKind or type(at) is not int or at < 0:
        raise canonical.CanonicalError("mj1_unsupported_type")
    try:
        _UuidText.validate_python(boot_id)
    except ValidationError:
        raise canonical.CanonicalError("mj1_invalid_string") from None
    _validate_optional_ids(actor_id, approval_id, permit_id, request_id)
    # JSON mode renders closed enums as plain strings, which MJ1's exact-type
    # validation requires; the frozen payload model defines the whole key set.
    payload_document = payload.model_dump(mode="json")
    payload_bytes = canonical.canonical_mj1(payload_document)

    row = conn.execute(
        "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        meta = conn.execute("SELECT value FROM store_meta WHERE key = 'audit_genesis'").fetchone()
        if meta is None:
            raise canonical.CanonicalError("mj1_malformed")
        seq, prev_hash = 1, str(meta[0])
    else:
        seq, prev_hash = int(row[0]) + 1, str(row[1])

    event_id = str(uuid4())
    document = build_event_document(
        seq=seq,
        event_id=event_id,
        at=at,
        boot_id=boot_id,
        event_type=event_type,
        actor_kind=actor_kind,
        actor_id=actor_id,
        approval_id=approval_id,
        permit_id=permit_id,
        request_id=request_id,
        payload=payload_document,
    )
    event_hash = canonical.audit_event_digest(prev_hash, document)
    conn.execute(
        "INSERT INTO audit_events (seq, event_id, at, boot_id, event_type, actor_kind,"
        " actor_id, approval_id, permit_id, request_id, payload_mj1, prev_hash, event_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            seq,
            event_id,
            at,
            boot_id,
            str(event_type),
            str(actor_kind),
            actor_id,
            approval_id,
            permit_id,
            request_id,
            payload_bytes,
            prev_hash,
            event_hash,
        ),
    )
    return seq


def verify_chain(conn: sqlite3.Connection) -> ChainVerification:
    """Verify the whole chain: genesis, contiguity, links, hashes and payloads.

    Raises ``ChainVerificationError`` with the failing sequence and a closed
    reason. The connection must be read-only in startup use so verification can
    never modify the store it is checking (D-7, refinement 3).
    """
    meta = dict(
        conn.execute("SELECT key, value FROM store_meta WHERE key IN ('store_id', 'audit_genesis')")
    )
    store_id = meta.get("store_id")
    genesis = meta.get("audit_genesis")
    if type(store_id) is not str or type(genesis) is not str:
        raise ChainVerificationError(0, ChainFailure.GENESIS_MISMATCH)
    if canonical.audit_genesis_digest(store_id) != genesis:
        raise ChainVerificationError(0, ChainFailure.GENESIS_MISMATCH)

    rows = conn.execute(
        "SELECT seq, event_id, at, boot_id, event_type, actor_kind, actor_id, approval_id,"
        " permit_id, request_id, payload_mj1, prev_hash, event_hash FROM audit_events"
        " ORDER BY seq ASC"
    )
    expected_seq = 1
    prev_hash = genesis
    count = 0
    head: str | None = None
    for row in rows:
        seq = int(row[0])
        if seq != expected_seq:
            raise ChainVerificationError(seq, ChainFailure.SEQUENCE_GAP)
        if row[11] != prev_hash:
            raise ChainVerificationError(seq, ChainFailure.PREV_HASH_MISMATCH)
        try:
            event_type = AuditEventType(row[4])
        except ValueError:
            raise ChainVerificationError(seq, ChainFailure.EVENT_TYPE_UNKNOWN) from None
        model = PAYLOAD_MODELS.get(event_type)
        if model is None:
            raise ChainVerificationError(seq, ChainFailure.EVENT_TYPE_UNKNOWN)
        try:
            parsed = canonical.parse_mj1(row[10])
            if type(parsed) is not dict:
                raise canonical.CanonicalError("mj1_malformed")
            # MJ1 stores plain strings for enum fields, so strict enum-instance
            # validation cannot apply. Validate by value, then require the exact
            # canonical round-trip: any type drift fails closed here.
            validated = model.model_validate(parsed, strict=False)
            dumped = validated.model_dump(mode="json")
            if canonical.canonical_mj1(dumped, allow_null=True) != bytes(row[10]):
                raise canonical.CanonicalError("mj1_malformed")
        except (canonical.CanonicalError, ValidationError):
            raise ChainVerificationError(seq, ChainFailure.PAYLOAD_INVALID) from None
        try:
            actor_kind = ActorKind(row[5])
        except ValueError:
            raise ChainVerificationError(seq, ChainFailure.PAYLOAD_INVALID) from None
        document = build_event_document(
            seq=seq,
            event_id=row[1],
            at=row[2],
            boot_id=row[3],
            event_type=event_type,
            actor_kind=actor_kind,
            actor_id=row[6],
            approval_id=row[7],
            permit_id=row[8],
            request_id=row[9],
            payload=parsed,
        )
        if canonical.audit_event_digest(prev_hash, document) != row[12]:
            raise ChainVerificationError(seq, ChainFailure.EVENT_HASH_MISMATCH)
        prev_hash = str(row[12])
        head = str(row[12])
        expected_seq += 1
        count += 1
    return ChainVerification(events=count, head_hash=head)
