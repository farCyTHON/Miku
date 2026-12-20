"""Permit-system domain model: intents, bindings and state machines (Milestone 4.0).

Security-sensitive. This module defines *what* an approval and a permit are bound
to and *which* state changes are legal. It performs no I/O: no SQLite, no
filesystem, no MCP transport, no control plane. Later phases persist and enforce
these definitions; they must not redefine them.

Key rules (``docs/MILESTONE_4_SPEC.md`` sections 5-7):

- An intent is built only from a validated ``ToolRequest`` (whose ``context`` is
  the gateway's trusted server-side context), the resource ``ToolExecutor``
  derives, and trusted ``BootState``. Tool arguments never supply identity,
  workspace instance, revision or fingerprints.
- Writes bind the SHA-256 digest and byte count of the exact UTF-8 bytes that
  would be written (``encode_write_content``), never the raw content.
- Resources bind both the exact validated spelling (what is opened) and the
  case-insensitive ``path_key`` (what policy matched).
- Approval and permit states are separate machines; terminal states have no
  outgoing transitions; a consumed permit never authorizes anything again.
"""

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Final, Literal, NoReturn, Self, TypeVar
from uuid import UUID

from pydantic import Field, StringConstraints, TypeAdapter, ValidationError, model_validator

from miku.domain import canonical
from miku.domain.models import (
    DirectoryResource,
    FileResource,
    Identifier,
    RelativePath,
    Resource,
    Revision,
    StrictModel,
    ToolRequest,
    WorkspaceResource,
    WriteFileCall,
    resource_for,
)
from miku.workspace.errors import WorkspaceError
from miku.workspace.paths import path_key, validate_path

INTENT_VERSION: Final = "miku-intent/1"
PERMIT_BINDING_VERSION: Final = "miku-binding/1"

APPROVAL_REQUIRED: Final[frozenset[str]] = frozenset({"write_file"})
"""Tools that need human approval and a permit (D-1). Not configurable; Cedar cannot waive it."""

APPROVAL_TTL_SECONDS: Final = 240
"""Pending-approval lifetime (D-3, refined to 240 s)."""

PERMIT_TTL_SECONDS: Final = 120
"""Issued-permit lifetime (D-3)."""

MAX_WRITE_CONTENT_BYTES: Final = 1_048_576
"""Upper bound on a write intent's ``content_bytes``; equals the workspace's maximum file limit."""

Digest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
Uuid4Text = Annotated[
    str,
    StringConstraints(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
    ),
]
ToolServerId = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.+-]{1,32}$")
]
TimestampMs = Annotated[int, Field(ge=0, le=canonical.MAX_SAFE_INTEGER)]
ContentBytes = Annotated[int, Field(ge=0, le=MAX_WRITE_CONTENT_BYTES)]

PermitDomainFailure = Literal[
    "invalid_request",
    "invalid_path",
    "invalid_content",
    "limit_exceeded",
    "gateway_mismatch",
    "workspace_mismatch",
    "invalid_intent",
    "invalid_binding",
    "illegal_transition",
    "revoke_too_late",
    "state_invariant_violated",
]


class PermitDomainError(ValueError):
    """A permit-domain rule was violated. Carries a closed code, never input values."""

    def __init__(self, code: PermitDomainFailure) -> None:
        self.code = code
        super().__init__(code)


def _fail(code: PermitDomainFailure) -> NoReturn:
    raise PermitDomainError(code)


# --- Resource identity -----------------------------------------------------------


def _canonical_parts(path: str) -> tuple[str, ...]:
    try:
        parts = validate_path(path)
    except WorkspaceError:
        raise ValueError("path outside the workspace grammar") from None
    if "/".join(parts) != path:  # pragma: no cover - validate_path rejects empty parts
        raise ValueError("path is not canonical")
    return parts


class IntentWorkspaceResource(StrictModel):
    """The workspace root (root listing only); it has no path."""

    kind: Literal["workspace"]


class _PathResource(StrictModel):
    path: RelativePath
    path_key: Annotated[str, StringConstraints(min_length=1, max_length=1024)]

    @model_validator(mode="after")
    def validate_identity(self) -> Self:
        """``path`` is the exact canonical spelling; ``path_key`` must be derived from it."""
        if path_key(_canonical_parts(self.path)) != self.path_key:
            raise ValueError("path_key does not match path")
        return self


class IntentDirectoryResource(_PathResource):
    kind: Literal["directory"]


class IntentFileResource(_PathResource):
    kind: Literal["file"]


IntentResource = Annotated[
    IntentWorkspaceResource | IntentDirectoryResource | IntentFileResource,
    Field(discriminator="kind"),
]


def intent_resource_for(
    resource: Resource,
) -> IntentWorkspaceResource | IntentDirectoryResource | IntentFileResource:
    """Map a ``ToolExecutor``-derived resource to its intent identity (adds ``path_key``)."""
    if isinstance(resource, WorkspaceResource):
        return IntentWorkspaceResource(kind="workspace")
    if isinstance(resource, DirectoryResource | FileResource):
        key = path_key(resource.components)
        if isinstance(resource, DirectoryResource):
            return IntentDirectoryResource(kind="directory", path=resource.path, path_key=key)
        return IntentFileResource(kind="file", path=resource.path, path_key=key)
    _fail("invalid_intent")


# --- Intent documents (miku-intent/1) ---------------------------------------------


class WriteIntentArguments(StrictModel):
    path: RelativePath
    content_sha256: Digest
    content_bytes: ContentBytes


class ReadIntentArguments(StrictModel):
    path: RelativePath


class ListIntentArguments(StrictModel):
    path: RelativePath


class _IntentBase(StrictModel):
    """Fields common to every intent; all required, none defaulted, none nullable."""

    v: Literal["miku-intent/1"]
    gateway_id: Identifier
    agent_id: Identifier
    session_id: Identifier
    workspace_id: Identifier
    workspace_instance: Digest
    tool_server: ToolServerId
    tool_fingerprint: Digest
    tool_set_fingerprint: Digest
    policy_revision: Revision

    def document(self) -> dict[str, object]:
        """The intent as a plain MJ1-compatible document."""
        return self.model_dump(mode="python")

    def canonical_bytes(self) -> bytes:
        """The canonical MJ1 bytes that the intent digest covers."""
        return canonical.canonical_mj1(self.document())

    @property
    def digest(self) -> str:
        """``intent_hash``: ``H("miku-intent/1", MJ1(document))``."""
        return canonical.intent_digest(self.document())

    @property
    def requires_approval(self) -> bool:
        """True only for tools in ``APPROVAL_REQUIRED``."""
        return getattr(self, "tool") in APPROVAL_REQUIRED  # noqa: B009


class WriteFileIntent(_IntentBase):
    tool: Literal["write_file"]
    action: Literal["write_file"]
    resource: IntentFileResource
    arguments: WriteIntentArguments

    @model_validator(mode="after")
    def validate_binding(self) -> Self:
        """The argument path and the resource path must be the same exact spelling."""
        if self.arguments.path != self.resource.path:
            raise ValueError("argument path does not match resource")
        return self


class ReadFileIntent(_IntentBase):
    tool: Literal["read_file"]
    action: Literal["read_file"]
    resource: IntentFileResource
    arguments: ReadIntentArguments

    @model_validator(mode="after")
    def validate_binding(self) -> Self:
        """The argument path and the resource path must be the same exact spelling."""
        if self.arguments.path != self.resource.path:
            raise ValueError("argument path does not match resource")
        return self


class ListFilesIntent(_IntentBase):
    tool: Literal["list_files"]
    action: Literal["list_files"]
    resource: Annotated[
        IntentWorkspaceResource | IntentDirectoryResource, Field(discriminator="kind")
    ]
    arguments: ListIntentArguments

    @model_validator(mode="after")
    def validate_binding(self) -> Self:
        """Root listings use the workspace resource with path ``.``; others their directory."""
        if isinstance(self.resource, IntentWorkspaceResource):
            if self.arguments.path != ".":
                raise ValueError("root listing must use path '.'")
        elif self.arguments.path != self.resource.path:
            raise ValueError("argument path does not match resource")
        return self


Intent = Annotated[WriteFileIntent | ReadFileIntent | ListFilesIntent, Field(discriminator="tool")]
_INTENT: Final = TypeAdapter[WriteFileIntent | ReadFileIntent | ListFilesIntent](Intent)


def parse_intent(data: bytes) -> WriteFileIntent | ReadFileIntent | ListFilesIntent:
    """Parse canonical MJ1 intent bytes; anything non-canonical or invalid is rejected."""
    try:
        return _INTENT.validate_python(canonical.parse_mj1(data), strict=True)
    except (canonical.CanonicalError, ValidationError, ValueError, TypeError):
        _fail("invalid_intent")


# --- Trusted boot state ------------------------------------------------------------


class ToolFingerprints(StrictModel):
    """Boot-verified fingerprint of each protected tool (computed in a later phase)."""

    list_files: Digest
    read_file: Digest
    write_file: Digest

    def for_tool(self, tool: str) -> str:
        """Return the fingerprint for one of the three tools."""
        if tool not in ("list_files", "read_file", "write_file"):
            _fail("invalid_intent")
        value: str = getattr(self, tool)
        return value


class BootState(StrictModel):
    """Server-controlled values of one gateway boot that every intent must carry."""

    boot_id: Uuid4Text
    gateway_id: Identifier
    workspace_id: Identifier
    workspace_instance: Digest
    tool_server: ToolServerId
    tool_fingerprints: ToolFingerprints
    tool_set_fingerprint: Digest
    policy_revision: Revision

    @model_validator(mode="after")
    def validate_tool_set(self) -> Self:
        """The tool-set fingerprint must be derived from exactly these tool fingerprints."""
        expected = canonical.tool_set_fingerprint(self.tool_fingerprints.model_dump())
        if expected != self.tool_set_fingerprint:
            raise ValueError("tool_set_fingerprint does not match tool fingerprints")
        return self


# --- Intent construction -----------------------------------------------------------


def encode_write_content(content: str) -> bytes:
    """Return the exact bytes a write stores: strict UTF-8, no normalization.

    Mirrors ``ToolExecutor``'s encoding (``content.encode("utf-8", errors="strict")``).
    Milestone 4.4 must route the executor's encoding through this function so the
    digested bytes and the written bytes come from one implementation.
    """
    if type(content) is not str:
        _fail("invalid_content")
    try:
        return content.encode("utf-8", errors="strict")
    except UnicodeError:
        _fail("invalid_content")


def build_intent(
    request: ToolRequest, boot: BootState
) -> WriteFileIntent | ReadFileIntent | ListFilesIntent:
    """Build the canonical intent for a validated request under trusted boot state.

    Identity comes only from ``request.context`` (built by the gateway from the
    verified token and SDK session) and ``boot``. The path must already be in
    canonical form; a non-canonical spelling is rejected rather than rewritten, so
    the approved, hashed and executed spellings are one string.
    """
    try:
        request = ToolRequest.model_validate(request)
    except (ValidationError, ValueError, TypeError):
        _fail("invalid_request")
    try:
        boot = BootState.model_validate(boot)
    except (ValidationError, ValueError, TypeError):
        _fail("invalid_intent")
    context = request.context
    if context.gateway_id != boot.gateway_id:
        _fail("gateway_mismatch")
    if context.workspace_id != boot.workspace_id:
        _fail("workspace_mismatch")
    call = request.call
    raw_path = call.arguments.path
    try:
        parts = validate_path(raw_path, allow_root=call.tool == "list_files")
        resource = intent_resource_for(resource_for(call.tool, boot.workspace_id, parts))
    except (WorkspaceError, ValidationError, ValueError):
        _fail("invalid_path")
    if ("/".join(parts) if parts else ".") != raw_path:
        _fail("invalid_path")
    common: dict[str, object] = {
        "v": INTENT_VERSION,
        "gateway_id": context.gateway_id,
        "agent_id": context.agent_id,
        "session_id": context.session_id,
        "workspace_id": context.workspace_id,
        "workspace_instance": boot.workspace_instance,
        "tool_server": boot.tool_server,
        "tool_fingerprint": boot.tool_fingerprints.for_tool(call.tool),
        "tool_set_fingerprint": boot.tool_set_fingerprint,
        "policy_revision": boot.policy_revision,
        "tool": call.tool,
        "action": call.tool,
        "resource": resource,
    }
    try:
        if isinstance(call, WriteFileCall):
            content = encode_write_content(call.arguments.content)
            if len(content) > MAX_WRITE_CONTENT_BYTES:
                _fail("limit_exceeded")
            return WriteFileIntent.model_validate(
                common
                | {
                    "arguments": WriteIntentArguments(
                        path=raw_path,
                        content_sha256=canonical.content_digest(content),
                        content_bytes=len(content),
                    )
                }
            )
        if call.tool == "read_file":
            return ReadFileIntent.model_validate(
                common | {"arguments": ReadIntentArguments(path=raw_path)}
            )
        return ListFilesIntent.model_validate(
            common | {"arguments": ListIntentArguments(path=raw_path)}
        )
    except ValidationError:
        _fail("invalid_intent")


# --- Permit binding (miku-binding/1) -----------------------------------------------


def approval_expires_at_ms(created_at_ms: int) -> int:
    """Expiry of a pending approval created at ``created_at_ms`` (240 s, D-3)."""
    return _add_ttl(created_at_ms, APPROVAL_TTL_SECONDS)


def permit_expires_at_ms(issued_at_ms: int) -> int:
    """Expiry of a permit issued at ``issued_at_ms`` (120 s, D-3)."""
    return _add_ttl(issued_at_ms, PERMIT_TTL_SECONDS)


def _add_ttl(start_ms: int, ttl_seconds: int) -> int:
    if type(start_ms) is not int or start_ms < 0:
        _fail("invalid_binding")
    end = start_ms + ttl_seconds * 1000
    if end > canonical.MAX_SAFE_INTEGER:
        _fail("invalid_binding")
    return end


class PermitBinding(StrictModel):
    """Everything one permit is bound to; its digest is covered by the secret hash."""

    v: Literal["miku-binding/1"]
    intent_hash: Digest
    approval_id: Uuid4Text
    permit_id: Uuid4Text
    origin_request_id: Uuid4Text
    boot_id: Uuid4Text
    issued_at_ms: TimestampMs
    expires_at_ms: TimestampMs

    @model_validator(mode="after")
    def validate_binding(self) -> Self:
        """Exact 120 s lifetime and distinct identifiers (catches crossed-up IDs)."""
        if self.expires_at_ms != permit_expires_at_ms(self.issued_at_ms):
            raise ValueError("permit lifetime must be exactly PERMIT_TTL_SECONDS")
        ids = {self.approval_id, self.permit_id, self.origin_request_id, self.boot_id}
        if len(ids) != 4:
            raise ValueError("binding identifiers must be distinct")
        return self

    @classmethod
    def for_permit(
        cls,
        intent: WriteFileIntent | ReadFileIntent | ListFilesIntent,
        *,
        approval_id: UUID,
        permit_id: UUID,
        origin_request_id: UUID,
        boot_id: UUID,
        issued_at_ms: int,
    ) -> "PermitBinding":
        """Bind a permit to an approval-required intent; reads and listings get none."""
        if not intent.requires_approval:
            _fail("invalid_binding")
        try:
            return cls(
                v=PERMIT_BINDING_VERSION,
                intent_hash=intent.digest,
                approval_id=str(approval_id),
                permit_id=str(permit_id),
                origin_request_id=str(origin_request_id),
                boot_id=str(boot_id),
                issued_at_ms=issued_at_ms,
                expires_at_ms=permit_expires_at_ms(issued_at_ms),
            )
        except ValidationError:
            _fail("invalid_binding")

    def document(self) -> dict[str, object]:
        """The binding as a plain MJ1-compatible document."""
        return self.model_dump(mode="python")

    @property
    def digest(self) -> str:
        """``binding_digest``: ``H("miku-binding/1", MJ1(document))``."""
        return canonical.binding_digest(self.document())


# --- State machines ----------------------------------------------------------------


class ApprovalState(StrEnum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"


class PermitState(StrEnum):
    ISSUED = "ISSUED"
    REDEEMING = "REDEEMING"
    COMMITTED = "COMMITTED"
    FAILED = "FAILED"
    INDETERMINATE = "INDETERMINATE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class AttemptPhase(StrEnum):
    RESERVED = "RESERVED"
    COMMIT_ISSUED = "COMMIT_ISSUED"
    DONE = "DONE"


class AttemptOutcome(StrEnum):
    COMMITTED = "COMMITTED"
    FAILED = "FAILED"
    INDETERMINATE = "INDETERMINATE"


class OutcomeSource(StrEnum):
    LIVE = "live"
    RECOVERY = "recovery"


APPROVAL_INITIAL: Final = ApprovalState.PENDING_APPROVAL
PERMIT_INITIAL: Final = PermitState.ISSUED
ATTEMPT_INITIAL: Final = AttemptPhase.RESERVED

APPROVAL_TRANSITIONS: Final[Mapping[ApprovalState, frozenset[ApprovalState]]] = MappingProxyType(
    {
        ApprovalState.PENDING_APPROVAL: frozenset(
            {
                ApprovalState.APPROVED,
                ApprovalState.REJECTED,
                ApprovalState.EXPIRED,
                ApprovalState.CANCELLED,
            }
        ),
        ApprovalState.APPROVED: frozenset(),
        ApprovalState.REJECTED: frozenset(),
        ApprovalState.EXPIRED: frozenset(),
        ApprovalState.CANCELLED: frozenset(),
    }
)
"""Legal approval transitions. ``APPROVED`` is terminal: the permit carries on."""

PERMIT_TRANSITIONS: Final[Mapping[PermitState, frozenset[PermitState]]] = MappingProxyType(
    {
        PermitState.ISSUED: frozenset(
            {PermitState.REDEEMING, PermitState.EXPIRED, PermitState.REVOKED}
        ),
        PermitState.REDEEMING: frozenset(
            {
                PermitState.COMMITTED,
                PermitState.FAILED,
                PermitState.INDETERMINATE,
                PermitState.REVOKED,
            }
        ),
        PermitState.COMMITTED: frozenset(),
        PermitState.FAILED: frozenset(),
        PermitState.INDETERMINATE: frozenset(),
        PermitState.EXPIRED: frozenset(),
        PermitState.REVOKED: frozenset(),
    }
)
"""Legal permit transitions. Nothing returns to ``ISSUED``; the permit is consumed at
``ISSUED -> REDEEMING``. ``REDEEMING -> REVOKED`` is further limited by
``check_permit_revocation``."""

ATTEMPT_TRANSITIONS: Final[Mapping[AttemptPhase, frozenset[AttemptPhase]]] = MappingProxyType(
    {
        AttemptPhase.RESERVED: frozenset({AttemptPhase.COMMIT_ISSUED, AttemptPhase.DONE}),
        AttemptPhase.COMMIT_ISSUED: frozenset({AttemptPhase.DONE}),
        AttemptPhase.DONE: frozenset(),
    }
)

ACTIVE_PERMIT_STATES: Final = frozenset({PermitState.ISSUED, PermitState.REDEEMING})
"""States in which a permit blocks a new approval for the same session and intent."""

_OUTCOMES_BY_PHASE: Final[Mapping[AttemptPhase, frozenset[AttemptOutcome]]] = MappingProxyType(
    {
        # The rename was never issued, so recovery ordinarily proves FAILED.
        # INDETERMINATE is nevertheless terminal for the exceptional fail-closed
        # case in which the workspace itself cannot be inspected during recovery.
        AttemptPhase.RESERVED: frozenset({AttemptOutcome.FAILED, AttemptOutcome.INDETERMINATE}),
        AttemptPhase.COMMIT_ISSUED: frozenset(
            {AttemptOutcome.COMMITTED, AttemptOutcome.FAILED, AttemptOutcome.INDETERMINATE}
        ),
        AttemptPhase.DONE: frozenset(),
    }
)

_PERMIT_STATE_FOR_OUTCOME: Final[Mapping[AttemptOutcome, PermitState]] = MappingProxyType(
    {
        AttemptOutcome.COMMITTED: PermitState.COMMITTED,
        AttemptOutcome.FAILED: PermitState.FAILED,
        AttemptOutcome.INDETERMINATE: PermitState.INDETERMINATE,
    }
)

_S = TypeVar("_S", ApprovalState, PermitState, AttemptPhase)


def _check(
    table: Mapping[_S, frozenset[_S]], kind: type[_S], current: object, target: object
) -> None:
    # StrEnum members compare equal across enums ("EXPIRED"), so require exact types.
    if type(current) is not kind or type(target) is not kind:
        _fail("illegal_transition")
    if target not in table[current]:
        _fail("illegal_transition")


def check_approval_transition(current: ApprovalState, target: ApprovalState) -> None:
    """Raise ``PermitDomainError("illegal_transition")`` unless the edge is legal."""
    _check(APPROVAL_TRANSITIONS, ApprovalState, current, target)


def check_permit_transition(current: PermitState, target: PermitState) -> None:
    """Raise ``PermitDomainError("illegal_transition")`` unless the edge is legal."""
    _check(PERMIT_TRANSITIONS, PermitState, current, target)


def check_attempt_transition(current: AttemptPhase, target: AttemptPhase) -> None:
    """Raise ``PermitDomainError("illegal_transition")`` unless the edge is legal."""
    _check(ATTEMPT_TRANSITIONS, AttemptPhase, current, target)


def is_terminal(state: ApprovalState | PermitState | AttemptPhase) -> bool:
    """True when the state has no outgoing transitions."""
    if type(state) is ApprovalState:
        return not APPROVAL_TRANSITIONS[state]
    if type(state) is PermitState:
        return not PERMIT_TRANSITIONS[state]
    if type(state) is AttemptPhase:
        return not ATTEMPT_TRANSITIONS[state]
    _fail("illegal_transition")


def check_permit_revocation(state: PermitState, attempt_phase: AttemptPhase | None) -> None:
    """Revocation is legal for ``ISSUED`` (no attempt) or ``REDEEMING`` before the commit gate.

    Once the attempt reached ``COMMIT_ISSUED`` the rename may already have happened,
    so revocation is refused with ``revoke_too_late`` rather than misrepresented.
    """
    check_permit_transition(state, PermitState.REVOKED)
    if state is PermitState.ISSUED:
        if attempt_phase is not None:
            _fail("state_invariant_violated")
        return
    if type(attempt_phase) is not AttemptPhase:
        _fail("state_invariant_violated")
    if attempt_phase is not AttemptPhase.RESERVED:
        _fail("revoke_too_late")


def check_attempt_outcome(phase: AttemptPhase, outcome: AttemptOutcome) -> PermitState:
    """Validate ``phase -> DONE`` with ``outcome`` and return the permit's terminal state.

    ``RESERVED`` (rename never issued) ordinarily ends ``FAILED``; only fail-closed
    recovery may end it ``INDETERMINATE`` when the workspace cannot be inspected.
    ``COMMIT_ISSUED`` may end ``COMMITTED``, ``FAILED`` or ``INDETERMINATE``.
    """
    check_attempt_transition(phase, AttemptPhase.DONE)
    if type(outcome) is not AttemptOutcome or outcome not in _OUTCOMES_BY_PHASE[phase]:
        _fail("illegal_transition")
    return _PERMIT_STATE_FOR_OUTCOME[outcome]


# --- Duplicate admission (refinements 4-6) -------------------------------------------


class Admission(StrEnum):
    """What a repeated approval-required call for one ``(session, intent)`` may do."""

    RETURN_PENDING_APPROVAL = "return_pending_approval"
    REDEEM_ISSUED_PERMIT = "redeem_issued_permit"
    OPERATION_IN_PROGRESS = "operation_in_progress"
    CREATE_APPROVAL = "create_approval"


def admission_for(*, pending_approval: bool, active_permit: PermitState | None) -> Admission:
    """Decide how a call for one ``(session_id, intent_hash)`` is admitted.

    ``pending_approval`` says whether a ``PENDING_APPROVAL`` row exists for the pair;
    ``active_permit`` is the state of a permit in ``ACTIVE_PERMIT_STATES`` for the
    pair, or None. Terminal permits are never "active": a ``COMMITTED``, ``FAILED``,
    ``INDETERMINATE``, ``EXPIRED`` or ``REVOKED`` permit authorizes nothing, so an
    identical call after it needs a new approval and a new permit. A pending
    approval coexisting with an active permit is an invariant violation (fail closed).
    """
    if type(pending_approval) is not bool:
        _fail("state_invariant_violated")
    if active_permit is not None and (
        type(active_permit) is not PermitState or active_permit not in ACTIVE_PERMIT_STATES
    ):
        _fail("state_invariant_violated")
    if pending_approval and active_permit is not None:
        _fail("state_invariant_violated")
    if pending_approval:
        return Admission.RETURN_PENDING_APPROVAL
    if active_permit is PermitState.ISSUED:
        return Admission.REDEEM_ISSUED_PERMIT
    if active_permit is PermitState.REDEEMING:
        return Admission.OPERATION_IN_PROGRESS
    return Admission.CREATE_APPROVAL


# --- Closed reason codes (stored and audited; never free text) ---------------------


class RejectReason(StrEnum):
    OPERATOR_REJECTED = "operator_rejected"
    UNEXPECTED_CONTENT = "unexpected_content"
    UNEXPECTED_TARGET = "unexpected_target"


class CancelReason(StrEnum):
    BOOT_CHANGED = "boot_changed"
    POLICY_REVISION_CHANGED = "policy_revision_changed"
    TOOL_FINGERPRINT_CHANGED = "tool_fingerprint_changed"
    WORKSPACE_INSTANCE_CHANGED = "workspace_instance_changed"


class RevokeReason(StrEnum):
    OPERATOR_REVOKED = "operator_revoked"
    BOOT_CHANGED = "boot_changed"
    POLICY_REVISION_CHANGED = "policy_revision_changed"
    TOOL_FINGERPRINT_CHANGED = "tool_fingerprint_changed"
    WORKSPACE_INSTANCE_CHANGED = "workspace_instance_changed"


class PermitUnavailableReason(StrEnum):
    """Audit-only detail; MCP responses expose only ``permit_unavailable``."""

    NO_ACTIVE_PERMIT = "no_active_permit"
    # No in-memory registry entry exists for an ISSUED row: a replay after
    # consumption, a restart survivor or a forged row. Indistinguishable by
    # construction, and deliberately not reported as a verified secret mismatch.
    SECRET_UNAVAILABLE = "secret_unavailable"
    SECRET_MISMATCH = "secret_mismatch"
    EXPIRED = "expired"
    BINDING_MISMATCH = "binding_mismatch"
    INTENT_MISMATCH = "intent_mismatch"
    REVISION_MISMATCH = "revision_mismatch"
    FINGERPRINT_MISMATCH = "fingerprint_mismatch"
    WORKSPACE_INSTANCE_MISMATCH = "workspace_instance_mismatch"
    BOOT_MISMATCH = "boot_mismatch"
    OPERATION_IN_PROGRESS = "operation_in_progress"


class AttemptError(StrEnum):
    DEADLINE_EXPIRED = "deadline_expired"
    REVOKED = "revoked"
    POLICY_ERROR = "policy_error"
    STAGING_FAILED = "staging_failed"
    COMMIT_GATE_REFUSED = "commit_gate_refused"
    RENAME_FAILED = "rename_failed"
    STORE_UNAVAILABLE = "store_unavailable"
    WORKSPACE_UNAVAILABLE = "workspace_unavailable"
    RECOVERY_NO_RENAME = "recovery_no_rename"
