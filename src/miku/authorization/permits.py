"""Approval service, permit gate and in-memory secret registry (M4.3/M4.4).

Security-sensitive. This module implements A1/A1′ (creation and deduplication),
A2 (approve with echo verification), A3 (reject), A4 lazy expiry support, the
process-local secret registry and — since M4.4 — the ``PermitGate`` protocol:
``lookup_and_reserve`` admission/redemption, the commit-gate callback and
finalization wiring. It never touches the filesystem itself; the commit gate
is handed to the workspace as an opaque callback and runs only inside the
workspace's staging sequence, before the rename. Permit secrets never leave
process memory and are never restored once popped.
"""

import secrets
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, NoReturn, Protocol, cast

from pydantic import ValidationError

from miku.audit.chain import (
    ABSENT_REVISION,
    PolicyDecidedPayload,
    PolicyPhase,
    PolicyRevisionMismatchPayload,
    RejectReason,
    RequestReceivedPayload,
    RequestRejectCode,
    RequestRejectedPayload,
    RequestRejectStage,
    RevisionMismatchReason,
)
from miku.domain import canonical
from miku.domain.models import AuthorizationDecision, ToolRequest
from miku.domain.permits import (
    APPROVAL_TTL_SECONDS,
    Admission,
    AttemptError,
    AttemptOutcome,
    BootState,
    CancelReason,
    ListFilesIntent,
    OutcomeSource,
    PermitBinding,
    PermitDomainError,
    PermitUnavailableReason,
    ReadFileIntent,
    WriteFileIntent,
    build_intent,
    encode_write_content,
    parse_intent,
)
from miku.storage import protection, repositories
from miku.storage.database import StateStore
from miku.storage.errors import StoreError, StoreFailure
from miku.workspace.errors import WorkspaceError
from miku.workspace.paths import validate_path

PERMIT_SECRET_BYTES: Final = 32


class ApprovalFailure(StrEnum):
    """Closed approval-service failure codes; the API maps them to responses."""

    QUEUE_FULL = "approval_queue_full"
    OPERATION_IN_PROGRESS = "operation_in_progress"
    NOT_PENDING = "not_pending"
    ECHO_MISMATCH = "echo_mismatch"
    EXPIRED = "approval_expired"
    CANCELLED = "approval_cancelled"
    NOT_FOUND = "not_found"
    STORE_ERROR = "store_error"
    POLICY_DENIED = "policy_denied"
    CONTENT_NOT_RETRIEVED = "content_not_retrieved"


class ApprovalServiceError(ValueError):
    """A closed approval-service failure; never carries content or secrets."""

    def __init__(self, code: ApprovalFailure, *, cancel_reason: CancelReason | None = None) -> None:
        self.code = code
        self.cancel_reason = cancel_reason
        super().__init__(str(code))


class SecretRegistry:
    """The process-local permit secret registry (spec 5.3, I10).

    Secrets are generated here, live only in memory behind one lock, and are
    never written to the store, the audit chain, diagnostics or any response.
    Restart loses the registry by design; the A5 sweep revokes the permits.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[bytes, str, float, float]] = {}

    def issue(
        self, permit_id: str, secret: bytes, *, binding_digest: str, ttl_seconds: float
    ) -> None:
        """Register the one secret minted by the A2 issuance path (spec 5.3).

        The secret is generated exactly once per permit — by ``approve`` — and
        the same bytes are what the durable ``secret_hash`` commits to. The
        registry takes custody of those bytes; it never stores them anywhere
        else, never logs them, and never returns them again (M4.4 fix: M4.3
        minted a second, divergent secret here, which would have made every
        permit unverifiable at redemption).
        """
        if type(secret) is not bytes or len(secret) != PERMIT_SECRET_BYTES:
            raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
        now = time.monotonic()
        with self._lock:
            if permit_id in self._entries:
                raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
            self._entries[permit_id] = (secret, binding_digest, now, now + ttl_seconds)

    def remove(self, permit_id: str) -> None:
        """Drop one entry on revocation, expiry or restart reconciliation."""
        with self._lock:
            self._entries.pop(permit_id, None)

    def pop_for_redemption(self, permit_id: str) -> tuple[bytes, str, float, float] | None:
        """Atomically remove and return one entry for a redemption attempt.

        The pop happens before the reservation transaction (spec 5.3): if the
        reservation later fails, the entry is gone and the permit is dead —
        the fail-closed outcome. The secret is never restored and the caller
        must never retry the same permit.
        """
        with self._lock:
            return self._entries.pop(permit_id, None)

    def contains(self, permit_id: str) -> bool:
        with self._lock:
            return permit_id in self._entries

    def clear(self) -> None:
        """Restart behavior: the whole registry is intentionally unrecoverable."""
        with self._lock:
            self._entries.clear()


@dataclass(frozen=True)
class ApprovalRequestOutcome:
    """A1/A1′ result: the approval id, plus whether this call created it."""

    approval_id: str
    created: bool
    deduplicated: bool


def _content_entropy(approval_id: str) -> bytes:
    """Per-row DPAPI entropy derived from the approval id; a blob copied to
    another row cannot be unprotected (spec 8.3, ADR-042)."""
    digest = canonical.tagged_sha256("miku-content/1", approval_id.encode("utf-8"))
    return bytes.fromhex(digest.removeprefix("sha256:"))


def protect_pending_content(content: bytes, *, approval_id: str) -> bytes:
    """DPAPI user-scope protection of exact pending bytes for one approval row."""
    return protection.protect(content, _content_entropy(approval_id))


def unprotect_pending_content(blob: bytes, *, approval_id: str) -> bytes:
    """Reverse protection for exactly the owning row; any failure is closed."""
    return protection.unprotect(blob, _content_entropy(approval_id))


class ApprovalService:
    """The M4.3 approval control-plane service over one durable store."""

    def __init__(self, store: StateStore, *, registry: SecretRegistry) -> None:
        self._store = store
        self._registry = registry

    # -- A1/A1′ ---------------------------------------------------------------

    def request_approval(self, request: ToolRequest, boot: BootState) -> ApprovalRequestOutcome:
        """Create or deduplicate the pending approval for one validated write.

        The caller (test composition in M4.3) must already have: strict argument
        and path validation, verified workspace identity, verified fingerprints
        and a Cedar initial Allow. A Cedar Deny must never reach this method;
        nothing here re-evaluates policy. Intent construction uses only trusted
        request context and boot state, never client-supplied identities, and the
        exact content bytes are derived here from the validated request itself,
        so the digest, the stored bytes and the executed bytes cannot diverge.
        """
        intent = build_intent(request, boot)
        content = encode_write_content(request.call.arguments.content)  # type: ignore[union-attr]
        if not isinstance(intent, WriteFileIntent):
            raise ApprovalServiceError(ApprovalFailure.POLICY_DENIED)
        decision = repositories.decide_admission(
            self._store,
            session_id=intent.session_id,
            intent_hash=intent.digest,
            boot_id=boot.boot_id,
        )
        if decision.decision is Admission.RETURN_PENDING_APPROVAL:
            return ApprovalRequestOutcome(
                approval_id=str(decision.approval_id), created=False, deduplicated=True
            )
        if decision.decision is Admission.REDEEM_ISSUED_PERMIT:
            # Redeemable permits are an M4.4 concern; in M4.3 a live permit for the
            # pair means no competing approval may be created (I15).
            raise ApprovalServiceError(ApprovalFailure.OPERATION_IN_PROGRESS)
        if decision.decision is Admission.OPERATION_IN_PROGRESS:
            raise ApprovalServiceError(ApprovalFailure.OPERATION_IN_PROGRESS)
        approval_id = str(uuid.uuid4())
        now = self._store.now_ms()
        fields = repositories.ApprovalWriteFields(
            approval_id=approval_id,
            boot_id=boot.boot_id,
            origin_request_id=str(request.request_id),
            intent_hash=intent.digest,
            intent_mj1=intent.canonical_bytes(),
            gateway_id=intent.gateway_id,
            agent_id=intent.agent_id,
            session_id=intent.session_id,
            workspace_id=intent.workspace_id,
            workspace_instance_id=str(intent.workspace_instance),
            resource_kind=intent.resource.kind,
            resource_path=intent.resource.path,
            resource_path_key=intent.resource.path_key,
            policy_revision=intent.policy_revision,
            tool_fingerprint=intent.tool_fingerprint,
            tool_set_fingerprint=intent.tool_set_fingerprint,
            content_sha256=intent.arguments.content_sha256,
            content_bytes=intent.arguments.content_bytes,
            created_at=now,
            expires_at=now + APPROVAL_TTL_SECONDS * 1000,
        )
        outcome = repositories.create_approval(
            self._store,
            fields=fields,
            protected_content=protect_pending_content(content, approval_id=approval_id),
        )
        if outcome.queue_full is not None:
            raise ApprovalServiceError(ApprovalFailure.QUEUE_FULL)
        return ApprovalRequestOutcome(
            approval_id=outcome.approval_id,
            created=not outcome.deduplicated,
            deduplicated=outcome.deduplicated,
        )

    # -- content review ---------------------------------------------------------

    def read_pending_content(self, approval_id: str) -> tuple[bytes, str]:
        """The exact bytes under review, digest-verified against the approval row.

        Substitution fails closed: the unprotected content digest must equal the
        immutable digest recorded at creation, or the operation is denied.
        """
        approval = repositories.get_approval_row(self._store, approval_id=approval_id)
        if approval is None:
            raise ApprovalServiceError(ApprovalFailure.NOT_FOUND)
        row = repositories.get_pending_content_row(self._store, approval_id=approval_id)
        if row is None:
            raise ApprovalServiceError(ApprovalFailure.NOT_FOUND)
        blob, _recorded = row
        try:
            content = unprotect_pending_content(blob, approval_id=approval_id)
        except StoreError:
            raise ApprovalServiceError(ApprovalFailure.STORE_ERROR) from None
        digest = canonical.content_digest(content)
        if digest != approval["content_sha256"]:
            raise ApprovalServiceError(ApprovalFailure.STORE_ERROR)
        return content, digest

    def retrieve_content_for_review(
        self, approval_id: str, *, operator_id: str, boot: BootState
    ) -> tuple[bytes, str]:
        """Serve one approval's exact content to one operator and record it.

        The digest-verified read comes first; the durable retrieval record
        commits second; only then are the bytes returned. A failed read leaves
        no record, and a record that cannot be written returns no bytes — so a
        record exists exactly when the content was produced for that operator.
        That record is what ``approve`` later requires (ADR-058).
        """
        content, digest = self.read_pending_content(approval_id)
        repositories.record_content_retrieval(
            self._store, approval_id=approval_id, operator_id=operator_id, boot_id=boot.boot_id
        )
        return content, digest

    # -- A2/A3 echo and staleness gates ------------------------------------------

    def _pending_or_fail(self, approval_id: str, boot: BootState) -> dict[str, object]:
        """Shared A2/A3 pre-decision verification (spec 10.6).

        Order matters: a missing or non-pending row is a conflict; an expired
        row is lazily expired first; a stale binding cancels with the exact
        closed reason. Nothing mutates before these gates pass.
        """
        approval = repositories.get_approval_row(self._store, approval_id=approval_id)
        if approval is None:
            raise ApprovalServiceError(ApprovalFailure.NOT_FOUND)
        if approval["state"] != "PENDING_APPROVAL":
            raise ApprovalServiceError(ApprovalFailure.NOT_PENDING)
        now = self._store.now_ms()
        if now >= int(cast(int, approval["expires_at"])):
            repositories.expire_approval(self._store, approval_id)
            raise ApprovalServiceError(ApprovalFailure.EXPIRED)
        stale: CancelReason | None = None
        if approval["boot_id"] != boot.boot_id:
            stale = CancelReason.BOOT_CHANGED
        elif approval["policy_revision"] != boot.policy_revision:
            stale = CancelReason.POLICY_REVISION_CHANGED
        elif approval["tool_set_fingerprint"] != boot.tool_set_fingerprint or approval[
            "tool_fingerprint"
        ] != boot.tool_fingerprints.for_tool("write_file"):
            stale = CancelReason.TOOL_FINGERPRINT_CHANGED
        elif approval["workspace_instance_id"] != boot.workspace_instance:
            stale = CancelReason.WORKSPACE_INSTANCE_CHANGED
        if stale is not None:
            repositories.cancel_approval(self._store, approval_id, reason=stale)
            raise ApprovalServiceError(ApprovalFailure.CANCELLED, cancel_reason=stale)
        return approval

    def approve(
        self,
        approval_id: str,
        *,
        operator_id: str,
        boot: BootState,
        echo_intent_hash: str,
        echo_content_sha256: str,
    ) -> str:
        """A2: verify echoes and freshness, then issue exactly one permit.

        A wrong echo returns ``echo_mismatch`` without any state mutation, and
        so does a decision by an operator with no recorded retrieval of this
        approval's content (``content_not_retrieved``, ADR-058). On
        success the decision, permit insertion, transition record and audit all
        commit in one transaction; the secret registry entry is added only after
        that commit, and issuance failure there is fatal-closed (I10).
        """
        approval = self._pending_or_fail(approval_id, boot)
        if (
            echo_intent_hash != approval["intent_hash"]
            or echo_content_sha256 != approval["content_sha256"]
        ):
            raise ApprovalServiceError(ApprovalFailure.ECHO_MISMATCH)
        try:
            intent = parse_intent(bytes(cast(bytes, approval["intent_mj1"])))
        except (ValidationError, ValueError, TypeError):
            raise ApprovalServiceError(ApprovalFailure.STORE_ERROR) from None
        now = self._store.now_ms()
        permit_id = str(uuid.uuid4())
        binding = PermitBinding.for_permit(
            intent,
            approval_id=uuid.UUID(approval_id),
            permit_id=uuid.UUID(permit_id),
            origin_request_id=uuid.UUID(str(approval["origin_request_id"])),
            boot_id=uuid.UUID(boot.boot_id),
            issued_at_ms=now,
        )
        secret = secrets.token_bytes(PERMIT_SECRET_BYTES)
        secret_hash = canonical.permit_secret_hash(secret, binding.digest)
        try:
            repositories.approve_approval(
                self._store,
                approval_id=approval_id,
                operator_id=operator_id,
                permit=repositories.PermitInsertFields(
                    permit_id=permit_id,
                    binding_digest=binding.digest,
                    secret_hash=secret_hash,
                    issued_at=now,
                    expires_at=binding.expires_at_ms,
                ),
            )
        except StoreError as error:
            if error.code is StoreFailure.CONTENT_NOT_RETRIEVED:
                raise ApprovalServiceError(ApprovalFailure.CONTENT_NOT_RETRIEVED) from None
            raise
        # Registry insertion strictly after commit; the plaintext secret is
        # dropped here, having never left this frame except into its one hash.
        from miku.domain.permits import PERMIT_TTL_SECONDS

        self._registry.issue(
            permit_id, secret, binding_digest=binding.digest, ttl_seconds=float(PERMIT_TTL_SECONDS)
        )
        del secret
        return permit_id

    def reject(
        self,
        approval_id: str,
        *,
        operator_id: str,
        boot: BootState,
        echo_intent_hash: str,
        echo_content_sha256: str,
        reason: RejectReason,
    ) -> None:
        """A3: the stricter echo interpretation (ADR-043): both digests are
        required for rejection exactly as for approval."""
        approval = self._pending_or_fail(approval_id, boot)
        if (
            echo_intent_hash != approval["intent_hash"]
            or echo_content_sha256 != approval["content_sha256"]
        ):
            raise ApprovalServiceError(ApprovalFailure.ECHO_MISMATCH)
        repositories.reject_approval(
            self._store, approval_id=approval_id, operator_id=operator_id, reason=reason
        )

    def revoke_issued_permit(self, permit_id: str, *, operator_id: str, boot_id: str) -> None:
        """P3: revoke an ISSUED permit and drop its registry entry."""
        from miku.audit.chain import ActorKind
        from miku.domain.permits import RevokeReason

        repositories.revoke_permit(
            self._store,
            permit_id=permit_id,
            reason=RevokeReason.OPERATOR_REVOKED,
            boot_id=boot_id,
            actor_kind=ActorKind.OPERATOR,
            actor_id=operator_id,
        )
        self._registry.remove(permit_id)

    def restart_sweep(self, *, boot_id: str) -> tuple[int, int]:
        """A5 at startup: cancel prior pending, revoke prior issued, drop secrets."""
        cancelled, revoked = repositories.cancel_prior_boot_rows(self._store, boot_id=boot_id)
        self._registry.clear()
        return cancelled, revoked


# --- M4.4: the permit gate ---------------------------------------------------------
#
# The executor depends on the PermitGate protocol, never on storage internals.
# PermitService is the only implementation; there is no auto-approving or
# permit-minting implementation anywhere under src/ (spec 13.6, I12).


class PermitFailure(StrEnum):
    """Closed permit-gate failure codes; the executor maps them outward."""

    PERMIT_UNAVAILABLE = "permit_unavailable"
    OPERATION_IN_PROGRESS = "operation_in_progress"
    QUEUE_FULL = "approval_queue_full"
    REVISION_MISMATCH = "revision_mismatch"
    INVALID = "invalid_request"
    STORE_ERROR = "store_unavailable"
    AUDIT_ERROR = "audit_unavailable"


class PermitGateError(ValueError):
    """A closed permit-gate failure; never carries secrets, content or paths."""

    def __init__(self, code: PermitFailure) -> None:
        self.code = code
        super().__init__(str(code))


def _gate_store_error(error: StoreError) -> PermitGateError:
    """Map a store failure on the gate path to its closed gate code (spec 12.5)."""
    if error.code is StoreFailure.AUDIT_UNAVAILABLE:
        return PermitGateError(PermitFailure.AUDIT_ERROR)
    if error.code is StoreFailure.PERMIT_UNAVAILABLE:
        return PermitGateError(PermitFailure.PERMIT_UNAVAILABLE)
    return PermitGateError(PermitFailure.STORE_ERROR)


@dataclass(frozen=True)
class ApprovalRequired:
    """No live permit exists; a human decision is required for this approval."""

    approval_id: str


@dataclass(frozen=True)
class Reservation:
    """A committed ISSUED→REDEEMING reservation and its pre-recorded staging data."""

    attempt_id: str
    permit_id: str
    staging_name: str
    parent_path: str
    target_name: str
    policy_revision: str


class PermitGate(Protocol):
    """The executor-facing permit protocol (spec 13.2/16).

    Since M4.6.2 (ADR-055), production Cedar composition injects the real
    PermitService through the set-once DeferredPermitGate adapter — durable
    audit coverage is mandatory whenever Cedar is active. The deny-all
    composition still injects nothing. I12 is retired."""

    def lookup_and_reserve(
        self, request: ToolRequest, *, revision: str
    ) -> "ApprovalRequired | Reservation":
        """Admission, approval creation, or atomic redemption of one intent."""
        ...

    def commit_gate_callback(
        self, reservation: Reservation, *, deadline_monotonic: float | None
    ) -> "CommitGateCallback":
        """The opaque commit gate invoked by the workspace before rename."""
        ...

    def finalize_committed(self, reservation: Reservation) -> None:
        """P6 terminal success finalization after a verified rename."""
        ...

    def finalize_failed(self, reservation: Reservation, error: AttemptError) -> None:
        """P7 terminal failure finalization for a proven pre/post-gate failure."""
        ...

    # Executor-path audit (spec 12.2, 13.3). Each method appends durably or
    # raises WorkspaceError("audit_unavailable" | "store_unavailable").

    def audit_request_received(self, request: ToolRequest) -> None:
        """``request_received`` for one revalidated request."""
        ...

    def audit_request_rejected(
        self, request_id: str | None, *, stage: RequestRejectStage, code: RequestRejectCode
    ) -> None:
        """``request_rejected``; ``request_id`` is None only before revalidation."""
        ...

    def audit_policy_decided(
        self,
        request: ToolRequest,
        decision: AuthorizationDecision,
        *,
        phase: PolicyPhase,
        permit_id: str | None,
    ) -> None:
        """``policy_decided`` for an evaluation the executor itself performed."""
        ...

    def audit_revision_drift(
        self, request: ToolRequest, *, expected: str, observed: str, permit_id: str | None
    ) -> None:
        """``policy_revision_mismatch`` for a pre-I/O revision that differs."""
        ...


def _staging_file_id(identity: tuple[int, int, int]) -> str:
    """Format the NTFS identity as stored in execution_attempts ('vol:index' hex)."""
    volume, high, low = identity
    return f"{volume:x}:{((high << 32) | low):x}"


class PermitService(ApprovalService):
    """The PermitGate implementation over one durable store and live registry.

    Redemption order is fixed by the specification: pop the registry entry
    first, verify monotonic expiry, verify the binding and secret hash against
    the stored row, verify the live intent hash, then run exactly one
    conditional reservation transaction. Any failure after the pop leaves the
    permit unredeemable — never restored, never retried (spec 5.3).
    """

    def __init__(self, store: StateStore, *, registry: SecretRegistry, boot: BootState) -> None:
        super().__init__(store, registry=registry)
        self._boot = boot

    # -- admission --------------------------------------------------------------

    def lookup_and_reserve(
        self, request: ToolRequest, *, revision: str
    ) -> "ApprovalRequired | Reservation":
        """The single executor entry point: dedupe, create, or redeem.

        ``revision`` is the Cedar initial-evaluation revision; it must equal
        the boot-fixed policy revision, which is the revision every permit is
        bound to through its intent. A mismatch fails closed before any store
        work (I6).
        """
        # The executor enters the gate only after a request-entry Allow, which
        # is fully determined by its revision. That decision is recorded below
        # exactly once: with the refusal, or in the admission transaction.
        entry = PolicyDecidedPayload(
            phase=PolicyPhase.INITIAL,
            effect="allow",
            reason="policy_allowed",
            policy_revision=revision,
        )
        request_id = str(request.request_id)
        if revision != self._boot.policy_revision:
            try:
                repositories.audit_policy_revision_mismatch(
                    self._store,
                    boot_id=self._boot.boot_id,
                    request_id=request_id,
                    decision=entry,
                    mismatch=PolicyRevisionMismatchPayload(
                        phase=PolicyPhase.INITIAL,
                        reason=RevisionMismatchReason.BOOT_REVISION_MISMATCH,
                        expected_revision=self._boot.policy_revision,
                        observed_revision=revision,
                    ),
                )
            except StoreError as error:
                raise _gate_store_error(error) from None
            raise PermitGateError(PermitFailure.REVISION_MISMATCH)
        try:
            intent = build_intent(request, self._boot)
        except PermitDomainError:
            intent = None
        if not isinstance(intent, WriteFileIntent):
            try:
                repositories.audit_intent_rejected(
                    self._store,
                    boot_id=self._boot.boot_id,
                    request_id=request_id,
                    decision=entry,
                    rejection=RequestRejectedPayload(
                        stage=RequestRejectStage.INTENT, code=RequestRejectCode.INVALID_REQUEST
                    ),
                )
            except StoreError as error:
                raise _gate_store_error(error) from None
            raise PermitGateError(PermitFailure.INVALID)
        try:
            decision = repositories.decide_admission(
                self._store,
                session_id=intent.session_id,
                intent_hash=intent.digest,
                boot_id=self._boot.boot_id,
                entry_request_id=request_id,
                entry_revision=revision,
            )
        except StoreError as error:
            raise _gate_store_error(error) from None
        if decision.decision is Admission.RETURN_PENDING_APPROVAL:
            assert decision.approval_id is not None
            return ApprovalRequired(approval_id=decision.approval_id)
        if decision.decision is Admission.OPERATION_IN_PROGRESS:
            raise PermitGateError(PermitFailure.OPERATION_IN_PROGRESS)
        if decision.decision is Admission.CREATE_APPROVAL:
            try:
                outcome = self.request_approval(request, self._boot)
            except ApprovalServiceError as error:
                if error.code is ApprovalFailure.QUEUE_FULL:
                    raise PermitGateError(PermitFailure.QUEUE_FULL) from None
                if error.code is ApprovalFailure.OPERATION_IN_PROGRESS:
                    raise PermitGateError(PermitFailure.OPERATION_IN_PROGRESS) from None
                raise PermitGateError(PermitFailure.STORE_ERROR) from None
            except StoreError as error:
                raise _gate_store_error(error) from None
            return ApprovalRequired(approval_id=outcome.approval_id)
        # REDEEM_ISSUED_PERMIT: exactly one live ISSUED permit for this intent.
        assert decision.permit_id is not None
        return self._redeem(decision.permit_id, intent, request, revision)

    # -- redemption ---------------------------------------------------------------

    def _redeem(
        self,
        permit_id: str,
        intent: WriteFileIntent,
        request: ToolRequest,
        revision: str,
    ) -> Reservation:
        """Pop, verify, reserve. Failures after the pop are permanent (spec P1).

        Every refusal after the pop is durably audited with its verified closed
        reason before the closed ``permit_unavailable`` is raised; if that audit
        cannot commit, the request is denied with ``audit_unavailable`` instead
        (spec 12.5). In every case the popped secret is gone for good.
        """
        # Pure, deterministic preparation happens before the pop, so nothing
        # unaudited can fail between consuming the secret and the reservation.
        try:
            parts = validate_path(str(intent.arguments.path))
        except WorkspaceError:
            raise PermitGateError(PermitFailure.INVALID) from None
        parent_path = "/".join(parts[:-1])
        target_name = parts[-1]
        attempt_id = str(uuid.uuid4())
        staging_name = ".miku-stage-" + secrets.token_hex(32) + ".tmp"
        entry = self._registry.pop_for_redemption(permit_id)
        if entry is None:
            # No memory entry: a replay, a restart survivor or a forged row.
            self._refuse(permit_id, request, PermitUnavailableReason.SECRET_UNAVAILABLE)
        secret, binding_digest, _issued_mono, expires_mono = entry
        try:
            if time.monotonic() >= expires_mono:
                self._refuse(permit_id, request, PermitUnavailableReason.EXPIRED)
            row = repositories.get_permit_redemption_row(self._store, permit_id=permit_id)
            reason = self._verification_failure(row, secret, binding_digest, intent, revision)
            if reason is not None:
                self._refuse(permit_id, request, reason)
            assert row is not None
            repositories.reserve_permit(
                self._store,
                permit_id=permit_id,
                intent_hash=intent.digest,
                secret_hash=str(row["secret_hash"]),
                boot_id=self._boot.boot_id,
                attempt_id=attempt_id,
                request_id=str(request.request_id),
                parent_path=parent_path,
                target_name=target_name,
                staging_name=staging_name,
            )
        except PermitGateError:
            raise
        except StoreError as error:
            raise _gate_store_error(error) from None
        finally:
            # Drop this frame's reference to the plaintext, success or not. This
            # is reference hygiene, not guaranteed physical memory zeroization.
            del secret
        return Reservation(
            attempt_id=attempt_id,
            permit_id=permit_id,
            staging_name=staging_name,
            parent_path=parent_path,
            target_name=target_name,
            policy_revision=revision,
        )

    def _verification_failure(
        self,
        row: dict[str, object] | None,
        secret: bytes,
        binding_digest: str,
        intent: WriteFileIntent,
        revision: str,
    ) -> PermitUnavailableReason | None:
        """The first failed redemption check as a verified closed reason, or None.

        I5: ``intent_hash`` covers tool, arguments, content digest, resource
        spelling and key, agent, gateway, session, workspace, workspace
        instance, policy revision and both fingerprints, so its equality is
        equality of the binding. The column checks after it are defense in
        depth against a row whose bound columns were altered under it; each
        reports the exact column family that disagreed.
        """
        if row is None or row["state"] != "ISSUED":
            return PermitUnavailableReason.NO_ACTIVE_PERMIT
        if row["boot_id"] != self._boot.boot_id:
            return PermitUnavailableReason.BOOT_MISMATCH
        if row["binding_digest"] != binding_digest:
            return PermitUnavailableReason.BINDING_MISMATCH
        recomputed = canonical.permit_secret_hash(secret, binding_digest)
        if not secrets.compare_digest(recomputed, str(row["secret_hash"])):
            return PermitUnavailableReason.SECRET_MISMATCH
        if row["intent_hash"] != intent.digest:
            return PermitUnavailableReason.INTENT_MISMATCH
        if row["policy_revision"] != revision:
            return PermitUnavailableReason.REVISION_MISMATCH
        if (
            row["tool_fingerprint"] != intent.tool_fingerprint
            or row["tool_set_fingerprint"] != intent.tool_set_fingerprint
        ):
            return PermitUnavailableReason.FINGERPRINT_MISMATCH
        if row["workspace_instance_id"] != intent.workspace_instance:
            return PermitUnavailableReason.WORKSPACE_INSTANCE_MISMATCH
        return None

    def _refuse(
        self, permit_id: str, request: ToolRequest, reason: PermitUnavailableReason
    ) -> NoReturn:
        """Durably audit one refused redemption, then deny with a closed code.

        The public outcome is always ``permit_unavailable`` once the refusal
        is recorded; the reason exists only in the audit chain. If recording
        fails, the denial becomes ``audit_unavailable`` or ``store_unavailable``
        and no partial refusal record exists. Nothing here touches the registry:
        a consumed secret is never restored.
        """
        try:
            repositories.refuse_redemption(
                self._store,
                permit_id=permit_id,
                boot_id=self._boot.boot_id,
                request_id=str(request.request_id),
                reason=reason,
            )
        except StoreError as error:
            raise _gate_store_error(error) from None
        raise PermitGateError(PermitFailure.PERMIT_UNAVAILABLE)

    # -- executor-path audit (spec 12.2, 13.3) -----------------------------------

    def _executor_audit(self, append: Callable[[], None]) -> None:
        """Run one audit append; any failure denies with a closed workspace code."""
        try:
            append()
        except StoreError as error:
            if error.code is StoreFailure.AUDIT_UNAVAILABLE:
                raise WorkspaceError("audit_unavailable") from None
            raise WorkspaceError("store_unavailable") from None

    def audit_request_received(self, request: ToolRequest) -> None:
        """Trusted context identities and the allowlisted tool name only."""
        context = request.context
        payload = RequestReceivedPayload(
            tool=request.call.tool,
            gateway_id=context.gateway_id,
            agent_id=context.agent_id,
            session_id=context.session_id,
            workspace_id=context.workspace_id,
        )
        self._executor_audit(
            lambda: repositories.audit_request_received(
                self._store,
                boot_id=self._boot.boot_id,
                request_id=str(request.request_id),
                payload=payload,
            )
        )

    def audit_request_rejected(
        self, request_id: str | None, *, stage: RequestRejectStage, code: RequestRejectCode
    ) -> None:
        payload = RequestRejectedPayload(stage=stage, code=code)
        self._executor_audit(
            lambda: repositories.audit_request_rejected(
                self._store, boot_id=self._boot.boot_id, request_id=request_id, payload=payload
            )
        )

    def audit_policy_decided(
        self,
        request: ToolRequest,
        decision: AuthorizationDecision,
        *,
        phase: PolicyPhase,
        permit_id: str | None,
    ) -> None:
        """The decision exactly as the engine returned it; a missing revision is
        recorded with the closed ``absent`` marker, never invented."""
        read_entry = phase is PolicyPhase.INITIAL and request.call.tool in (
            "read_file",
            "list_files",
        )
        digest = None
        resource = None
        if read_entry:
            try:
                intent = build_intent(request, self._boot)
                if isinstance(intent, (ReadFileIntent, ListFilesIntent)):
                    digest, resource = intent.digest, intent.resource
            except (PermitDomainError, canonical.CanonicalError):
                # Record the actual decision and rejection atomically below.
                digest = None
        payload = PolicyDecidedPayload(
            phase=phase,
            effect=decision.effect,
            reason=decision.reason,
            intent_hash=digest,
            resource=resource,
            policy_revision=(
                decision.policy_revision
                if decision.policy_revision is not None
                else ABSENT_REVISION
            ),
        )
        if read_entry and digest is None:
            self._executor_audit(
                lambda: repositories.audit_intent_rejected(
                    self._store,
                    boot_id=self._boot.boot_id,
                    request_id=str(request.request_id),
                    decision=payload,
                    rejection=RequestRejectedPayload(
                        stage=RequestRejectStage.INTENT, code=RequestRejectCode.INVALID_REQUEST
                    ),
                )
            )
            raise WorkspaceError("invalid_request")
        revision = decision.policy_revision
        if (
            read_entry
            and decision.effect == "allow"
            and revision is not None
            and revision != self._boot.policy_revision
        ):
            mismatch = PolicyRevisionMismatchPayload(
                phase=phase,
                reason=RevisionMismatchReason.BOOT_REVISION_MISMATCH,
                expected_revision=self._boot.policy_revision,
                observed_revision=revision,
            )
            self._executor_audit(
                lambda: repositories.audit_policy_revision_mismatch(
                    self._store,
                    boot_id=self._boot.boot_id,
                    request_id=str(request.request_id),
                    decision=payload,
                    mismatch=mismatch,
                )
            )
            raise WorkspaceError("policy_error")
        self._executor_audit(
            lambda: repositories.audit_policy_decided(
                self._store,
                boot_id=self._boot.boot_id,
                request_id=str(request.request_id),
                payload=payload,
                permit_id=permit_id,
            )
        )

    def audit_revision_drift(
        self, request: ToolRequest, *, expected: str, observed: str, permit_id: str | None
    ) -> None:
        payload = PolicyRevisionMismatchPayload(
            phase=PolicyPhase.PRE_IO,
            reason=RevisionMismatchReason.EVALUATION_REVISION_DRIFT,
            expected_revision=expected,
            observed_revision=observed,
        )
        self._executor_audit(
            lambda: repositories.audit_policy_revision_mismatch(
                self._store,
                boot_id=self._boot.boot_id,
                request_id=str(request.request_id),
                mismatch=payload,
                permit_id=permit_id,
            )
        )

    # -- commit gate and finalization --------------------------------------------

    def commit_gate_callback(
        self, reservation: Reservation, *, deadline_monotonic: float | None
    ) -> "CommitGateCallback":
        """The opaque callback the workspace invokes immediately before rename.

        The deadline is evaluated before the store transaction and re-checked
        inside it by the repository (spec 13.5). Errors are translated to
        closed workspace codes here so the executor can classify the failure
        without importing storage internals at its boundary.
        """
        return CommitGateCallback(
            self._store,
            reservation=reservation,
            boot_id=self._boot.boot_id,
            deadline_monotonic=deadline_monotonic,
        )

    def finalize_committed(self, reservation: Reservation) -> None:
        """P6 after a verified rename: REDEEMING→COMMITTED, attempt DONE, audit,
        and terminal pending-content deletion in one transaction."""
        repositories.finalize_attempt(
            self._store,
            attempt_id=reservation.attempt_id,
            permit_id=reservation.permit_id,
            outcome=AttemptOutcome.COMMITTED,
            outcome_source=OutcomeSource.LIVE,
            error_code=None,
            boot_id=self._boot.boot_id,
        )

    def finalize_failed(self, reservation: Reservation, error: AttemptError) -> None:
        """P7 for a proven pre-rename or nonzero-NTSTATUS failure."""
        repositories.finalize_attempt(
            self._store,
            attempt_id=reservation.attempt_id,
            permit_id=reservation.permit_id,
            outcome=AttemptOutcome.FAILED,
            outcome_source=OutcomeSource.LIVE,
            error_code=error,
            boot_id=self._boot.boot_id,
        )


class CommitGateCallback:
    """Callable commit gate with outcome evidence for executor classification.

    ``passed`` flips true only after the COMMIT_ISSUED transaction commits;
    the executor uses it to distinguish staging failures from rename failures.
    """

    def __init__(
        self,
        store: StateStore,
        *,
        reservation: Reservation,
        boot_id: str,
        deadline_monotonic: float | None,
    ) -> None:
        self._store = store
        self._reservation = reservation
        self._boot_id = boot_id
        self._deadline = deadline_monotonic
        self.passed = False

    def __call__(self, identity: tuple[int, int, int]) -> None:
        from miku.workspace.errors import WorkspaceError

        if self._deadline is not None and time.monotonic() >= self._deadline:
            raise WorkspaceError("execution_timeout")
        try:
            repositories.commit_gate(
                self._store,
                attempt_id=self._reservation.attempt_id,
                permit_id=self._reservation.permit_id,
                staging_file_id=_staging_file_id(identity),
                boot_id=self._boot_id,
                deadline_monotonic=self._deadline,
            )
        except StoreError as error:
            if error.code is StoreFailure.COMMIT_GATE_REFUSED:
                raise WorkspaceError("permit_unavailable") from None
            if error.code is StoreFailure.AUDIT_UNAVAILABLE:
                raise WorkspaceError("audit_unavailable") from None
            raise WorkspaceError("store_unavailable") from None
        self.passed = True
