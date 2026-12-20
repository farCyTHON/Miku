"""The sole application entry point to list_files, read_file, and write_file."""

import math
import time
from collections.abc import Callable
from typing import NoReturn

from pydantic import ValidationError

from miku.audit.chain import PolicyPhase, RequestRejectCode, RequestRejectStage
from miku.authorization.permits import (
    ApprovalRequired,
    PermitFailure,
    PermitGate,
    PermitGateError,
    Reservation,
)
from miku.domain.models import (
    AuthorizationDecision,
    Resource,
    ToolRequest,
    WriteFileCall,
    resource_for,
)
from miku.domain.permits import APPROVAL_REQUIRED, AttemptError
from miku.policy.deny import DenyAllPolicyEngine
from miku.policy.interface import PolicyEngine
from miku.storage.errors import StoreError, StoreFailure
from miku.workspace.errors import FailureCode, WorkspaceError
from miku.workspace.models import ToolResult
from miku.workspace.paths import validate_path
from miku.workspace.sandbox import RestrictedWorkspace


class _PolicyAuditFailure(WorkspaceError):
    """An audit append failed after pre-I/O authorization already failed."""

    def __init__(self) -> None:
        super().__init__("audit_unavailable")


class ApprovalRequiredError(WorkspaceError):
    """A write passed Cedar but has no live permit: a human decision is required.

    Carries the approval UUID for the structured gateway error. The identifier
    is not a secret and grants no execution authority (spec 13.2).
    """

    def __init__(self, approval_id: str) -> None:
        super().__init__("approval_required")
        self.approval_id = approval_id


_PERMIT_FAILURE_MAP: dict[PermitFailure, FailureCode] = {
    PermitFailure.PERMIT_UNAVAILABLE: "permit_unavailable",
    PermitFailure.OPERATION_IN_PROGRESS: "operation_in_progress",
    PermitFailure.QUEUE_FULL: "approval_queue_full",
    PermitFailure.REVISION_MISMATCH: "policy_error",
    PermitFailure.INVALID: "invalid_request",
    PermitFailure.STORE_ERROR: "store_unavailable",
    PermitFailure.AUDIT_ERROR: "audit_unavailable",
}
"""Public mappings deliberately collapse redemption detail: a wrong secret, an
expired permit, a mismatched intent and a missing permit are indistinguishable
beyond ``permit_unavailable`` (spec 13.4). Each refused redemption is recorded
as a durable ``permit_unavailable`` audit event carrying its closed
``PermitUnavailableReason``; if that record cannot commit, the request is denied
with ``audit_unavailable`` instead (spec 12.5, ADR-049)."""


def _attempt_error_for(code: str, *, gate_passed: bool) -> AttemptError:
    """The truthful closed failure classification for one failed write.

    ``gate_passed`` separates failures before the rename could ever happen
    from a nonzero NTSTATUS after a passed gate. Revocation that raced ahead
    is recorded by the P4 transaction itself, not here.
    """
    if code == "execution_timeout":
        return AttemptError.DEADLINE_EXPIRED
    if code in ("policy_error", "policy_denied"):
        return AttemptError.POLICY_ERROR
    if code in ("store_unavailable", "audit_unavailable"):
        return AttemptError.STORE_UNAVAILABLE
    if code == "permit_unavailable":
        return AttemptError.COMMIT_GATE_REFUSED
    if gate_passed:
        return AttemptError.RENAME_FAILED
    return AttemptError.STAGING_FAILED


class ToolExecutor:
    """Internal, dependency-injected boundary; default policy always denies.

    Test policies exercise primitives through this same boundary. No runtime
    option selects a permitting policy. When ``permits`` is None, every write
    is denied with ``permit_unavailable`` after the initial Cedar evaluation:
    a policy Allow is never execution authority on its own (I2). M4.6.2
    (ADR-055) retires I12: production now injects the full audit gate
    precisely because executor-path audit requires it.

    Executor-path audit (spec 12.2, 13.3) is emitted through the injected gate,
    so every permit-capable composition audits and the gate-less production
    composition stays unchanged. With a gate: ``request_received`` once the
    request revalidates; ``request_rejected`` when validation stops it;
    ``policy_decided`` for every Cedar evaluation that returns a decision;
    ``policy_revision_mismatch`` when a revision comparison fails. An audit
    failure denies before any further step.
    """

    def __init__(
        self,
        workspace: RestrictedWorkspace,
        *,
        policy_engine: PolicyEngine | None = None,
        permits: PermitGate | None = None,
    ) -> None:
        self._workspace = workspace
        self._policy = policy_engine if policy_engine is not None else DenyAllPolicyEngine()
        self._permits = permits

    def _evaluate(self, request: ToolRequest, resource: Resource) -> AuthorizationDecision:
        """One Cedar evaluation; an engine failure has no decision to record."""
        try:
            result = self._policy.evaluate(request, resource)
            if not isinstance(result, AuthorizationDecision):
                raise WorkspaceError("policy_error")
            return AuthorizationDecision.model_validate(result)
        except Exception:
            raise WorkspaceError("policy_error") from None

    @staticmethod
    def _revision_of(decision: AuthorizationDecision) -> str:
        """The authorizing revision of an Allow; anything else is a closed denial."""
        if decision.effect != "allow":
            raise WorkspaceError("policy_denied")
        if decision.policy_revision is None:
            raise WorkspaceError("policy_error")
        return decision.policy_revision

    def _reject(
        self, request_id: str | None, stage: RequestRejectStage, error: WorkspaceError
    ) -> NoReturn:
        """Audit a validation rejection (when a gate is composed), then deny.

        Spec 12.5: if the rejection cannot be audited, the denial becomes
        ``audit_unavailable``. Only closed rejection codes are recorded.
        """
        if self._permits is not None:
            self._permits.audit_request_rejected(
                request_id, stage=stage, code=RequestRejectCode(error.code)
            )
        raise error

    def execute(
        self, request: ToolRequest, *, max_execution_seconds: float | None = None
    ) -> ToolResult:
        """Validate, authorize, prepare safe handles, then reauthorize and perform I/O.

        When supplied, the deadline is checked before each authorization phase and
        before the protected filesystem operation. It cannot preempt a native
        filesystem syscall once that syscall has started; bounded local I/O is
        the primary mitigation for that residual risk.
        """
        deadline: float | None = None

        def fail_if_expired() -> None:
            if deadline is not None and time.monotonic() >= deadline:
                raise WorkspaceError("execution_timeout")

        try:
            if max_execution_seconds is not None:
                if not math.isfinite(max_execution_seconds) or max_execution_seconds <= 0:
                    raise WorkspaceError("invalid_request")
                deadline = time.monotonic() + max_execution_seconds
            fail_if_expired()
            try:
                request = ToolRequest.model_validate(request)
            except (ValidationError, ValueError, TypeError):
                raise WorkspaceError("invalid_request") from None
        except WorkspaceError as error:
            # No revalidated request exists, so no request id is trusted.
            self._reject(None, RequestRejectStage.REQUEST, error)
        audit = self._permits
        if audit is not None:
            audit.audit_request_received(request)
        request_id = str(request.request_id)
        try:
            if request.context.workspace_id != self._workspace.workspace_id:
                raise WorkspaceError("workspace_mismatch")
            parts = validate_path(
                request.call.arguments.path, allow_root=request.call.tool == "list_files"
            )
            content: bytes | None = None
            if isinstance(request.call, WriteFileCall):
                try:
                    content = request.call.arguments.content.encode("utf-8", errors="strict")
                except UnicodeError:
                    raise WorkspaceError("invalid_content") from None
                if len(content) > self._workspace.limits.max_file_bytes:
                    raise WorkspaceError("limit_exceeded")
            # The resource comes only from the pinned workspace identity and the
            # components accepted by validate_path; tool arguments cannot name one.
            # Root listings use the workspace; subdirectory listings their directory.
            resource: Resource
            try:
                resource = resource_for(request.call.tool, self._workspace.workspace_id, parts)
            except (ValidationError, ValueError):
                raise WorkspaceError("invalid_path") from None
            fail_if_expired()
        except WorkspaceError as error:
            self._reject(request_id, RequestRejectStage.VALIDATION, error)
        decision = self._evaluate(request, resource)
        # A write Allow is recorded by the permit gate, which alone can tell an
        # initial call from a redeeming one; every other entry decision here.
        gated = request.call.tool in APPROVAL_REQUIRED and decision.effect == "allow"
        if audit is not None and not gated:
            audit.audit_policy_decided(request, decision, phase=PolicyPhase.INITIAL, permit_id=None)
        revision = self._revision_of(decision)
        try:
            fail_if_expired()
        except WorkspaceError:
            if audit is not None and gated:
                # The deadline stopped the call before the gate: not a redemption.
                audit.audit_policy_decided(
                    request, decision, phase=PolicyPhase.INITIAL, permit_id=None
                )
            raise

        reservation: Reservation | None = None
        if request.call.tool in APPROVAL_REQUIRED:
            reservation = self._admit_write(request, revision)
        permit_id = reservation.permit_id if reservation is not None else None

        def authorize() -> None:
            fail_if_expired()
            observed_decision = self._evaluate(request, resource)
            observed = observed_decision.policy_revision
            denied = observed_decision.effect != "allow"
            policy_failed = denied or observed != revision
            try:
                if audit is not None:
                    audit.audit_policy_decided(
                        request, observed_decision, phase=PolicyPhase.PRE_IO, permit_id=permit_id
                    )
                    if not denied and observed is not None and observed != revision:
                        audit.audit_revision_drift(
                            request, expected=revision, observed=observed, permit_id=permit_id
                        )
            except WorkspaceError as error:
                if error.code == "audit_unavailable" and policy_failed:
                    raise _PolicyAuditFailure() from error
                raise
            if self._revision_of(observed_decision) != revision:
                raise WorkspaceError("policy_error")
            fail_if_expired()

        if reservation is None:
            try:
                fail_if_expired()
                return self._workspace._execute(request, parts, content, authorize)
            except WorkspaceError:
                raise
            except Exception:
                raise WorkspaceError("filesystem_unavailable") from None
        return self._execute_reserved_write(
            request, parts, content, authorize, reservation, deadline
        )

    # -- M4.4 permit-gated write path -----------------------------------------------

    def _admit_write(self, request: ToolRequest, revision: str) -> Reservation:
        """The execution authorization boundary immediately after Cedar #1.

        No gate means no write, whatever the policy said (I2). Every gate
        outcome other than a reservation is a closed denial; an approval
        request never touches the filesystem.
        """
        if self._permits is None:
            raise WorkspaceError("permit_unavailable")
        try:
            outcome = self._permits.lookup_and_reserve(request, revision=revision)
        except PermitGateError as error:
            raise WorkspaceError(_PERMIT_FAILURE_MAP[error.code]) from None
        if isinstance(outcome, ApprovalRequired):
            raise ApprovalRequiredError(outcome.approval_id)
        return outcome

    def _execute_reserved_write(
        self,
        request: ToolRequest,
        parts: tuple[str, ...],
        content: bytes | None,
        authorize: Callable[[], None],
        reservation: Reservation,
        deadline: float | None,
    ) -> ToolResult:
        """Run the two-phase write protocol for one committed reservation.

        Failure truth rules (spec 9.3): before the commit gate, no rename is
        possible, so every failure finalizes FAILED. After the gate, a nonzero
        NTSTATUS is a proven failure; anything uncertain — post-rename
        verification or a failed finalization transaction — is reported as
        ``execution_outcome_unknown`` and left durable for recovery. Nothing
        is ever retried.
        """
        assert self._permits is not None
        gate = self._permits.commit_gate_callback(reservation, deadline_monotonic=deadline)
        try:
            result = self._workspace._execute(
                request,
                parts,
                content,
                authorize,
                staging_name=reservation.staging_name,
                commit_gate=gate,
            )
        except _PolicyAuditFailure:
            # P7 is independent of the failed append. No rename was possible;
            # a second outage leaves the reservation unresolved, not committed.
            try:
                self._permits.finalize_failed(reservation, AttemptError.POLICY_ERROR)
            except StoreError as terminal_error:
                raise WorkspaceError("audit_unavailable") from terminal_error
            raise
        except WorkspaceError as error:
            if error.code == "execution_outcome_unknown":
                # Post-rename uncertainty: never finalize as a failure, never retry.
                raise
            attempt_error = _attempt_error_for(error.code, gate_passed=gate.passed)
            self._finalize_failure_or_unknown(reservation, attempt_error)
            raise
        except Exception:
            self._finalize_failure_or_unknown(reservation, AttemptError.STAGING_FAILED)
            raise WorkspaceError("filesystem_unavailable") from None
        try:
            self._permits.finalize_committed(reservation)
        except StoreError:
            # The rename happened but its durable record did not: the honest
            # answer is unknown, and recovery reconciles the attempt later.
            raise WorkspaceError("execution_outcome_unknown") from None
        return result

    def _finalize_failure_or_unknown(
        self, reservation: Reservation, attempt_error: AttemptError
    ) -> None:
        """P7 finalization; tolerate a permit already terminal through P4."""
        assert self._permits is not None
        try:
            self._permits.finalize_failed(reservation, attempt_error)
        except StoreError as error:
            if error.code is StoreFailure.ILLEGAL_TRANSITION:
                # The permit is already terminal — operator revocation won the
                # race (P4) and recorded the truthful outcome atomically.
                return
            raise WorkspaceError("execution_outcome_unknown") from None
