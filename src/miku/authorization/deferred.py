"""Set-once late-binding adapter implementing the PermitGate protocol (M4.6.2).

Exists to break the startup construction cycle documented in
``docs/MILESTONE_4_6_DECISIONS.md`` Part 2: the executor must receive its gate at
construction and never be mutated afterwards, but the real ``PermitService``
requires the verified ``BootState``, which requires the serving MCP server, which
requires the executor. This adapter is constructed empty, injected into the
executor once, and initialized exactly once after boot verification — so the
serving server remains the fingerprinted server and no composition object is
ever mutated.

Before initialization every protocol method fails closed; a partially composed
startup can never execute or approve anything. Initialization is thread-safe,
type-exact and set-once: a conflicting second initialization is a closed
failure, and re-initializing with the identical service object is an idempotent
no-op — mirroring the ``VerifiedIntegrityHolder`` precedent in
``miku.integrity.boot``.
"""

import threading

from miku.audit.chain import PolicyPhase, RequestRejectCode, RequestRejectStage
from miku.authorization.permits import (
    ApprovalRequired,
    CommitGateCallback,
    PermitService,
    Reservation,
)
from miku.domain.models import AuthorizationDecision, ToolRequest
from miku.domain.permits import AttemptError
from miku.storage.errors import StoreError, StoreFailure
from miku.workspace.errors import WorkspaceError


class DeferredPermitGate:
    """The PermitGate protocol over a set-once inner PermitService.

    This class is startup-composition machinery. It is never constructed per
    request and never re-initialized; production creates exactly one instance,
    injects it into the one ToolExecutor, and initializes it exactly once before
    any listener can accept connections.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._service: PermitService | None = None

    def initialize(self, service: PermitService) -> None:
        """Bind the one real permit service exactly once.

        Only an exact ``PermitService`` is accepted — never a substitute or
        fragment. A conflicting second initialization is a closed failure;
        re-initializing with the identical object is an idempotent no-op, as
        documented for ``VerifiedIntegrityHolder.initialize``.
        """
        if type(service) is not PermitService:
            raise StoreError(StoreFailure.INVALID_INPUT)
        with self._lock:
            if self._service is not None:
                if self._service is service:
                    return
                raise StoreError(StoreFailure.STATE_INVARIANT_VIOLATED)
            self._service = service

    def _bound(self) -> PermitService:
        """The initialized service, or a closed failure before initialization.

        A request reaching any gate method before initialization means the
        composition is broken — startup must never have reached a listener.
        Every caller treats this denial as terminal for that request.
        """
        with self._lock:
            service = self._service
        if service is None:
            raise WorkspaceError("permit_unavailable")
        return service

    def _bound_audit(self) -> PermitService:
        with self._lock:
            service = self._service
        if service is None:
            raise WorkspaceError("audit_unavailable")
        return service

    # -- admission (protocol: PermitGate) ---------------------------------------

    def lookup_and_reserve(
        self, request: ToolRequest, *, revision: str
    ) -> "ApprovalRequired | Reservation":
        """Delegate to the bound service; fail closed before initialization."""
        return self._bound().lookup_and_reserve(request, revision=revision)

    def commit_gate_callback(
        self, reservation: Reservation, *, deadline_monotonic: float | None
    ) -> CommitGateCallback:
        return self._bound().commit_gate_callback(
            reservation, deadline_monotonic=deadline_monotonic
        )

    def finalize_committed(self, reservation: Reservation) -> None:
        self._bound().finalize_committed(reservation)

    def finalize_failed(self, reservation: Reservation, error: AttemptError) -> None:
        self._bound().finalize_failed(reservation, error)

    # -- executor-path audit (protocol: PermitGate) ------------------------------

    def audit_request_received(self, request: ToolRequest) -> None:
        self._bound_audit().audit_request_received(request)

    def audit_request_rejected(
        self, request_id: str | None, *, stage: RequestRejectStage, code: RequestRejectCode
    ) -> None:
        self._bound_audit().audit_request_rejected(request_id, stage=stage, code=code)

    def audit_policy_decided(
        self,
        request: ToolRequest,
        decision: AuthorizationDecision,
        *,
        phase: PolicyPhase,
        permit_id: str | None,
    ) -> None:
        self._bound_audit().audit_policy_decided(
            request, decision, phase=phase, permit_id=permit_id
        )

    def audit_revision_drift(
        self, request: ToolRequest, *, expected: str, observed: str, permit_id: str | None
    ) -> None:
        self._bound_audit().audit_revision_drift(
            request, expected=expected, observed=observed, permit_id=permit_id
        )
