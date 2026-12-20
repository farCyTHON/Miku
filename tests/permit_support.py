"""M4.4 test support: drive the real permit flow; nothing here auto-approves.

Every helper composes the genuine production-path components — real SQLite
store, real boot verification, real ``PermitService`` reservation, the real
operator approval transaction and the real workspace commit gate. Test-only
means the *composition* is a test fixture; no shortcut, no secret access, no
state manipulation exists here beyond what the control plane exposes.
"""

from __future__ import annotations

import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from miku.authorization.deferred import DeferredPermitGate
from miku.authorization.permits import PermitService, SecretRegistry
from miku.authorization.service import ApprovalRequiredError, ToolExecutor
from miku.domain.models import (
    AuthorizationDecision,
    RequestContext,
    Resource,
    ToolRequest,
)
from miku.domain.operators import ROLE_APPROVER, ROLE_AUDITOR, credential_digest
from miku.domain.permits import BootState
from miku.integrity.boot import verify_startup_integrity
from miku.storage.repositories import add_operator, get_approval_row
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import ToolResult
from tests.integrity.support import IntegrityCase, run_async


@dataclass
class PermittingPolicy:
    """A test-only always-Allow policy whose revision is the composition boot's.

    Keeping the policy revision equal to the boot revision is what makes the
    three Cedar evaluation points consistent in a test composition; a review
    bundle with a different revision models the revocation/changed-revision
    adversarial cases explicitly instead.
    """

    revision: str
    calls: list[tuple[ToolRequest, Resource]] = field(default_factory=list)

    def evaluate(self, request: ToolRequest, resource: Resource) -> AuthorizationDecision:
        self.calls.append((request, resource))
        return AuthorizationDecision(
            effect="allow", reason="policy_allowed", policy_revision=self.revision
        )


@dataclass
class PermitCase:
    """One complete permit-capable composition for executor-level tests."""

    integrity: IntegrityCase
    boot: BootState
    registry: SecretRegistry
    service: PermitService
    policy: PermittingPolicy
    executor: ToolExecutor
    context: RequestContext
    operator_id: str

    def request(self, tool: str, path: str, content: str = "") -> ToolRequest:
        arguments: dict[str, str] = {"path": path}
        if tool == "write_file":
            arguments["content"] = content
        return ToolRequest.model_validate(
            {
                "request_id": uuid.uuid4(),
                "context": self.context,
                "call": {"tool": tool, "arguments": arguments},
            }
        )

    def run(self, tool: str, path: str = ".", content: str = "") -> ToolResult:
        """Run one tool call. Writes drive the real two-call approval flow."""
        if tool != "write_file":
            return self.executor.execute(self.request(tool, path, content))
        return self.approved_write(path, content)

    def approval_id_for_first_call(
        self, path: str, content: str, *, executor: ToolExecutor | None = None
    ) -> str:
        """The first write call must produce exactly one pending approval."""
        active = executor or self.executor
        try:
            active.execute(self.request("write_file", path, content))
        except ApprovalRequiredError as error:
            return error.approval_id
        raise AssertionError("write without a permit must require approval")

    def approve(self, approval_id: str) -> str:
        """The real A2 operator decision with genuine echo digests."""
        row = get_approval_row(self.integrity.store, approval_id=approval_id)
        assert row is not None
        # The genuine operator workflow: retrieve the content, then decide.
        self.service.retrieve_content_for_review(
            approval_id, operator_id=self.operator_id, boot=self.boot
        )
        return self.service.approve(
            approval_id,
            operator_id=self.operator_id,
            boot=self.boot,
            echo_intent_hash=str(row["intent_hash"]),
            echo_content_sha256=str(row["content_sha256"]),
        )

    def approved_write(
        self, path: str, content: str, *, executor: ToolExecutor | None = None
    ) -> ToolResult:
        """The full real flow: request → approval → operator approve → redeem.

        ``executor`` defaults to this case's executor; tests that build their
        own workspace/executor pair (e.g. pre-provisioned hostile entries)
        pass it so both the approval-creating call and the redemption call
        run through the same executor — the binding itself never depends on
        the executor instance, only on the request intent and boot.
        """
        active = executor or self.executor
        approval_id = self.approval_id_for_first_call(path, content, executor=executor)
        self.approve(approval_id)
        return active.execute(self.request("write_file", path, content))

    def approved_write_request(
        self, make_request: object, *, executor: ToolExecutor | None = None
    ) -> ToolResult:
        """The real two-call flow driven with caller-shaped requests.

        ``make_request`` is a zero-argument factory returning a fresh
        ``ToolRequest`` (fresh UUID) for the same logical call; both the
        approval-creating call and the redemption call use it, exactly like
        the fixed-scenario demo client does. Denials surface unchanged from
        the first call because they precede approval creation.
        """
        active = executor or self.executor
        try:
            active.execute(make_request())  # type: ignore[operator]
        except ApprovalRequiredError as error:
            approval_id = error.approval_id
        else:
            raise AssertionError("write without a permit must require approval")
        self.approve(approval_id)
        return active.execute(make_request())  # type: ignore[operator]

    def close(self) -> None:
        self.integrity.close()


def permit_case(
    tmp_path: Path,
    *,
    session_id: str = "test-session",
    workspace_id: str = "demo-workspace",
    gateway_id: str = "test-gateway",
    policy_revision: str | None = None,
) -> PermitCase:
    """Build the real composition: verified boot, live registry, wired executor."""
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    case = IntegrityCase(tmp_path, workspace_id=workspace_id, gateway_id=gateway_id)
    boot_kwargs: dict[str, str] = {}
    if policy_revision is not None:
        boot_kwargs["policy_revision"] = policy_revision
    boot = run_async(
        verify_startup_integrity(
            case.store, case.workspace, case.server, case.settings, **boot_kwargs
        )  # type: ignore[arg-type]
    )
    registry = SecretRegistry()
    service = PermitService(case.store, registry=registry, boot=boot)
    policy = PermittingPolicy(revision=boot.policy_revision)
    # M4.6.2: the executor is wired through the DeferredPermitGate adapter — the
    # exact production composition shape — so the entire permit/adversarial
    # suite exercises delegation, not only the direct service. The case still
    # exposes the service for control-plane operations (approval, inspection).
    deferred = DeferredPermitGate()
    deferred.initialize(service)
    executor = ToolExecutor(case.workspace, policy_engine=policy, permits=deferred)
    operator_id = str(uuid.uuid4())
    credential = "op1_" + "P" * 43
    add_operator(
        case.store,
        operator_id=operator_id,
        display_name="permit-test-operator",
        roles=ROLE_APPROVER | ROLE_AUDITOR,
        credential_hash=credential_digest(credential),
    )
    context = RequestContext(
        gateway_id=boot.gateway_id,
        agent_id="test-agent",
        session_id=session_id,
        workspace_id=boot.workspace_id,
    )
    return PermitCase(
        integrity=case,
        boot=boot,
        registry=registry,
        service=service,
        policy=policy,
        executor=executor,
        context=context,
        operator_id=operator_id,
    )


def permit_state(case: PermitCase, permit_id: str) -> str:
    """The durable state of one permit, for assertions."""
    conn = case.integrity.store.connect(read_only=True)
    try:
        row = conn.execute("SELECT state FROM permits WHERE permit_id = ?", (permit_id,)).fetchone()
        assert row is not None
        return str(row[0])
    finally:
        conn.close()


def permit_id_for_approval(case: PermitCase, approval_id: str) -> str:
    conn = case.integrity.store.connect(read_only=True)
    try:
        row = conn.execute(
            "SELECT permit_id FROM permits WHERE approval_id = ?", (approval_id,)
        ).fetchone()
        assert row is not None
        return str(row[0])
    finally:
        conn.close()


def attempt_rows(case: PermitCase) -> list[tuple[object, ...]]:
    conn = case.integrity.store.connect(read_only=True)
    try:
        return list(
            conn.execute(
                "SELECT attempt_id, permit_id, phase, outcome, error_code, staging_name"
                " FROM execution_attempts"
            ).fetchall()
        )
    finally:
        conn.close()


def pending_content_count(case: PermitCase, approval_id: str) -> int:
    conn = case.integrity.store.connect(read_only=True)
    try:
        return int(
            conn.execute(
                "SELECT count(*) FROM pending_contents WHERE approval_id = ?", (approval_id,)
            ).fetchone()[0]
        )
    finally:
        conn.close()


def workspace_error(case: PermitCase, tool: str, path: str, content: str = "") -> str:
    """Run one call expecting a closed WorkspaceError; return its code."""
    try:
        case.executor.execute(case.request(tool, path, content))
    except WorkspaceError as error:
        return error.code
    raise AssertionError(f"expected a closed WorkspaceError from {tool}")
