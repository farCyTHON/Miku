"""M4.6.2: with the real CedarPolicyEngine composed, write approval stays mandatory.

The permit suites prove the gate machinery; this file proves the composition
invariant end-to-end with a genuine Cedar engine — not a test-double policy:
a Cedar Allow for write_file still cannot execute without human approval, and
a denied write never creates anything.
"""

import sys
import uuid

import pytest

if sys.platform != "win32":
    pytest.skip(
        "The handle backend currently supports Windows x64/local NTFS only", allow_module_level=True
    )

from miku.authorization.deferred import DeferredPermitGate
from miku.authorization.permits import PermitService, SecretRegistry
from miku.authorization.service import ApprovalRequiredError, ToolExecutor
from miku.domain.models import (
    RequestContext,
    ToolRequest,
    WriteFileArguments,
    WriteFileCall,
)
from miku.integrity.boot import verify_startup_integrity
from miku.policy.cedar import CedarPolicyBundle, CedarPolicyEngine, default_schema_text
from tests.integrity.support import IntegrityCase, run_async

WRITE_PERMITTING_POLICY = """permit (
  principal == Agent::"demo-agent",
  action == Action::"write_file",
  resource is File
) when { resource.workspaceId == context.workspaceId };
"""

WRITE_DENYING_POLICY = """forbid (principal, action, resource is File);
"""


def make_composition(tmp_path, policies_text: str):
    case = IntegrityCase(tmp_path)
    bundle = CedarPolicyBundle(schema_text=default_schema_text(), policies_text=policies_text)
    engine = CedarPolicyEngine(bundle, workspace_ids={"demo-workspace"})
    boot = run_async(
        verify_startup_integrity(
            case.store,
            case.workspace,
            case.server,
            case.settings,
            policy_revision=engine.revision,
        )
    )
    registry = SecretRegistry()
    service = PermitService(case.store, registry=registry, boot=boot)
    deferred = DeferredPermitGate()
    deferred.initialize(service)
    executor = ToolExecutor(case.workspace, policy_engine=engine, permits=deferred)
    return case, boot, executor


def make_write_request(boot, path: str = "target.txt", content: str = "data") -> ToolRequest:
    return ToolRequest(
        request_id=uuid.uuid4(),
        context=RequestContext(
            gateway_id=boot.gateway_id,
            agent_id="demo-agent",
            session_id="sess-cedar-write",
            workspace_id=boot.workspace_id,
        ),
        call=WriteFileCall(
            tool="write_file", arguments=WriteFileArguments(path=path, content=content)
        ),
    )


def test_cedar_allow_write_still_requires_human_approval(tmp_path):
    case, boot, executor = make_composition(tmp_path, WRITE_PERMITTING_POLICY)
    try:
        with pytest.raises(ApprovalRequiredError) as error:
            executor.execute(make_write_request(boot))
        assert error.value.approval_id is not None
        # Nothing was written: a policy Allow is never execution authority (I2).
        assert not (case.root / "target.txt").exists()
    finally:
        case.close()


def test_cedar_allow_write_repeated_request_deduplicates_not_executes(tmp_path):
    case, boot, executor = make_composition(tmp_path, WRITE_PERMITTING_POLICY)
    try:
        with pytest.raises(ApprovalRequiredError) as first:
            executor.execute(make_write_request(boot))
        with pytest.raises(ApprovalRequiredError) as second:
            executor.execute(make_write_request(boot))
        # The identical repeated request is the redemption path; unapproved, it
        # returns the same pending approval — never an execution.
        assert first.value.approval_id == second.value.approval_id
        assert not (case.root / "target.txt").exists()
    finally:
        case.close()


def test_cedar_forbid_write_never_reaches_the_gate(tmp_path):
    case, boot, executor = make_composition(tmp_path, WRITE_DENYING_POLICY)
    try:
        from miku.workspace.errors import WorkspaceError

        with pytest.raises(WorkspaceError) as error:
            executor.execute(make_write_request(boot))
        assert str(error.value) == "policy_denied"
        assert not (case.root / "target.txt").exists()
    finally:
        case.close()
