"""M4.6.3 test support: the genuine production-shape composition with a real Cedar engine.

Everything here composes real production components exactly as server_cli does:
real validated CedarPolicyEngine, real boot verification with the engine's own
revision, real PermitService bound to the verified BootState, real
DeferredPermitGate initialized once, real RestrictedWorkspace and SQLite store.
The only test-quality difference from production is the fixture policy text and
the in-process construction — no production bypass, no state manipulation.
"""

from __future__ import annotations

import sys
import uuid
from pathlib import Path

import pytest

from miku.authorization.deferred import DeferredPermitGate
from miku.authorization.permits import PermitService, SecretRegistry
from miku.authorization.service import ToolExecutor
from miku.domain.models import RequestContext
from miku.domain.operators import ROLE_APPROVER, ROLE_AUDITOR, credential_digest
from miku.integrity.boot import verify_startup_integrity
from miku.policy.cedar import CedarPolicyBundle, CedarPolicyEngine, default_schema_text
from miku.storage.repositories import add_operator
from tests.cedar_support import TEST_POLICIES
from tests.integrity.support import IntegrityCase, run_async
from tests.permit_support import PermitCase

if sys.platform != "win32":
    pytest.skip(
        "The handle backend currently supports Windows x64/local NTFS only", allow_module_level=True
    )


def cedar_engine(policies: str = TEST_POLICIES) -> CedarPolicyEngine:
    """The real hardened engine over the fixture bundle, no wrapper."""
    return CedarPolicyEngine(
        CedarPolicyBundle(schema_text=default_schema_text(), policies_text=policies)
    )


def cedar_permit_case(
    tmp_path: Path, *, policies: str = TEST_POLICIES, session_id: str = "test-session"
) -> PermitCase:
    """The M4.6.2 production composition shape with a genuine CedarPolicyEngine.

    Mirrors server_cli's ordering: engine first (its validated revision), boot
    verification recording exactly that revision, PermitService against the
    verified BootState, the executor wired through DeferredPermitGate. The
    returned PermitCase exposes the same helpers as the permit suites.
    """
    case = IntegrityCase(tmp_path, workspace_id="test-workspace", gateway_id="test-gateway")
    engine = cedar_engine(policies)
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
    operator_id = str(uuid.uuid4())
    credential = "op1_" + "P" * 43
    add_operator(
        case.store,
        operator_id=operator_id,
        display_name="cedar-runtime-operator",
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
        policy=None,  # type: ignore[arg-type]  # real engine lives inside the executor
        executor=executor,
        context=context,
        operator_id=operator_id,
    )
