"""M4.6.2 DeferredPermitGate: set-once binding, fail-closed surface, delegation.

Windows-only where a real PermitService is needed (boot verification requires
the native workspace backend); pure adapter mechanics run everywhere.
"""

import sys
import threading

import pytest

from miku.authorization.deferred import DeferredPermitGate
from miku.authorization.permits import PermitService
from miku.storage.errors import StoreError, StoreFailure
from miku.workspace.errors import WorkspaceError

PROTOCOL_METHODS = (
    "lookup_and_reserve",
    "commit_gate_callback",
    "finalize_committed",
    "finalize_failed",
    "audit_request_received",
    "audit_request_rejected",
    "audit_policy_decided",
    "audit_revision_drift",
)


def test_implements_every_protocol_method():
    from miku.authorization.permits import PermitGate

    missing = [name for name in PROTOCOL_METHODS if not hasattr(PermitGate, name)]
    assert missing == [], "protocol inventory drifted — update the adapter review"
    for name in PROTOCOL_METHODS:
        assert callable(getattr(DeferredPermitGate, name, None)), name


def test_statically_conforms_to_permit_gate_protocol():
    # The runtime half of the conformance proof; the static half is the mypy
    # assignment in this same test module (see module bottom).
    from miku.authorization.permits import PermitGate

    gate: PermitGate = DeferredPermitGate()  # noqa: F841 — runtime assignment must work


def test_uninitialized_admission_methods_fail_closed():
    gate = DeferredPermitGate()
    with pytest.raises(WorkspaceError) as error:
        gate.lookup_and_reserve(None, revision="rev")  # type: ignore[arg-type]
    assert str(error.value) == "permit_unavailable"
    with pytest.raises(WorkspaceError):
        gate.commit_gate_callback(None, deadline_monotonic=None)  # type: ignore[arg-type]
    with pytest.raises(WorkspaceError):
        gate.finalize_committed(None)  # type: ignore[arg-type]
    with pytest.raises(WorkspaceError):
        gate.finalize_failed(None, None)  # type: ignore[arg-type]


def test_uninitialized_audit_methods_fail_closed_as_audit_unavailable():
    gate = DeferredPermitGate()
    for invocation in (
        lambda: gate.audit_request_received(None),  # type: ignore[arg-type]
        lambda: gate.audit_request_rejected(None, stage=None, code=None),  # type: ignore[arg-type]
        lambda: gate.audit_policy_decided(None, None, phase=None, permit_id=None),  # type: ignore[arg-type]
        lambda: gate.audit_revision_drift(None, expected="a", observed="b", permit_id=None),  # type: ignore[arg-type]
    ):
        with pytest.raises(WorkspaceError) as error:
            invocation()
        assert str(error.value) == "audit_unavailable"


def test_initialize_rejects_wrong_type():
    gate = DeferredPermitGate()
    with pytest.raises(StoreError) as error:
        gate.initialize(object())  # type: ignore[arg-type]
    assert error.value.code is StoreFailure.INVALID_INPUT


@pytest.mark.skipif(sys.platform != "win32", reason="boot verification requires Windows")
def test_set_once_semantics_with_real_service(tmp_path):
    """Initialize once, idempotent identical re-init, conflicting re-init fails."""
    from tests.permit_support import permit_case

    case = permit_case(tmp_path)
    try:
        gate = DeferredPermitGate()
        gate.initialize(case.service)
        # Idempotent: same object again is a no-op.
        gate.initialize(case.service)
        with pytest.raises(StoreError) as error:
            gate.initialize(
                PermitService(case.integrity.store, registry=case.registry, boot=case.boot)
            )
        assert error.value.code is StoreFailure.STATE_INVARIANT_VIOLATED
    finally:
        case.integrity.close()


@pytest.mark.skipif(sys.platform != "win32", reason="boot verification requires Windows")
def test_concurrent_initialization_exactly_one_winner(tmp_path):
    from tests.permit_support import permit_case

    case = permit_case(tmp_path)
    try:
        gate = DeferredPermitGate()
        other = PermitService(case.integrity.store, registry=case.registry, boot=case.boot)
        outcomes: list[str] = []
        barrier = threading.Barrier(2)

        def contender(service):
            barrier.wait()
            try:
                gate.initialize(service)
                outcomes.append("won")
            except StoreError as error:
                outcomes.append(str(error.code))

        threads = [
            threading.Thread(target=contender, args=(case.service,)),
            threading.Thread(target=contender, args=(other,)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        # Exactly one winner; the loser sees the closed invariant failure —
        # unless both raced the identical-object path, which cannot happen here
        # because the services are distinct objects.
        assert sorted(outcomes) == [str(StoreFailure.STATE_INVARIANT_VIOLATED), "won"]
    finally:
        case.integrity.close()


@pytest.mark.skipif(sys.platform != "win32", reason="boot verification requires Windows")
def test_delegation_reaches_inner_service(tmp_path):
    """Audit delegation proof: appending through the adapter writes durable events."""
    import uuid

    from miku.domain.models import RequestContext, ToolRequest, WriteFileArguments, WriteFileCall
    from tests.integrity.support import audit_events
    from tests.permit_support import permit_case

    case = permit_case(tmp_path)
    try:
        gate = DeferredPermitGate()
        gate.initialize(case.service)
        request = ToolRequest(
            request_id=uuid.uuid4(),
            context=RequestContext(
                gateway_id=case.boot.gateway_id,
                agent_id="demo-agent",
                session_id="sess-delegation",
                workspace_id=case.boot.workspace_id,
            ),
            call=WriteFileCall(
                tool="write_file", arguments=WriteFileArguments(path="a.txt", content="x")
            ),
        )
        before = len(audit_events(case.integrity.store))
        gate.audit_request_received(request)
        after = audit_events(case.integrity.store)
        assert len(after) == before + 1
        assert after[-1][0] == "request_received"
    finally:
        case.integrity.close()
