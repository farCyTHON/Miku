"""M4.4 adversarial groups GATE, BIND, REPLAY, REV and FP (spec 18).

Every test uses a real SQLite store, a real handle-pinned workspace and the
genuine two-call approval flow through ``tests.permit_support`` — no mocks of
the security mechanism under test, no auto-approval anywhere.
"""

from __future__ import annotations

import sys

import pytest

from miku.authorization.permits import ApprovalRequired, PermitFailure, PermitGateError
from miku.authorization.service import ApprovalRequiredError, ToolExecutor
from miku.policy.deny import DenyAllPolicyEngine
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import WriteReceipt
from tests.permit_support import (
    PermitCase,
    attempt_rows,
    permit_case,
    permit_id_for_approval,
    permit_state,
)

if sys.platform != "win32":
    pytest.skip(
        "The handle backend currently supports Windows x64/local NTFS only", allow_module_level=True
    )


@pytest.fixture
def case(tmp_path):
    composition = permit_case(tmp_path)
    try:
        yield composition
    finally:
        composition.close()


def approvals_count(case: PermitCase) -> int:
    conn = case.integrity.store.connect(read_only=True)
    try:
        return int(conn.execute("SELECT count(*) FROM approval_requests").fetchone()[0])
    finally:
        conn.close()


# --- GATE ------------------------------------------------------------------------


def test_gate_permitting_policy_without_gate_denies_every_write(case):
    """I2: Allow alone never writes. No approval is created through the absent gate."""
    executor = ToolExecutor(case.integrity.workspace, policy_engine=case.policy)
    assert executor._permits is None
    before = approvals_count(case)
    with pytest.raises(WorkspaceError) as error:
        executor.execute(case.request("write_file", "gate.txt", "must not exist"))
    assert error.value.code == "permit_unavailable"
    assert not (case.integrity.root / "gate.txt").exists()
    assert approvals_count(case) == before
    assert attempt_rows(case) == []


def test_gate_deny_all_with_gate_never_creates_an_approval(case):
    """I7: Cedar Deny precedes everything; the gate never even sees the request."""
    executor = ToolExecutor(
        case.integrity.workspace,
        policy_engine=DenyAllPolicyEngine(),
        permits=case.service,
    )
    before = approvals_count(case)
    with pytest.raises(WorkspaceError) as error:
        executor.execute(case.request("write_file", "gate.txt", "must not exist"))
    assert error.value.code == "policy_denied"
    assert approvals_count(case) == before
    assert attempt_rows(case) == []
    assert not (case.integrity.root / "gate.txt").exists()


def test_gate_absent_gate_performs_no_filesystem_io(case, monkeypatch):
    """Even the benign inspection path must not run: the denial is pre-I/O."""

    def forbidden(*args, **kwargs):
        pytest.fail("filesystem runner reached without a permit gate")

    monkeypatch.setattr(case.integrity.workspace, "_execute", forbidden)
    executor = ToolExecutor(case.integrity.workspace, policy_engine=case.policy)
    with pytest.raises(WorkspaceError, match="permit_unavailable"):
        executor.execute(case.request("write_file", "gate.txt", "x"))


# --- BIND ------------------------------------------------------------------------


def _approved_permit(case: PermitCase, path: str, content: str) -> tuple[str, str]:
    approval_id = case.approval_id_for_first_call(path, content)
    case.approve(approval_id)
    return approval_id, permit_id_for_approval(case, approval_id)


def test_bind_exact_approved_call_redeems(case):
    approval_id, permit_id = _approved_permit(case, "bind.txt", "exact")
    result = case.executor.execute(case.request("write_file", "bind.txt", "exact"))
    assert result == WriteReceipt(bytes_written=5)
    assert permit_state(case, permit_id) == "COMMITTED"


@pytest.mark.parametrize(
    "path,content",
    [
        ("bind.txt", "exact!"),  # one byte appended to the content
        ("other.txt", "exact"),  # a different file
        ("BIND.txt", "exact"),  # spelling/case variant of the same path key
    ],
)
def test_bind_mutated_call_never_redeems_the_original_permit(case, path, content):
    """Each mutation is a different intent: a NEW approval is required, the
    original permit stays ISSUED, and no filesystem effect occurs."""
    approval_id, permit_id = _approved_permit(case, "bind.txt", "exact")
    approvals_before = approvals_count(case)
    with pytest.raises(ApprovalRequiredError) as raised:
        case.executor.execute(case.request("write_file", path, content))
    assert raised.value.approval_id != approval_id
    assert approvals_count(case) == approvals_before + 1
    assert permit_state(case, permit_id) == "ISSUED"
    assert attempt_rows(case) == []
    assert not (case.integrity.root / "bind.txt").exists()
    assert not (case.integrity.root / "other.txt").exists()
    assert not (case.integrity.root / "BIND.txt").exists()


def _mutated_context_request(case: PermitCase, **changes: str):
    context = case.context.model_dump()
    context.update(changes)
    import uuid

    from miku.domain.models import ToolRequest

    return ToolRequest.model_validate(
        {
            "request_id": uuid.uuid4(),
            "context": context,
            "call": {"tool": "write_file", "arguments": {"path": "bind.txt", "content": "exact"}},
        }
    )


@pytest.mark.parametrize("field", ["session_id", "agent_id"])
def test_bind_identity_mutations_require_distinct_approvals(case, field):
    """A different session or agent is a different intent even with identical
    path and content: new approval, original permit untouched (spec 18 BIND)."""
    approval_id, permit_id = _approved_permit(case, "bind.txt", "exact")
    mutated = _mutated_context_request(case, **{field: "attacker-controlled"})
    with pytest.raises(ApprovalRequiredError) as raised:
        case.executor.execute(mutated)
    assert raised.value.approval_id != approval_id
    assert permit_state(case, permit_id) == "ISSUED"
    assert attempt_rows(case) == []
    assert not (case.integrity.root / "bind.txt").exists()


def test_bind_workspace_mutation_is_rejected_before_any_permit_work(case):
    """A foreign workspace id never reaches the permit lane at all."""
    approval_id, permit_id = _approved_permit(case, "bind.txt", "exact")
    mutated = _mutated_context_request(case, workspace_id="other-workspace")
    with pytest.raises(WorkspaceError, match="workspace_mismatch"):
        case.executor.execute(mutated)
    assert permit_state(case, permit_id) == "ISSUED"
    assert attempt_rows(case) == []


def test_bind_tool_mutation_has_no_matching_permit(case):
    """The intent binds the tool: an approved write cannot authorize anything
    else, and read/list never enter the permit lane in M4 (D-1)."""
    _approved_permit(case, "bind.txt", "exact")
    # Reads of the same spelling are ordinary policy-checked reads, not redemptions.
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("read_file", "bind.txt"))
    assert error.value.code != "approval_required"
    assert attempt_rows(case) == []


def test_bind_revision_mismatch_at_gate_entry_fails_closed(case):
    """REV/BIND overlap: a live revision differing from the composition-fixed
    boot revision is refused before any store work, and the permit is untouched."""
    approval_id, permit_id = _approved_permit(case, "bind.txt", "exact")
    request = case.request("write_file", "bind.txt", "exact")
    with pytest.raises(PermitGateError) as raised:
        case.service.lookup_and_reserve(request, revision="sha256:" + "f" * 64)
    assert raised.value.code is PermitFailure.REVISION_MISMATCH
    assert permit_state(case, permit_id) == "ISSUED"
    assert attempt_rows(case) == []


# --- REPLAY ----------------------------------------------------------------------


def test_replay_same_permit_can_never_be_redeemed_twice(case):
    """After one redemption the registry entry is gone: even a direct service
    re-entry with the identical intent fails with permit_unavailable."""
    approval_id, permit_id = _approved_permit(case, "replay.txt", "once")
    request = case.request("write_file", "replay.txt", "once")
    outcome = case.service.lookup_and_reserve(request, revision=case.boot.policy_revision)
    assert not isinstance(outcome, ApprovalRequired)
    # Direct re-entry into the redemption path: the popped secret is gone.
    from miku.domain.permits import build_intent

    intent = build_intent(request, case.boot)
    with pytest.raises(PermitGateError) as raised:
        case.service._redeem(permit_id, intent, request, case.boot.policy_revision)
    assert raised.value.code is PermitFailure.PERMIT_UNAVAILABLE
    # The reservation winner is exactly one row.
    assert len(attempt_rows(case)) == 1


def test_replay_sql_state_reset_cannot_resurrect_a_consumed_permit(case):
    """Adversarial: drop the transition guard and reset the row to ISSUED.

    Even with the durable state forged back to ISSUED, redemption fails because
    the process-local secret was consumed at the first redemption (spec 5.3).
    """
    approval_id, permit_id = _approved_permit(case, "replay.txt", "once")
    request = case.request("write_file", "replay.txt", "once")
    outcome = case.service.lookup_and_reserve(request, revision=case.boot.policy_revision)
    assert not isinstance(outcome, ApprovalRequired)
    conn = case.integrity.store.connect()
    try:
        triggers = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='permits'"
            ).fetchall()
        ]
        for trigger in triggers:
            conn.execute(f"DROP TRIGGER {trigger}")
        conn.execute("UPDATE permits SET state = 'ISSUED' WHERE permit_id = ?", (permit_id,))
        conn.commit()
    finally:
        conn.close()
    assert permit_state(case, permit_id) == "ISSUED"  # the forgery took effect
    from miku.domain.permits import build_intent

    intent = build_intent(request, case.boot)
    with pytest.raises(PermitGateError) as raised:
        case.service._redeem(permit_id, intent, request, case.boot.policy_revision)
    assert raised.value.code is PermitFailure.PERMIT_UNAVAILABLE


def test_replay_restart_invalidates_issued_permits(case):
    """D-4/A5: a restart revokes outstanding ISSUED permits and clears secrets."""
    approval_id, permit_id = _approved_permit(case, "replay.txt", "once")
    assert permit_state(case, permit_id) == "ISSUED"
    # Simulate restart: sweep with a NEW boot id, as startup reconciliation does.
    import uuid

    case.service.restart_sweep(boot_id=str(uuid.uuid4()))
    assert permit_state(case, permit_id) == "REVOKED"
    assert not case.registry.contains(permit_id)
    request = case.request("write_file", "replay.txt", "once")
    outcome = case.service.lookup_and_reserve(request, revision=case.boot.policy_revision)
    # The permit is dead: a fresh approval is the only path forward (D-2).
    assert isinstance(outcome, ApprovalRequired)
    assert outcome.approval_id != approval_id


# --- REV -------------------------------------------------------------------------


def test_rev_changed_revision_at_execution_evaluation_fails_the_write(case):
    """Cedar re-evaluation returning another revision after reservation is a
    policy_error; the write never happens and the permit reaches FAILED."""

    class FlippingPolicy:
        def __init__(self) -> None:
            self.calls = 0

        def evaluate(self, request, resource):
            self.calls += 1
            decision = case.policy.evaluate(request, resource)
            if self.calls >= 3:  # eval 3 is the pre-I/O authorization of call 2
                from miku.domain.models import AuthorizationDecision

                return AuthorizationDecision(
                    effect="allow",
                    reason="policy_allowed",
                    policy_revision="sha256:" + "2" * 64,
                )
            return decision

    policy = FlippingPolicy()
    executor = ToolExecutor(case.integrity.workspace, policy_engine=policy, permits=case.service)
    approval_id = case.approval_id_for_first_call("rev.txt", "data", executor=executor)
    case.approve(approval_id)
    permit_id = permit_id_for_approval(case, approval_id)
    with pytest.raises(WorkspaceError) as error:
        executor.execute(case.request("write_file", "rev.txt", "data"))
    assert error.value.code == "policy_error"
    assert not (case.integrity.root / "rev.txt").exists()
    assert permit_state(case, permit_id) == "FAILED"
    rows = attempt_rows(case)
    assert len(rows) == 1 and rows[0][2] == "DONE" and rows[0][3] == "FAILED"


def test_rev_boot_changed_permit_is_unredeemable(case):
    """A permit bound to boot B1 can never redeem under boot B2 — the sweep
    revokes it before any redemption is even attempted (spec 7 restart)."""
    approval_id, permit_id = _approved_permit(case, "revboot.txt", "data")
    import uuid

    case.service.restart_sweep(boot_id=str(uuid.uuid4()))
    request = case.request("write_file", "revboot.txt", "data")
    from miku.domain.permits import build_intent

    intent = build_intent(request, case.boot)
    with pytest.raises(PermitGateError) as raised:
        case.service._redeem(permit_id, intent, request, case.boot.policy_revision)
    assert raised.value.code is PermitFailure.PERMIT_UNAVAILABLE


# --- FP --------------------------------------------------------------------------


def test_fp_intent_binds_exact_boot_fingerprints(case):
    """The approval row binds the composition's per-tool and aggregate
    fingerprints; redemption equality is by the intent hash covering both."""
    approval_id, _permit_id = _approved_permit(case, "fp.txt", "data")
    from miku.storage.repositories import get_approval_row

    row = get_approval_row(case.integrity.store, approval_id=approval_id)
    assert row is not None
    assert str(row["tool_fingerprint"]) == case.boot.tool_fingerprints.for_tool("write_file")
    assert str(row["tool_set_fingerprint"]) == case.boot.tool_set_fingerprint
    assert str(row["policy_revision"]) == case.boot.policy_revision
    assert str(row["workspace_instance_id"]) == str(case.boot.workspace_instance)


def test_fp_permit_boot_binding_is_exact(case):
    """The permit row is boot-scoped; a row whose boot differs from the live
    boot can never verify, independent of every other field."""
    approval_id, permit_id = _approved_permit(case, "fp2.txt", "data")
    conn = case.integrity.store.connect(read_only=True)
    try:
        row = conn.execute(
            "SELECT boot_id, intent_hash FROM permits WHERE permit_id = ?", (permit_id,)
        ).fetchone()
    finally:
        conn.close()
    assert row is not None and str(row[0]) == case.boot.boot_id
    # Startup-refusal on a changed tool contract is enforced in the M4.2 layer
    # and covered by tests/integrity/test_boot_integrity.py — this test nails
    # the redemption-side binding the M4.4 layer adds.


# --- M4.3 defect regression: the minted secret is exactly one value ------------------


def test_regression_registry_secret_matches_durable_hash(case):
    """Regression for the M4.3 minting defect: approve() generated one secret
    for the durable ``secret_hash`` while ``registry.issue()`` minted a second,
    divergent one — no permit could ever have redeemed. The test reaches into
    the registry (test-only access) and recomputes the hash: under the defect
    this comparison fails every time."""
    from miku.domain import canonical

    approval_id, permit_id = _approved_permit(case, "mint.txt", "secret-regression")
    entry = case.registry._entries.get(permit_id)
    assert entry is not None, "issued permit must have a live registry entry"
    secret, binding_digest, _mono_issued, _mono_expiry = entry
    from miku.storage import repositories

    row = repositories.get_permit_redemption_row(case.integrity.store, permit_id=permit_id)
    assert row is not None
    assert row["binding_digest"] == binding_digest
    recomputed = canonical.permit_secret_hash(secret, binding_digest)
    assert recomputed == row["secret_hash"], (
        "registry secret and durable hash diverge — the M4.3 two-secret defect"
    )
    # And the raw secret never appears in the durable row.
    assert secret.hex() not in str(row)
