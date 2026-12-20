"""M4.6.3 Section 3: the complete approval lifecycle end-to-end with a genuine
CedarPolicyEngine in the production composition shape.

The harness invokes the genuine approval transition logic — ``PermitService.approve``
with correct echo digests read from the approval row, exactly what the control
plane's post_approve handler does. No permit rows are inserted directly, no
production listener is created, and no test seam exists in production code.
"""

from __future__ import annotations

import sys
import time

import pytest

from miku.audit.chain import verify_chain
from miku.authorization.permits import ApprovalServiceError
from miku.authorization.service import ApprovalRequiredError
from miku.domain.permits import APPROVAL_TTL_SECONDS, PERMIT_TTL_SECONDS
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import WriteReceipt
from tests.cedar_runtime_support import cedar_permit_case
from tests.permit_support import permit_id_for_approval, permit_state

if sys.platform != "win32":
    pytest.skip(
        "The handle backend currently supports Windows x64/local NTFS only",
        allow_module_level=True,
    )


@pytest.fixture
def case(tmp_path):
    composition = cedar_permit_case(tmp_path)
    (composition.integrity.root / "drafts").mkdir(exist_ok=True)
    try:
        yield composition
    finally:
        composition.close()


def chain_valid(case) -> bool:
    conn = case.integrity.store.connect(read_only=True)
    try:
        verify_chain(conn)
        return True
    finally:
        conn.close()


def test_ttl_constants_are_the_documented_values():
    """D-3 fixed constants: approval 240 s, permit 120 s — verified, not assumed."""
    assert APPROVAL_TTL_SECONDS == 240
    assert PERMIT_TTL_SECONDS == 120


def test_full_lifecycle_request_approve_redeem_write_executes(case):
    """Steps 1-5 of the required lifecycle, all through genuine logic."""
    # 1-2: a policy-authorized write requires approval; nothing is written.
    approval_id = case.approval_id_for_first_call("drafts/lifecycle.txt", "full lifecycle")
    assert not (case.integrity.root / "drafts" / "lifecycle.txt").exists()
    # 3: approval granted through the genuine operator decision logic.
    permit_id = case.approve(approval_id)
    assert permit_state(case, permit_id) == "ISSUED"
    assert not (case.integrity.root / "drafts" / "lifecycle.txt").exists()
    # 4-5: the repeated identical request redeems; the write succeeds.
    result = case.executor.execute(
        case.request("write_file", "drafts/lifecycle.txt", "full lifecycle")
    )
    assert isinstance(result, WriteReceipt)
    assert (case.integrity.root / "drafts" / "lifecycle.txt").read_bytes() == b"full lifecycle"
    assert permit_state(case, permit_id) == "COMMITTED"
    assert chain_valid(case)


def test_replay_after_consumption_requires_new_human_decision(case):
    """Step 6: the terminal permit authorizes nothing; an identical repeat
    creates a NEW approval (documented semantics) and never re-executes."""
    approval_id = case.approval_id_for_first_call("drafts/replay.txt", "original")
    case.approve(approval_id)
    case.executor.execute(case.request("write_file", "drafts/replay.txt", "original"))
    assert permit_state(case, permit_id_for_approval(case, approval_id)) == "COMMITTED"

    (case.integrity.root / "drafts" / "replay.txt").write_bytes(b"tampered externally")
    with pytest.raises(ApprovalRequiredError) as error:
        case.executor.execute(case.request("write_file", "drafts/replay.txt", "original"))
    # A distinct new approval — the consumed one is never resurrected.
    assert error.value.approval_id != approval_id
    # And nothing was rewritten: the file keeps its externally changed content.
    assert (case.integrity.root / "drafts" / "replay.txt").read_bytes() == b"tampered externally"


def test_modified_content_cannot_redeem_the_approval(case):
    """Step 7: a different content is a different intent — no redemption."""
    approval_id = case.approval_id_for_first_call("drafts/intent.txt", "approved content")
    case.approve(approval_id)
    with pytest.raises(ApprovalRequiredError) as error:
        case.executor.execute(case.request("write_file", "drafts/intent.txt", "MODIFIED content"))
    # The modified call creates its own independent pending approval instead.
    assert error.value.approval_id != approval_id
    assert not (case.integrity.root / "drafts" / "intent.txt").exists()


def test_modified_path_cannot_redeem_the_approval(case):
    approval_id = case.approval_id_for_first_call("drafts/original.txt", "same bytes")
    case.approve(approval_id)
    with pytest.raises((ApprovalRequiredError, WorkspaceError)) as error:
        case.executor.execute(case.request("write_file", "drafts/other.txt", "same bytes"))
    assert not (case.integrity.root / "drafts" / "other.txt").exists()
    del error


def test_echo_mismatch_approval_is_refused(case):
    """The A2 echo protection: wrong digests cannot approve, genuine logic."""
    approval_id = case.approval_id_for_first_call("drafts/echo.txt", "echo test")
    with pytest.raises(ApprovalServiceError):
        case.service.approve(
            approval_id,
            operator_id=case.operator_id,
            boot=case.boot,
            echo_intent_hash="sha256:" + "0" * 64,
            echo_content_sha256="sha256:" + "0" * 64,
        )
    # Still pending — a mismatch changes nothing.
    conn = case.integrity.store.connect(read_only=True)
    try:
        row = conn.execute(
            "SELECT state FROM approval_requests WHERE approval_id = ?", (approval_id,)
        ).fetchone()
        assert row[0] == "PENDING_APPROVAL"
    finally:
        conn.close()
    assert not (case.integrity.root / "drafts" / "echo.txt").exists()


def test_expired_permit_cannot_be_redeemed(case, monkeypatch):
    """Step 8: wall-clock expiry past the 120 s permit TTL closes redemption."""
    approval_id = case.approval_id_for_first_call("drafts/expired.txt", "too late")
    case.approve(approval_id)
    permit_id = permit_id_for_approval(case, approval_id)

    real_pop = case.registry.pop_for_redemption

    def pop_then_expire(pid):
        entry = real_pop(pid)
        case.integrity.clock.advance(121_000)  # past the 120 s permit TTL
        assert entry is not None
        return (entry[0], entry[1], entry[2], time.monotonic() - 1.0)

    monkeypatch.setattr(case.registry, "pop_for_redemption", pop_then_expire)
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("write_file", "drafts/expired.txt", "too late"))
    assert str(error.value) == "permit_unavailable"
    assert permit_state(case, permit_id) == "EXPIRED"
    assert not (case.integrity.root / "drafts" / "expired.txt").exists()
    assert chain_valid(case)


def test_expired_approval_cannot_be_approved(case):
    """An approval past its 240 s TTL is no longer approvable."""
    approval_id = case.approval_id_for_first_call("drafts/stale.txt", "stale")
    case.integrity.clock.advance(241_000)  # past the 240 s approval TTL
    with pytest.raises(ApprovalServiceError):
        case.approve(approval_id)
    assert not (case.integrity.root / "drafts" / "stale.txt").exists()


def test_approval_for_cedar_denied_write_is_never_created(case):
    """A Cedar deny precedes the gate entirely: no approval row, no file."""
    (case.integrity.root / "public").mkdir(exist_ok=True)
    (case.integrity.root / "public" / "secret.txt").write_bytes(b"x")
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("write_file", "drafts/private/evil.txt", "denied"))
    assert str(error.value) == "policy_denied"
    conn = case.integrity.store.connect(read_only=True)
    try:
        rows = conn.execute("SELECT count(*) FROM approval_requests").fetchone()
        assert rows[0] == 0
    finally:
        conn.close()


def test_unapproved_write_never_touches_filesystem_even_when_target_parent_exists(case):
    """Approval pending is not execution authority — no file, no staging residue."""
    case.approval_id_for_first_call("drafts/pending.txt", "awaiting human")
    assert not (case.integrity.root / "drafts" / "pending.txt").exists()
    staging = list((case.integrity.root / "drafts").iterdir())
    assert staging == [], [str(p) for p in staging]
