"""M4.3 approval service tests: A1/A1′/A2/A3/A4/A5, content protection, caps."""

import uuid

import pytest

from miku.audit.chain import RejectReason
from miku.authorization.permits import (
    ApprovalFailure,
    ApprovalServiceError,
    protect_pending_content,
    unprotect_pending_content,
)
from miku.domain.permits import CancelReason
from miku.storage.errors import StoreError
from miku.storage.repositories import (
    get_approval_row,
    get_pending_content_row,
    get_permit_row,
    list_permit_rows,
)
from tests.control.support import composition, write_request


@pytest.fixture()
def env(tmp_path):
    case, boot, registry, service, _credentials = composition(tmp_path)
    yield case, boot, registry, service
    case.close()


def _events(case):
    conn = case.store.connect(read_only=True)
    try:
        return conn.execute(
            "SELECT event_type, payload_mj1 FROM audit_events ORDER BY seq"
        ).fetchall()
    finally:
        conn.close()


def _operator(case):
    """A real provisioned operator id; decided_by is a foreign key by design."""
    conn = case.store.connect(read_only=True)
    try:
        row = conn.execute("SELECT operator_id FROM operators LIMIT 1").fetchone()
        return str(row[0])
    finally:
        conn.close()


def _echo(case, approval_id):
    row = get_approval_row(case.store, approval_id=approval_id)
    return row["intent_hash"], row["content_sha256"]


def test_a1_creates_one_pending_approval_with_exact_binding(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    assert outcome.created and not outcome.deduplicated
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert row is not None
    assert row["state"] == "PENDING_APPROVAL"
    assert row["boot_id"] == boot.boot_id
    assert row["policy_revision"] == boot.policy_revision
    assert row["tool_set_fingerprint"] == boot.tool_set_fingerprint
    assert row["expires_at"] - row["created_at"] == 240_000
    assert row["content_bytes"] == 5
    events = [e for e, _ in _events(case)]
    assert "approval_requested" in events


def test_a1_dedup_returns_same_approval_for_identical_intent(env):
    case, boot, registry, service = env
    first = service.request_approval(write_request(case, boot), boot)
    second = service.request_approval(write_request(case, boot), boot)
    assert second.approval_id == first.approval_id
    assert second.deduplicated and not second.created
    conn = case.store.connect(read_only=True)
    count = conn.execute("SELECT count(*) FROM approval_requests").fetchone()[0]
    contents = conn.execute("SELECT count(*) FROM pending_contents").fetchone()[0]
    conn.close()
    assert count == 1 and contents == 1
    events = [e for e, _ in _events(case)]
    assert "approval_request_deduplicated" in events


def test_changed_content_creates_distinct_intent(env):
    case, boot, registry, service = env
    first = service.request_approval(write_request(case, boot, content="hello"), boot)
    second = service.request_approval(write_request(case, boot, content="hellp"), boot)
    assert not second.deduplicated
    assert second.approval_id != first.approval_id


def test_changed_path_spelling_creates_distinct_intent(env):
    case, boot, registry, service = env
    first = service.request_approval(write_request(case, boot, path="A.txt", content="x"), boot)
    second = service.request_approval(write_request(case, boot, path="a.txt", content="x"), boot)
    assert first.approval_id != second.approval_id
    rows_a = get_approval_row(case.store, approval_id=first.approval_id)
    rows_b = get_approval_row(case.store, approval_id=second.approval_id)
    assert rows_a["resource_path_key"] == rows_b["resource_path_key"]
    assert rows_a["resource_path"] != rows_b["resource_path"]


def test_changed_session_creates_distinct_approval(env):
    case, boot, registry, service = env
    first = service.request_approval(write_request(case, boot, session_id="s1"), boot)
    second = service.request_approval(write_request(case, boot, session_id="s2"), boot)
    assert first.approval_id != second.approval_id


def test_per_session_cap_enforced_and_audited(env):
    case, boot, registry, service = env
    for index in range(8):
        service.request_approval(write_request(case, boot, path=f"f{index}.txt", content="x"), boot)
    with pytest.raises(ApprovalServiceError) as caught:
        service.request_approval(write_request(case, boot, path="f9.txt", content="x"), boot)
    assert caught.value.code is ApprovalFailure.QUEUE_FULL
    conn = case.store.connect(read_only=True)
    count = conn.execute(
        "SELECT count(*) FROM approval_requests WHERE state = 'PENDING_APPROVAL'"
    ).fetchone()[0]
    conn.close()
    assert count == 8
    events = [e for e, _ in _events(case)]
    assert "approval_queue_full" in events
    payloads = [bytes(p) for e, p in _events(case) if e == "approval_queue_full"]
    assert b"per_session" in payloads[0]


def test_global_cap_enforced(env):
    case, boot, registry, service = env
    for index in range(64):
        service.request_approval(
            write_request(case, boot, path=f"g{index}.txt", content="x", session_id=f"s{index}"),
            boot,
        )
    with pytest.raises(ApprovalServiceError) as caught:
        service.request_approval(
            write_request(case, boot, path="g65.txt", content="x", session_id="other"), boot
        )
    assert caught.value.code is ApprovalFailure.QUEUE_FULL


def test_pending_content_exact_roundtrip_and_dpapi_binding(env):
    case, boot, registry, service = env
    text = "précis ✓ content"
    outcome = service.request_approval(write_request(case, boot, content=text), boot)
    read_back, digest = service.read_pending_content(outcome.approval_id)
    assert read_back == text.encode("utf-8")
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert digest == row["content_sha256"]
    stored = get_pending_content_row(case.store, approval_id=outcome.approval_id)
    assert stored is not None and bytes(stored[0]) != text.encode("utf-8")
    other = str(uuid.uuid4())
    with pytest.raises(StoreError):
        unprotect_pending_content(bytes(stored[0]), approval_id=other)
    roundtrip = unprotect_pending_content(
        protect_pending_content(read_back, approval_id=outcome.approval_id),
        approval_id=outcome.approval_id,
    )
    assert roundtrip == read_back


def test_tampered_content_fails_closed(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    other = service.request_approval(write_request(case, boot, path="b.txt", content="other"), boot)
    blob = get_pending_content_row(case.store, approval_id=other.approval_id)[0]
    conn = case.store.connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE pending_contents SET content = ? WHERE approval_id = ?",
            (bytes(blob), outcome.approval_id),
        )
        conn.execute("COMMIT")
    finally:
        conn.close()
    with pytest.raises(ApprovalServiceError):
        service.read_pending_content(outcome.approval_id)


def test_correct_echo_approves_and_issues_exactly_one_permit(env):
    case, boot, registry, service = env
    operator_id = _operator(case)
    outcome = service.request_approval(write_request(case, boot), boot)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    service.retrieve_content_for_review(outcome.approval_id, operator_id=_operator(case), boot=boot)
    permit_id = service.approve(
        outcome.approval_id,
        operator_id=operator_id,
        boot=boot,
        echo_intent_hash=echo_intent,
        echo_content_sha256=echo_content,
    )
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert row["state"] == "APPROVED" and row["decided_by"] == operator_id
    permit = get_permit_row(case.store, permit_id=permit_id)
    assert permit["state"] == "ISSUED"
    assert permit["expires_at"] - permit["issued_at"] == 120_000
    assert "secret_hash" not in permit
    assert registry.contains(permit_id)
    # Spec 8.3 regression assertion: review content must survive A2 while the
    # permit is live ISSUED; deletion happens only at the permit's terminal transition.
    retained = get_pending_content_row(case.store, approval_id=outcome.approval_id)
    assert retained is not None
    content, digest = service.read_pending_content(outcome.approval_id)
    assert content == b"hello" and digest == row["content_sha256"]
    events = [e for e, _ in _events(case)]
    assert "approval_granted" in events and "permit_issued" in events
    with pytest.raises(ApprovalServiceError):
        service.approve(
            outcome.approval_id,
            operator_id=operator_id,
            boot=boot,
            echo_intent_hash=echo_intent,
            echo_content_sha256=echo_content,
        )
    assert len(list_permit_rows(case.store, state=None, limit=10)) == 1


def test_wrong_intent_echo_no_mutation(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    with pytest.raises(ApprovalServiceError) as caught:
        service.approve(
            outcome.approval_id,
            operator_id=_operator(case),
            boot=boot,
            echo_intent_hash="sha256:" + "0" * 64,
            echo_content_sha256=echo_content,
        )
    assert caught.value.code is ApprovalFailure.ECHO_MISMATCH
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert row["state"] == "PENDING_APPROVAL" and row["decided_at"] is None
    assert list_permit_rows(case.store, state=None, limit=10) == []
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is not None


def test_wrong_content_echo_no_mutation(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    echo_intent, _ = _echo(case, outcome.approval_id)
    with pytest.raises(ApprovalServiceError) as caught:
        service.reject(
            outcome.approval_id,
            operator_id=_operator(case),
            boot=boot,
            echo_intent_hash=echo_intent,
            echo_content_sha256="sha256:" + "f" * 64,
            reason=RejectReason.OTHER,
        )
    assert caught.value.code is ApprovalFailure.ECHO_MISMATCH
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert row["state"] == "PENDING_APPROVAL"


def test_reject_with_closed_reason_deletes_content(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    service.reject(
        outcome.approval_id,
        operator_id=_operator(case),
        boot=boot,
        echo_intent_hash=echo_intent,
        echo_content_sha256=echo_content,
        reason=RejectReason.CONTENT_UNSAFE,
    )
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert row["state"] == "REJECTED" and row["reason_code"] == "content_unsafe"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is None
    events = [e for e, _ in _events(case)]
    assert "approval_rejected" in events
    assert row["content_sha256"].startswith("sha256:")


def test_expired_approval_cannot_be_decided(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    case.clock.advance(241_000)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    with pytest.raises(ApprovalServiceError) as caught:
        service.approve(
            outcome.approval_id,
            operator_id=_operator(case),
            boot=boot,
            echo_intent_hash=echo_intent,
            echo_content_sha256=echo_content,
        )
    assert caught.value.code is ApprovalFailure.EXPIRED
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert row["state"] == "EXPIRED"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is None


def test_stale_policy_revision_cancels(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    changed = boot.model_copy(deep=True)
    object.__setattr__(changed, "policy_revision", "sha256:" + "1" * 64)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    with pytest.raises(ApprovalServiceError) as caught:
        service.approve(
            outcome.approval_id,
            operator_id=_operator(case),
            boot=changed,
            echo_intent_hash=echo_intent,
            echo_content_sha256=echo_content,
        )
    assert caught.value.code is ApprovalFailure.CANCELLED
    assert caught.value.cancel_reason is CancelReason.POLICY_REVISION_CHANGED
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert row["state"] == "CANCELLED" and row["reason_code"] == "policy_revision_changed"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is None


def test_stale_workspace_cancels(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    changed = boot.model_copy(deep=True)
    object.__setattr__(changed, "workspace_instance", "sha256:" + "2" * 64)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    with pytest.raises(ApprovalServiceError) as caught:
        service.reject(
            outcome.approval_id,
            operator_id=_operator(case),
            boot=changed,
            echo_intent_hash=echo_intent,
            echo_content_sha256=echo_content,
            reason=RejectReason.OTHER,
        )
    assert caught.value.cancel_reason is CancelReason.WORKSPACE_INSTANCE_CHANGED


def test_revoke_removes_registry_entry(env):
    case, boot, registry, service = env
    operator_id = _operator(case)
    outcome = service.request_approval(write_request(case, boot), boot)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    service.retrieve_content_for_review(outcome.approval_id, operator_id=_operator(case), boot=boot)
    permit_id = service.approve(
        outcome.approval_id,
        operator_id=operator_id,
        boot=boot,
        echo_intent_hash=echo_intent,
        echo_content_sha256=echo_content,
    )
    assert registry.contains(permit_id)
    service.revoke_issued_permit(permit_id, operator_id=operator_id, boot_id=boot.boot_id)
    assert not registry.contains(permit_id)
    permit = get_permit_row(case.store, permit_id=permit_id)
    assert permit["state"] == "REVOKED" and permit["terminal_reason"] == "operator_revoked"
    events = [e for e, _ in _events(case)]
    assert "permit_revoked" in events


def test_restart_sweep_cancels_and_revokes_prior_boot(tmp_path):
    case, boot, registry, service, _credentials = composition(tmp_path)
    operator_id = _operator(case)
    outcome = service.request_approval(write_request(case, boot), boot)
    echo_intent, echo_content = (
        get_approval_row(case.store, approval_id=outcome.approval_id)["intent_hash"],
        get_approval_row(case.store, approval_id=outcome.approval_id)["content_sha256"],
    )
    service.retrieve_content_for_review(outcome.approval_id, operator_id=_operator(case), boot=boot)
    permit_id = service.approve(
        outcome.approval_id,
        operator_id=operator_id,
        boot=boot,
        echo_intent_hash=echo_intent,
        echo_content_sha256=echo_content,
    )
    pending = service.request_approval(
        write_request(case, boot, path="later.txt", content="z"), boot
    )
    new_boot_id = str(uuid.uuid4())
    cancelled, revoked = service.restart_sweep(boot_id=new_boot_id)
    assert cancelled == 1 and revoked == 1
    row = get_approval_row(case.store, approval_id=pending.approval_id)
    assert row["state"] == "CANCELLED" and row["reason_code"] == "boot_changed"
    permit = get_permit_row(case.store, permit_id=permit_id)
    assert permit["state"] == "REVOKED" and permit["terminal_reason"] == "boot_changed"
    assert not registry.contains(permit_id)
    case.close()


def test_audit_failure_rolls_back_approval_creation(env, monkeypatch):
    case, boot, registry, service = env
    import miku.storage.repositories as repos

    original = repos.append_event

    def broken(*args, **kwargs):
        if str(kwargs.get("event_type", "")) == "approval_requested":
            raise ValueError("injected audit failure")
        return original(*args, **kwargs)

    monkeypatch.setattr(repos, "append_event", broken)
    with pytest.raises(StoreError):
        service.request_approval(write_request(case, boot), boot)
    conn = case.store.connect(read_only=True)
    count = conn.execute("SELECT count(*) FROM approval_requests").fetchone()[0]
    contents = conn.execute("SELECT count(*) FROM pending_contents").fetchone()[0]
    conn.close()
    assert count == 0 and contents == 0


def test_audit_failure_rolls_back_decision(env, monkeypatch):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    service.retrieve_content_for_review(outcome.approval_id, operator_id=_operator(case), boot=boot)
    import miku.storage.repositories as repos

    original = repos.append_event

    def broken(*args, **kwargs):
        if str(kwargs.get("event_type", "")) == "approval_granted":
            raise ValueError("injected audit failure")
        return original(*args, **kwargs)

    monkeypatch.setattr(repos, "append_event", broken)
    with pytest.raises(StoreError):
        service.approve(
            outcome.approval_id,
            operator_id=_operator(case),
            boot=boot,
            echo_intent_hash=echo_intent,
            echo_content_sha256=echo_content,
        )
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert row["state"] == "PENDING_APPROVAL"
    assert list_permit_rows(case.store, state=None, limit=10) == []
