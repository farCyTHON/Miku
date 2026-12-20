"""F1 regression: pending content lives exactly as long as spec 8.3 requires.

Content must survive A2 while the permit is live ISSUED, remain retrievable and
digest-verified for the approver, and be deleted exactly when the permit reaches
a terminal state — never before, never later. Several tests here would have
failed under the pre-remediation implementation, which deleted content in A2.
"""

from __future__ import annotations

import sqlite3
import uuid

import pytest

from miku.audit import chain as audit_chain
from miku.authorization.permits import ApprovalServiceError
from miku.storage.errors import StoreError
from miku.storage.repositories import (
    expire_permit,
    get_approval_row,
    get_pending_content_row,
    get_permit_row,
)
from tests.control.support import composition, write_request


@pytest.fixture()
def env(tmp_path):
    case, boot, registry, service, credentials = composition(tmp_path)
    yield case, boot, registry, service
    case.close()


def _operator(case) -> str:
    conn = case.store.connect(read_only=True)
    row = conn.execute("SELECT operator_id FROM operators LIMIT 1").fetchone()
    conn.close()
    return str(row[0])


def _echo(case, approval_id: str) -> tuple[str, str]:
    row = get_approval_row(case.store, approval_id=approval_id)
    return str(row["intent_hash"]), str(row["content_sha256"])


def _approve(service, case, boot, approval_id: str) -> str:
    echo_intent, echo_content = _echo(case, approval_id)
    service.retrieve_content_for_review(approval_id, operator_id=_operator(case), boot=boot)
    return service.approve(
        approval_id,
        operator_id=_operator(case),
        boot=boot,
        echo_intent_hash=echo_intent,
        echo_content_sha256=echo_content,
    )


def _all_events(case):
    conn = case.store.connect(read_only=True)
    rows = conn.execute("SELECT event_type, seq FROM audit_events ORDER BY seq").fetchall()
    conn.close()
    return rows


def test_content_survives_a2_while_permit_live_and_stays_retrievable(env):
    """The core regression: pre-remediation this content was deleted during A2."""
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is not None
    permit_id = _approve(service, case, boot, outcome.approval_id)
    assert get_permit_row(case.store, permit_id=permit_id)["state"] == "ISSUED"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is not None
    content, digest = service.read_pending_content(outcome.approval_id)
    assert content == b"hello"
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    assert digest == row["content_sha256"]


def test_revoke_issued_permit_deletes_content(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    permit_id = _approve(service, case, boot, outcome.approval_id)
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is not None
    service.revoke_issued_permit(permit_id, operator_id=_operator(case), boot_id=boot.boot_id)
    assert get_permit_row(case.store, permit_id=permit_id)["state"] == "REVOKED"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is None
    assert not registry.contains(permit_id)
    events = [e for e, _ in _all_events(case)]
    assert "permit_revoked" in events
    with pytest.raises(ApprovalServiceError):
        service.read_pending_content(outcome.approval_id)


def test_expire_issued_permit_deletes_content(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    permit_id = _approve(service, case, boot, outcome.approval_id)
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is not None
    case.clock.advance(121_000)
    expire_permit(case.store, permit_id=permit_id, boot_id=boot.boot_id)
    assert get_permit_row(case.store, permit_id=permit_id)["state"] == "EXPIRED"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is None
    events = [e for e, _ in _all_events(case)]
    assert "permit_expired" in events


def test_restart_revocation_deletes_content_only_with_terminal_permit(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    permit_id = _approve(service, case, boot, outcome.approval_id)
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is not None
    new_boot_id = str(uuid.uuid4())
    cancelled, revoked = service.restart_sweep(boot_id=new_boot_id)
    assert revoked == 1
    row = get_permit_row(case.store, permit_id=permit_id)
    assert row["state"] == "REVOKED"
    assert row["terminal_reason"] == "boot_changed"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is None
    assert not registry.contains(permit_id)


def test_restart_cancellation_of_pending_deletes_content(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    cancelled, revoked = service.restart_sweep(boot_id=str(uuid.uuid4()))
    assert cancelled == 1 and revoked == 0
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is None


def test_direct_sql_cannot_delete_content_while_permit_nonterminal(env):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    _approve(service, case, boot, outcome.approval_id)
    conn = case.store.connect(read_only=False)
    try:
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError, match="pending_content_still_live"):
            conn.execute(
                "DELETE FROM pending_contents WHERE approval_id = ?", (outcome.approval_id,)
            )
        conn.execute("ROLLBACK")
    finally:
        conn.close()
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is not None


def test_direct_sql_can_delete_once_permit_terminal(env):
    """The guard permits deletion when approval AND permit are both terminal."""
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    permit_id = _approve(service, case, boot, outcome.approval_id)
    service.revoke_issued_permit(permit_id, operator_id=_operator(case), boot_id=boot.boot_id)
    conn = case.store.connect(read_only=False)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO pending_contents (approval_id, content, content_sha256) VALUES (?, ?, ?)",
            (outcome.approval_id, b"x", "sha256:" + "0" * 64),
        )
        conn.execute("DELETE FROM pending_contents WHERE approval_id = ?", (outcome.approval_id,))
        conn.execute("ROLLBACK")
    finally:
        conn.close()


def test_audit_failure_rolls_back_revocation_and_content_deletion(env, monkeypatch):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    permit_id = _approve(service, case, boot, outcome.approval_id)

    real_append = audit_chain.append_event

    def poisoned(*args, **kwargs):
        if kwargs.get("event_type") is audit_chain.AuditEventType.PERMIT_REVOKED:
            raise sqlite3.OperationalError("injected audit failure")
        return real_append(*args, **kwargs)

    monkeypatch.setattr("miku.storage.repositories.append_event", poisoned)
    with pytest.raises(StoreError):
        service.revoke_issued_permit(permit_id, operator_id=_operator(case), boot_id=boot.boot_id)
    monkeypatch.undo()
    assert get_permit_row(case.store, permit_id=permit_id)["state"] == "ISSUED"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is not None
    assert registry.contains(permit_id)


def test_audit_failure_rolls_back_permit_expiry_deletion(env, monkeypatch):
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    permit_id = _approve(service, case, boot, outcome.approval_id)
    case.clock.advance(121_000)

    def poisoned(*args, **kwargs):
        raise sqlite3.OperationalError("injected audit failure")

    monkeypatch.setattr("miku.storage.repositories.append_event", poisoned)
    with pytest.raises(StoreError):
        expire_permit(case.store, permit_id=permit_id, boot_id=boot.boot_id)
    monkeypatch.undo()
    assert get_permit_row(case.store, permit_id=permit_id)["state"] == "ISSUED"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is not None


def test_a3_rejection_still_deletes_content(env):
    from miku.audit.chain import RejectReason

    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    service.reject(
        outcome.approval_id,
        operator_id=_operator(case),
        boot=boot,
        echo_intent_hash=echo_intent,
        echo_content_sha256=echo_content,
        reason=RejectReason.OTHER,
    )
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is None


def test_no_permit_means_content_deletable_at_approval_terminal(env):
    """A4 expiry: approval terminal with no permit — deletion correct."""
    case, boot, registry, service = env
    outcome = service.request_approval(write_request(case, boot), boot)
    case.clock.advance(241_000)
    echo_intent, echo_content = _echo(case, outcome.approval_id)
    with pytest.raises(ApprovalServiceError):
        service.approve(
            outcome.approval_id,
            operator_id=_operator(case),
            boot=boot,
            echo_intent_hash=echo_intent,
            echo_content_sha256=echo_content,
        )
    assert get_approval_row(case.store, approval_id=outcome.approval_id)["state"] == "EXPIRED"
    assert get_pending_content_row(case.store, approval_id=outcome.approval_id) is None
