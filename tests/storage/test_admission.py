"""Admission decisions, lazy expiry, duplicate protection and concurrency."""

import sqlite3
import threading
import uuid

import pytest

from miku.domain.permits import Admission
from miku.storage import repositories as repo
from miku.storage.errors import StoreError, StoreFailure
from tests.storage.support import (
    Clock,
    approve,
    audit_types,
    fresh_store,
    insert_approval,
    insert_permit,
    new_boot,
    row,
    seed_active_permit,
)


@pytest.fixture()
def env(tmp_path):
    clock = Clock()
    store = fresh_store(tmp_path, clock)
    boot = new_boot(store, clock.now)
    yield store, boot, clock
    store.close()


def test_admission_create_approval_when_nothing_active(env):
    store, boot, clock = env
    d = repo.decide_admission(
        store, session_id=str(uuid.uuid4()), intent_hash="x" * 64, boot_id=boot.boot_id
    )
    assert d.decision is Admission.CREATE_APPROVAL
    assert d.approval_id is None and d.permit_id is None


def test_admission_returns_existing_pending_and_audits_dedup(env):
    store, boot, clock = env
    aid, sess, ih = insert_approval(store, boot, created_at=clock.now)
    d = repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
    assert d.decision is Admission.RETURN_PENDING_APPROVAL
    assert d.approval_id == aid
    assert audit_types(store)[-1] == "approval_request_deduplicated"


def test_admission_redeem_issued_permit(env):
    store, boot, clock = env
    _, pid, sess, ih = seed_active_permit(store, boot, now=clock.now)
    d = repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
    assert d.decision is Admission.REDEEM_ISSUED_PERMIT
    assert d.permit_id == pid


def test_admission_operation_in_progress(env):
    store, boot, clock = env
    _, pid, sess, ih = seed_active_permit(store, boot, now=clock.now)
    secret = row(store, "SELECT secret_hash FROM permits WHERE permit_id = ?", (pid,))[0]
    repo.reserve_permit(
        store,
        permit_id=pid,
        intent_hash=ih,
        secret_hash=secret,
        boot_id=boot.boot_id,
        attempt_id=str(uuid.uuid4()),
        request_id=str(uuid.uuid4()),
        parent_path=".",
        target_name="a.txt",
        staging_name=".s.staging",
    )
    d = repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
    assert d.decision is Admission.OPERATION_IN_PROGRESS
    assert "permit_unavailable" in audit_types(store)


def test_admission_terminal_permit_never_authorizes(env):
    """After COMMITTED, an identical call must create a NEW approval, not redeem."""
    store, boot, clock = env
    _, pid, sess, ih = seed_active_permit(store, boot, now=clock.now)
    secret = row(store, "SELECT secret_hash FROM permits WHERE permit_id = ?", (pid,))[0]
    att = str(uuid.uuid4())
    repo.reserve_permit(
        store,
        permit_id=pid,
        intent_hash=ih,
        secret_hash=secret,
        boot_id=boot.boot_id,
        attempt_id=att,
        request_id=str(uuid.uuid4()),
        parent_path=".",
        target_name="a.txt",
        staging_name=".s.staging",
    )
    repo.commit_gate(
        store, attempt_id=att, permit_id=pid, staging_file_id="f", boot_id=boot.boot_id
    )
    from miku.domain.permits import AttemptOutcome, OutcomeSource

    repo.finalize_attempt(
        store,
        attempt_id=att,
        permit_id=pid,
        outcome=AttemptOutcome.COMMITTED,
        outcome_source=OutcomeSource.LIVE,
        error_code=None,
        boot_id=boot.boot_id,
    )
    d = repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
    assert d.decision is Admission.CREATE_APPROVAL


def test_lazy_expiry_racing_admission(env):
    """An expired pending approval is expired+audited inside the admission transaction,
    and the admission result is CREATE_APPROVAL for the now-clear pair."""
    store, boot, clock = env
    aid, sess, ih = insert_approval(store, boot, created_at=clock.now, content=True)
    clock.advance(240_000)  # approval now due
    d = repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
    assert d.decision is Admission.CREATE_APPROVAL
    assert (
        row(store, "SELECT state FROM approval_requests WHERE approval_id = ?", (aid,))[0]
        == "EXPIRED"
    )
    assert row(store, "SELECT count(*) FROM pending_contents WHERE approval_id = ?", (aid,))[0] == 0
    assert "approval_expired" in audit_types(store)


def test_lazy_expiry_of_due_issued_permit(env):
    store, boot, clock = env
    _, pid, sess, ih = seed_active_permit(store, boot, now=clock.now)
    clock.advance(120_101)
    d = repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
    assert d.decision is Admission.CREATE_APPROVAL
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "EXPIRED"


def test_expiry_boundary_is_inclusive(env):
    """now_ms >= expires_at means expired: exactly at the deadline it is expired."""
    store, boot, clock = env
    aid, sess, ih = insert_approval(store, boot, created_at=clock.now)
    clock.advance(240_000 - 1)
    d = repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
    assert d.decision is Admission.RETURN_PENDING_APPROVAL  # 1ms before deadline: still valid
    clock.advance(1)
    d = repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
    assert d.decision is Admission.CREATE_APPROVAL


def test_inconsistent_pending_plus_active_fails_closed(env):
    """A pending approval coexisting with an active permit for one pair is the exact
    inconsistency admission must fail closed on. Constraints cannot forbid it (each
    row is legal alone), so admission_for is the last line of defense."""
    store, boot, clock = env
    _, pid, sess, ih = seed_active_permit(store, boot, now=clock.now)
    # a second approval request for the same pair, pending: legal row, illegal combination
    insert_approval(store, boot, session_id=sess, intent_hash=ih, created_at=clock.now)
    with pytest.raises(StoreError) as err:
        repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
    assert err.value.code is StoreFailure.STATE_INVARIANT_VIOLATED
    # the active permit is untouched — fail closed never interprets permissively
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "ISSUED"


def test_concurrent_admission_no_duplicate_pending_creation_window(env):
    """Concurrent admissions for one pair serialize on the write lock; each observes
    a consistent state. Approval creation is M4.3, so we assert consistency: results
    must all be coherent single outcomes, never a duplicated active set."""
    store, boot, clock = env
    _, pid, sess, ih = seed_active_permit(store, boot, now=clock.now)
    results: list[Admission] = []
    barrier = threading.Barrier(8)

    def racer() -> None:
        barrier.wait()
        d = repo.decide_admission(store, session_id=sess, intent_hash=ih, boot_id=boot.boot_id)
        results.append(d.decision)

    threads = [threading.Thread(target=racer) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [Admission.REDEEM_ISSUED_PERMIT] * 8
    # exactly one active permit exists; the unique index kept it so
    assert (
        row(
            store,
            "SELECT count(*) FROM permits WHERE session_id = ? AND intent_hash = ?"
            " AND state IN ('ISSUED','REDEEMING')",
            (sess, ih),
        )[0]
        == 1
    )


def test_partial_unique_index_blocks_second_active_permit(env):
    store, boot, clock = env
    aid, sess, ih = insert_approval(store, boot, created_at=clock.now)
    approve(store, aid, decided_at=clock.now + 1)
    insert_permit(store, boot, aid, session_id=sess, intent_hash=ih, issued_at=clock.now + 1)
    conn = sqlite3.connect(store.database_path)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO permits (permit_id, approval_id, boot_id, intent_hash, binding_digest,"
            " secret_hash, gateway_id, agent_id, session_id, workspace_id, workspace_instance_id,"
            " tool, tool_fingerprint, tool_set_fingerprint, policy_revision, issued_at, expires_at,"
            " state, state_changed_at, terminal_reason) VALUES"
            " (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                str(uuid.uuid4()),
                aid,
                boot.boot_id,
                ih,
                uuid.uuid4().hex * 2,
                uuid.uuid4().hex * 2,
                "gw",
                "agent",
                sess,
                "ws",
                "wsi",
                "write_file",
                "fp",
                "fp",
                "rev1",
                clock.now,
                clock.now + 120000,
                "ISSUED",
                clock.now,
                None,
            ),
        )
        conn.commit()
    conn.close()


def test_partial_unique_index_pending_approval(env):
    store, boot, clock = env
    aid, sess, ih = insert_approval(store, boot, created_at=clock.now)
    conn = sqlite3.connect(store.database_path)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO approval_requests (approval_id, boot_id, origin_request_id, intent_hash,"
            " intent_mj1, gateway_id, agent_id, session_id, workspace_id, workspace_instance_id,"
            " tool, resource_kind, resource_path, resource_path_key, policy_revision,"
            " tool_fingerprint, tool_set_fingerprint, content_sha256, content_bytes, state,"
            " created_at, expires_at, decided_at, decided_by, reason_code) VALUES"
            " (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                str(uuid.uuid4()),
                boot.boot_id,
                str(uuid.uuid4()),
                ih,
                b"{}",
                "gw",
                "agent",
                sess,
                "ws",
                "wsi",
                "write_file",
                "file",
                "a.txt",
                "a.txt",
                "rev1",
                "fp",
                "fp",
                "c" * 64,
                3,
                "PENDING_APPROVAL",
                clock.now,
                clock.now + 240000,
                None,
                None,
                None,
            ),
        )
        conn.commit()
    conn.close()


def test_sweep_expired_transitions_and_audits(env):
    store, boot, clock = env
    aid1, _, _ = insert_approval(store, boot, created_at=clock.now)
    _, pid, _, _ = seed_active_permit(store, boot, now=clock.now)
    clock.advance(300_000)
    count = repo.sweep_expired(store, boot_id=boot.boot_id)
    assert count == 2
    assert (
        row(store, "SELECT state FROM approval_requests WHERE approval_id = ?", (aid1,))[0]
        == "EXPIRED"
    )
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "EXPIRED"
    events = audit_types(store)
    assert events.count("approval_expired") == 1 and events.count("permit_expired") == 1


def test_sweep_zero_when_nothing_due(env):
    store, boot, clock = env
    insert_approval(store, boot, created_at=clock.now)
    assert repo.sweep_expired(store, boot_id=boot.boot_id) == 0
