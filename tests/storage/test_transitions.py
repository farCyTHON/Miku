"""State-transition enforcement: legal edges, illegal jumps, terminality, rowcounts."""

import threading
import uuid
from pathlib import Path

import pytest

from miku.domain.permits import (
    APPROVAL_TRANSITIONS,
    ATTEMPT_TRANSITIONS,
    PERMIT_TRANSITIONS,
    ApprovalState,
    AttemptError,
    AttemptOutcome,
    AttemptPhase,
    CancelReason,
    OutcomeSource,
    PermitState,
    RevokeReason,
)
from miku.storage import repositories as repo
from miku.storage.errors import StoreError, StoreFailure
from tests.storage.support import (
    Clock,
    approve,
    audit_types,
    fresh_store,
    insert_approval,
    new_boot,
    row,
    rows,
    seed_active_permit,
)


@pytest.fixture()
def env(tmp_path):
    clock = Clock()
    store = fresh_store(tmp_path, clock)
    boot = new_boot(store, clock.now)
    yield store, boot, clock
    store.close()


# --- schema seeds match the domain state machines exactly --------------------


def test_edge_tables_match_domain_transitions(env):
    store, _, _ = env

    def edges(table: str) -> set[tuple[str, str]]:
        return {
            (str(a), str(b)) for a, b in rows(store, f"SELECT from_state, to_state FROM {table}")
        }

    assert edges("approval_state_edges") == {
        (str(a), str(b)) for a, targets in APPROVAL_TRANSITIONS.items() for b in targets
    }
    assert edges("permit_state_edges") == {
        (str(a), str(b)) for a, targets in PERMIT_TRANSITIONS.items() for b in targets
    }
    assert edges("attempt_phase_edges") == {
        (str(a), str(b)) for a, targets in ATTEMPT_TRANSITIONS.items() for b in targets
    }


def test_edge_tables_are_sealed(env):
    store, _, _ = env
    conn = store.connect()
    try:
        with pytest.raises(sqlite3_error()):
            conn.execute(
                "INSERT INTO permit_state_edges (from_state, to_state) VALUES ('EXPIRED','ISSUED')"
            )
    finally:
        conn.close()


def sqlite3_error():
    import sqlite3

    return sqlite3.IntegrityError


# --- approval transitions ----------------------------------------------------


def test_approval_expiry_legal_and_audited(env):
    store, boot, clock = env
    aid, _, _ = insert_approval(store, boot, created_at=clock.now, content=True)
    clock.advance(240_000)
    before = len(audit_types(store))
    repo.expire_approval(store, aid)
    assert (
        row(store, "SELECT state FROM approval_requests WHERE approval_id = ?", (aid,))[0]
        == "EXPIRED"
    )
    # pending content deleted in the same transaction
    assert row(store, "SELECT count(*) FROM pending_contents WHERE approval_id = ?", (aid,))[0] == 0
    events = audit_types(store)
    assert len(events) == before + 1 and events[-1] == "approval_expired"


def test_approval_expiry_refused_before_deadline(env):
    store, boot, clock = env
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    clock.advance(239_999)
    with pytest.raises(StoreError) as err:
        repo.expire_approval(store, aid)
    assert err.value.code is StoreFailure.ILLEGAL_TRANSITION
    assert (
        row(store, "SELECT state FROM approval_requests WHERE approval_id = ?", (aid,))[0]
        == "PENDING_APPROVAL"
    )
    assert "approval_expired" not in audit_types(store)


def test_approval_cancel_legal_with_reason(env):
    store, boot, clock = env
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    repo.cancel_approval(store, aid, CancelReason.POLICY_REVISION_CHANGED)
    state, reason = row(
        store, "SELECT state, reason_code FROM approval_requests WHERE approval_id = ?", (aid,)
    )
    assert (state, reason) == ("CANCELLED", "policy_revision_changed")
    assert audit_types(store)[-1] == "approval_cancelled"


@pytest.mark.parametrize("terminal", ["EXPIRED", "CANCELLED", "APPROVED", "REJECTED"])
def test_terminal_approvals_cannot_transition(env, terminal):
    store, boot, clock = env
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    if terminal == "APPROVED":
        approve(store, aid, decided_at=clock.now + 1)
    elif terminal == "REJECTED":
        conn = store.connect()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE approval_requests SET state = 'REJECTED', decided_at = ?,"
            " reason_code = 'operator_rejected' WHERE approval_id = ?",
            (clock.now + 1, aid),
        )
        conn.execute("COMMIT")
        conn.close()
    elif terminal == "CANCELLED":
        repo.cancel_approval(store, aid, CancelReason.BOOT_CHANGED)
    else:
        clock.advance(240_000)
        repo.expire_approval(store, aid)
    clock.advance(500_000)
    for op in (
        lambda: repo.expire_approval(store, aid),
        lambda: repo.cancel_approval(store, aid, CancelReason.BOOT_CHANGED),
    ):
        with pytest.raises(StoreError):
            op()
    assert (
        row(store, "SELECT state FROM approval_requests WHERE approval_id = ?", (aid,))[0]
        == terminal
    )


def test_illegal_approval_direct_sql_transition_rejected_by_trigger(env):
    store, boot, clock = env
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    conn = store.connect()
    try:
        # PENDING_APPROVAL -> PENDING_APPROVAL and jumps like PENDING -> EXPIRED via UPDATE
        # that skip edge validity must be rejected (EXPIRED is legal, so test an illegal one)
        with pytest.raises(sqlite3_error()):
            conn.execute(
                "UPDATE approval_requests SET state = 'PENDING_APPROVAL' WHERE approval_id = ?",
                (aid,),
            )
    finally:
        conn.close()


# --- permit redemption lifecycle ----------------------------------------------


def reserve(store, boot, permit_id, secret_hash, intent_hash, clock):
    att = str(uuid.uuid4())
    repo.reserve_permit(
        store,
        permit_id=permit_id,
        intent_hash=intent_hash,
        secret_hash=secret_hash,
        boot_id=boot.boot_id,
        attempt_id=att,
        request_id=str(uuid.uuid4()),
        parent_path=".",
        target_name="a.txt",
        staging_name=f".{uuid.uuid4().hex}.staging",
    )
    return att


def permit_secret(store, permit_id):
    return row(store, "SELECT secret_hash FROM permits WHERE permit_id = ?", (permit_id,))[0]


def test_full_permit_lifecycle_committed(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    secret = permit_secret(store, pid)
    att = reserve(store, boot, pid, secret, ih, clock)
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "REDEEMING"
    assert (
        row(store, "SELECT phase FROM execution_attempts WHERE attempt_id = ?", (att,))[0]
        == "RESERVED"
    )
    repo.commit_gate(
        store, attempt_id=att, permit_id=pid, staging_file_id="fid", boot_id=boot.boot_id
    )
    assert (
        row(store, "SELECT phase FROM execution_attempts WHERE attempt_id = ?", (att,))[0]
        == "COMMIT_ISSUED"
    )
    repo.finalize_attempt(
        store,
        attempt_id=att,
        permit_id=pid,
        outcome=AttemptOutcome.COMMITTED,
        outcome_source=OutcomeSource.LIVE,
        error_code=None,
        boot_id=boot.boot_id,
    )
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "COMMITTED"
    events = audit_types(store)
    assert events[-3:] == ["permit_reserved", "commit_issued", "execution_committed"]
    trans = rows(
        store,
        "SELECT from_state, to_state FROM permit_transitions WHERE permit_id = ? ORDER BY at",
        (pid,),
    )
    assert trans == [("ISSUED", "REDEEMING"), ("REDEEMING", "COMMITTED")]


def test_reserved_attempt_cannot_commit_outcome(env):
    """A RESERVED live attempt can never be committed — the rule is enforced."""
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    with pytest.raises(StoreError) as err:
        repo.finalize_attempt(
            store,
            attempt_id=att,
            permit_id=pid,
            outcome=AttemptOutcome.COMMITTED,
            outcome_source=OutcomeSource.LIVE,
            error_code=None,
            boot_id=boot.boot_id,
        )
    assert err.value.code is StoreFailure.ILLEGAL_TRANSITION
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "REDEEMING"
    assert (
        row(store, "SELECT phase FROM execution_attempts WHERE attempt_id = ?", (att,))[0]
        == "RESERVED"
    )
    assert "execution_committed" not in audit_types(store)


def test_live_reserved_attempt_cannot_end_indeterminate(env):
    """RESERVED+INDETERMINATE is reserved for fail-closed startup recovery only."""
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    with pytest.raises(StoreError) as err:
        repo.finalize_attempt(
            store,
            attempt_id=att,
            permit_id=pid,
            outcome=AttemptOutcome.INDETERMINATE,
            outcome_source=OutcomeSource.LIVE,
            error_code=None,
            boot_id=boot.boot_id,
        )
    assert err.value.code is StoreFailure.ILLEGAL_TRANSITION
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "REDEEMING"
    assert "execution_indeterminate" not in audit_types(store)


def test_failed_before_commit(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    repo.finalize_attempt(
        store,
        attempt_id=att,
        permit_id=pid,
        outcome=AttemptOutcome.FAILED,
        outcome_source=OutcomeSource.LIVE,
        error_code=AttemptError.STAGING_FAILED,
        boot_id=boot.boot_id,
    )
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "FAILED"


def test_indeterminate_is_terminal_forever(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    repo.commit_gate(
        store, attempt_id=att, permit_id=pid, staging_file_id="f", boot_id=boot.boot_id
    )
    repo.finalize_attempt(
        store,
        attempt_id=att,
        permit_id=pid,
        outcome=AttemptOutcome.INDETERMINATE,
        outcome_source=OutcomeSource.LIVE,
        error_code=None,
        boot_id=boot.boot_id,
    )
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "INDETERMINATE"
    # never executable again: reserve, expiry, revoke all refuse
    for op in (
        lambda: reserve(store, boot, pid, permit_secret(store, pid), ih, clock),
        lambda: repo.expire_permit(store, permit_id=pid, boot_id=boot.boot_id),
        lambda: repo.revoke_permit(
            store, permit_id=pid, reason=RevokeReason.OPERATOR_REVOKED, boot_id=boot.boot_id
        ),
    ):
        with pytest.raises(StoreError):
            op()
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "INDETERMINATE"


def test_consumed_permit_never_returns_to_issued(env):
    """Direct SQL cannot resurrect a terminal permit: triggers reject it."""
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    repo.finalize_attempt(
        store,
        attempt_id=att,
        permit_id=pid,
        outcome=AttemptOutcome.FAILED,
        outcome_source=OutcomeSource.LIVE,
        error_code=AttemptError.STAGING_FAILED,
        boot_id=boot.boot_id,
    )
    conn = store.connect()
    try:
        with pytest.raises(sqlite3_error()):
            conn.execute("UPDATE permits SET state = 'ISSUED' WHERE permit_id = ?", (pid,))
    finally:
        conn.close()
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "FAILED"


def test_reserve_wrong_secret_is_unavailable_and_audited(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    before = len(audit_types(store))
    with pytest.raises(StoreError) as err:
        reserve(store, boot, pid, "wrong" + "0" * 59, ih, clock)
    assert err.value.code is StoreFailure.PERMIT_UNAVAILABLE
    # the refusal itself is durable audit evidence, permit untouched
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "ISSUED"
    events = audit_types(store)
    assert len(events) == before + 1 and events[-1] == "permit_unavailable"


def test_reserve_expired_permit_refused(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    clock.advance(120_101)  # issued at now+100; expiry at now+120100 (inclusive)
    before = len(audit_types(store))
    with pytest.raises(StoreError) as err:
        reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    assert err.value.code is StoreFailure.PERMIT_UNAVAILABLE
    # M4.4 remediation: the refused reservation performs the real P2 in the same
    # transaction as its refusal record, never leaving a due permit ISSUED.
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "EXPIRED"
    assert audit_types(store)[before:] == ["permit_expired", "permit_unavailable"]
    assert (
        row(
            store,
            "SELECT count(*) FROM permit_transitions WHERE permit_id = ? AND to_state = 'EXPIRED'",
            (pid,),
        )[0]
        == 1
    )


def test_commit_gate_refused_for_reserved_wrong_boot(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    other = new_boot(store, clock.now, workspace_instance="wsi")
    with pytest.raises(StoreError) as err:
        repo.commit_gate(
            store, attempt_id=att, permit_id=pid, staging_file_id="x", boot_id=other.boot_id
        )
    assert err.value.code is StoreFailure.COMMIT_GATE_REFUSED
    assert (
        row(store, "SELECT phase FROM execution_attempts WHERE attempt_id = ?", (att,))[0]
        == "RESERVED"
    )


def test_commit_gate_cannot_repeat(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    repo.commit_gate(
        store, attempt_id=att, permit_id=pid, staging_file_id="x", boot_id=boot.boot_id
    )
    with pytest.raises(StoreError) as err:
        repo.commit_gate(
            store, attempt_id=att, permit_id=pid, staging_file_id="x", boot_id=boot.boot_id
        )
    assert err.value.code is StoreFailure.COMMIT_GATE_REFUSED


def test_permit_expiry_only_when_due(env):
    store, boot, clock = env
    _, pid, _, _ = seed_active_permit(store, boot, now=clock.now)
    with pytest.raises(StoreError):
        repo.expire_permit(store, permit_id=pid, boot_id=boot.boot_id)
    clock.advance(120_101)
    repo.expire_permit(store, permit_id=pid, boot_id=boot.boot_id)
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "EXPIRED"
    assert audit_types(store)[-1] == "permit_expired"


def test_redeeming_permit_never_expires_lazily(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    clock.advance(500_000)
    with pytest.raises(StoreError):
        repo.expire_permit(store, permit_id=pid, boot_id=boot.boot_id)
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "REDEEMING"


# --- revocation ---------------------------------------------------------------


def test_revoke_issued_permit(env):
    store, boot, clock = env
    _, pid, _, _ = seed_active_permit(store, boot, now=clock.now)
    repo.revoke_permit(
        store,
        permit_id=pid,
        reason=RevokeReason.OPERATOR_REVOKED,
        boot_id=boot.boot_id,
        actor_id="op1",
    )
    state, reason = row(
        store, "SELECT state, terminal_reason FROM permits WHERE permit_id = ?", (pid,)
    )
    assert (state, reason) == ("REVOKED", "operator_revoked")
    assert audit_types(store)[-1] == "permit_revoked"


def test_revoke_redeeming_before_gate_finalizes_attempt(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    repo.revoke_permit(
        store, permit_id=pid, reason=RevokeReason.OPERATOR_REVOKED, boot_id=boot.boot_id
    )
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "REVOKED"
    outcome = row(
        store,
        "SELECT phase, outcome, error_code FROM execution_attempts WHERE attempt_id = ?",
        (att,),
    )
    assert outcome == ("DONE", "FAILED", "revoked")


def test_revoke_after_gate_is_too_late_and_audited(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    repo.commit_gate(
        store, attempt_id=att, permit_id=pid, staging_file_id="x", boot_id=boot.boot_id
    )
    with pytest.raises(StoreError) as err:
        repo.revoke_permit(
            store, permit_id=pid, reason=RevokeReason.OPERATOR_REVOKED, boot_id=boot.boot_id
        )
    assert err.value.code is StoreFailure.REVOKE_TOO_LATE
    assert "revoke_too_late" in audit_types(store)
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "REDEEMING"


# --- at-most-once redemption under concurrency --------------------------------


def test_concurrent_reserve_exactly_one_wins(env):
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    secret = permit_secret(store, pid)
    outcomes: list[str] = []
    barrier = threading.Barrier(6)

    def racer(i: int) -> None:
        barrier.wait()
        try:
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
                staging_name=f".r{i}.staging",
            )
            outcomes.append("won")
        except StoreError as err:
            outcomes.append(str(err.code))

    threads = [threading.Thread(target=racer, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count("won") == 1
    assert outcomes.count("permit_unavailable") == 5
    assert row(store, "SELECT count(*) FROM execution_attempts")[0] == 1
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "REDEEMING"


def test_attempt_permit_invariants_direct_sql(env):
    """Attempts are immutable once written; identities cannot be rewritten."""
    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    att = reserve(store, boot, pid, permit_secret(store, pid), ih, clock)
    conn = store.connect()
    try:
        with pytest.raises(sqlite3_error()):
            conn.execute(
                "UPDATE execution_attempts SET permit_id = permit_id || 'x' WHERE attempt_id = ?",
                (att,),
            )
        with pytest.raises(sqlite3_error()):
            conn.execute("DELETE FROM execution_attempts WHERE attempt_id = ?", (att,))
        with pytest.raises(sqlite3_error()):
            conn.execute("DELETE FROM permits WHERE permit_id = ?", (pid,))
    finally:
        conn.close()


def test_domain_transitions_all_terminal_states_terminal():
    """Every terminal state of every machine has no outgoing edges in the domain tables."""
    for table, terminal in (
        (
            APPROVAL_TRANSITIONS,
            [ApprovalState.REJECTED, ApprovalState.EXPIRED, ApprovalState.CANCELLED],
        ),
        (
            PERMIT_TRANSITIONS,
            [
                PermitState.COMMITTED,
                PermitState.FAILED,
                PermitState.INDETERMINATE,
                PermitState.EXPIRED,
                PermitState.REVOKED,
            ],
        ),
        (ATTEMPT_TRANSITIONS, [AttemptPhase.DONE]),
    ):
        for state in terminal:
            assert table[state] == frozenset()


# --- cross-process conditional-update race (spec M4.1 requirement) ------------


def test_cross_process_conditional_update_exactly_one_winner(env):
    import multiprocessing as mp
    import sys

    store, boot, clock = env
    _, pid, _, ih = seed_active_permit(store, boot, now=clock.now)
    db = str(store.database_path)
    worker_dir = str(Path(__file__).resolve().parent)
    if worker_dir not in sys.path:
        sys.path.insert(0, worker_dir)
    from race_worker import race_conditional_update

    ctx = mp.get_context("spawn")
    queue = ctx.Queue()
    workers = [ctx.Process(target=race_conditional_update, args=(db, pid, queue)) for _ in range(4)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(timeout=30)
    outcomes = sorted(queue.get(timeout=5) for _ in range(4))
    assert outcomes.count("won") == 1
    assert outcomes.count("lost") == 3
    assert row(store, "SELECT state FROM permits WHERE permit_id = ?", (pid,))[0] == "REDEEMING"
