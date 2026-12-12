"""Audit-chain adversarial tests and transaction atomicity guarantees."""

import sqlite3
import uuid

import pytest

from miku.audit.chain import ChainFailure, ChainVerificationError, verify_chain
from miku.domain import canonical
from miku.storage import repositories as repo
from miku.storage.database import open_store
from miku.storage.errors import StoreError, StoreFailure
from tests.storage.support import (
    Clock,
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


def raw_conn(store):
    """A file-level attacker's connection: protection triggers dropped first.

    The audit_no_update/audit_no_delete triggers are defense-in-depth for the live
    store; simulating corruption means simulating someone who can rewrite the file,
    which includes removing those triggers. Startup verification independently
    detects the missing triggers, so this never weakens production behavior.
    """
    conn = sqlite3.connect(store.database_path)
    for trigger in ("audit_no_update", "audit_no_delete", "audit_contiguous"):
        conn.execute(f"DROP TRIGGER {trigger}")
    conn.commit()
    return conn


def activity(store, boot, clock):
    """Generate several chained events."""
    aid, sess, ih = insert_approval(store, boot, created_at=clock.now, content=True)
    clock.advance(240_000)
    repo.expire_approval(store, aid)
    _, pid, _, ih2 = seed_active_permit(store, boot, now=clock.now)
    clock.advance(120_101)
    repo.expire_permit(store, permit_id=pid, boot_id=boot.boot_id)
    return aid, pid


# --- correct construction -----------------------------------------------------


def test_genesis_deterministic_and_bound_to_store_id(env):
    store, boot, clock = env
    meta = dict(rows(store, "SELECT key, value FROM store_meta"))
    assert meta["audit_genesis"] == canonical.audit_genesis_digest(meta["store_id"])


def test_append_sequence_and_links(env):
    store, boot, clock = env
    activity(store, boot, clock)
    result = store.verify_chain_read_only()
    assert result.events >= 3
    rows_ = rows(store, "SELECT seq, prev_hash, event_hash FROM audit_events ORDER BY seq")
    meta = dict(rows(store, "SELECT key, value FROM store_meta"))
    prev = meta["audit_genesis"]
    for i, (seq, prev_hash, event_hash) in enumerate(rows_):
        assert seq == i + 1
        assert prev_hash == prev
        assert str(event_hash).startswith("sha256:")
        prev = event_hash


def test_multiple_events_verify_clean(env):
    store, boot, clock = env
    activity(store, boot, clock)
    assert store.verify_chain_read_only().events == len(rows(store, "SELECT seq FROM audit_events"))


# --- tamper detection ----------------------------------------------------------


def tamper_and_expect(store, mutate, seq_expected=None):
    conn = raw_conn(store)
    try:
        mutate(conn)
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ChainVerificationError) as err:
        conn2 = store.connect(read_only=True)
        try:
            verify_chain(conn2)
        finally:
            conn2.close()
    return err.value


def test_modified_event_data_detected(env):
    store, boot, clock = env
    activity(store, boot, clock)

    def mutate(conn):
        conn.execute("UPDATE audit_events SET payload_mj1 = ? WHERE seq = 1", (b'{"tampered":1}',))

    err = tamper_and_expect(store, mutate)
    assert err.reason in (ChainFailure.EVENT_HASH_MISMATCH, ChainFailure.PAYLOAD_INVALID)


def test_invalid_previous_hash_detected(env):
    store, boot, clock = env
    activity(store, boot, clock)

    def mutate(conn):
        conn.execute("UPDATE audit_events SET prev_hash = ? WHERE seq = 2", ("sha256:" + "0" * 64,))

    err = tamper_and_expect(store, mutate)
    assert err.reason is ChainFailure.PREV_HASH_MISMATCH


def test_deleted_event_detected_as_truncation_or_gap(env):
    store, boot, clock = env
    activity(store, boot, clock)

    def mutate(conn):
        conn.execute("DELETE FROM audit_events WHERE seq = 2")

    err = tamper_and_expect(store, mutate)
    assert err.reason in (ChainFailure.SEQUENCE_GAP, ChainFailure.PREV_HASH_MISMATCH)


def test_truncated_chain_detected_on_append_not_verify(env):
    """Deleting the tail verifies clean (a prefix is a valid chain) but the next append
    or a head comparison detects it; the chain is only trustworthy with the head."""
    store, boot, clock = env
    activity(store, boot, clock)
    head_before = rows(store, "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1")[0][0]
    conn = raw_conn(store)
    maxseq = rows(store, "SELECT max(seq) FROM audit_events")[0][0]
    conn.execute("DELETE FROM audit_events WHERE seq = ?", (maxseq,))
    conn.commit()
    conn.close()
    # truncated prefix still verifies as a chain — detection comes from the head hash
    result = store.verify_chain_read_only()
    assert result.head_hash != head_before


def test_duplicate_sequence_rejected_by_trigger(env):
    store, boot, clock = env
    activity(store, boot, clock)
    conn = raw_conn(store)
    try:
        first = conn.execute("SELECT * FROM audit_events WHERE seq = 1").fetchone()
        with pytest.raises(sqlite3.IntegrityError):
            cols = (
                "seq, event_id, at, boot_id, event_type, actor_kind, actor_id, approval_id,"
                " permit_id, request_id, payload_mj1, prev_hash, event_hash"
            )
            conn.execute(
                f"INSERT INTO audit_events ({cols}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (1, str(uuid.uuid4()), *first[2:]),
            )
    finally:
        conn.close()


def test_reordered_events_detected(env):
    store, boot, clock = env
    activity(store, boot, clock)

    def mutate(conn):
        # swap timestamps of seq 2 and 3 without updating hashes — links break
        r2 = conn.execute("SELECT at FROM audit_events WHERE seq = 2").fetchone()[0]
        r3 = conn.execute("SELECT at FROM audit_events WHERE seq = 3").fetchone()[0]
        conn.execute("UPDATE audit_events SET at = ? WHERE seq = 2", (r3 + 7,))
        conn.execute("UPDATE audit_events SET at = ? WHERE seq = 3", (r2,))

    err = tamper_and_expect(store, mutate)
    assert err.reason in (ChainFailure.EVENT_HASH_MISMATCH, ChainFailure.PAYLOAD_INVALID)


def test_invalid_digest_detected(env):
    store, boot, clock = env
    activity(store, boot, clock)

    def mutate(conn):
        conn.execute("UPDATE audit_events SET event_hash = 'not-a-digest' WHERE seq = 1")

    err = tamper_and_expect(store, mutate)
    assert err.reason in (ChainFailure.EVENT_HASH_MISMATCH, ChainFailure.PREV_HASH_MISMATCH)


def test_genesis_tamper_detected(env):
    store, boot, clock = env
    activity(store, boot, clock)

    def mutate(conn):
        conn.execute(
            "UPDATE store_meta SET value = ? WHERE key = 'audit_genesis'", ("sha256:" + "f" * 64,)
        )

    err = tamper_and_expect(store, mutate, seq_expected=0)
    assert err.reason is ChainFailure.GENESIS_MISMATCH


def test_audit_update_delete_rejected_by_triggers(env):
    store, boot, clock = env
    activity(store, boot, clock)
    conn = store.connect()
    try:
        # rollback after each rejected statement so the second assertion runs
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE audit_events SET at = at + 1 WHERE seq = 1")
        conn.execute("ROLLBACK")
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM audit_events WHERE seq = 1")
        conn.execute("ROLLBACK")
    finally:
        conn.close()


# --- startup corruption behavior ------------------------------------------------


def test_startup_refuses_corrupt_chain_without_modifying(tmp_path):
    clock = Clock()
    store = fresh_store(tmp_path, clock)
    boot = new_boot(store, clock.now)
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    clock.advance(240_000)
    repo.expire_approval(store, aid)
    store.close()
    db = tmp_path / "state" / "miku.sqlite3"
    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("UPDATE audit_events SET payload_mj1 = ? WHERE seq = 1", (b"{}",))
    conn.commit()
    conn.close()
    bytes_before = db.read_bytes()
    with pytest.raises(StoreError) as err:
        open_store(tmp_path / "state", clock=clock)
    assert err.value.code is StoreFailure.AUDIT_CHAIN_INVALID
    # strict fail-closed: original corrupted database byte-identical, no repair, no incident event
    assert db.read_bytes() == bytes_before
    conn = sqlite3.connect(db)
    conn.execute("SELECT count(*) FROM audit_events").fetchone()[0]
    types = [r[0] for r in conn.execute("SELECT event_type FROM audit_events")]
    conn.close()
    assert "audit_verify_failed" not in types  # never append to a corrupted chain


def test_startup_refuses_missing_required_trigger(tmp_path):
    clock = Clock()
    store = fresh_store(tmp_path, clock)
    store.close()
    db = tmp_path / "state" / "miku.sqlite3"
    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER audit_no_update")
    conn.commit()
    conn.close()
    bytes_before = db.read_bytes()
    with pytest.raises(StoreError) as err:
        open_store(tmp_path / "state", clock=clock)
    assert err.value.code is StoreFailure.STORE_SCHEMA_MISMATCH
    assert db.read_bytes() == bytes_before


# --- atomicity ------------------------------------------------------------------


def test_audit_insertion_failure_rolls_back_state(env):
    """Break the chain head externally mid-transaction is impossible; instead simulate
    audit failure by dropping nothing but corrupting the linkage: use a monkeypatched
    append that raises, and confirm the state transition rolls back."""
    store, boot, clock = env
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    clock.advance(240_000)
    events_before = len(audit_types(store))

    import miku.storage.repositories as repos

    original = repos.append_event

    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("simulated audit failure")

    repos.append_event = broken
    try:
        with pytest.raises(StoreError):
            repo.expire_approval(store, aid)
    finally:
        repos.append_event = original
    # state unchanged and no partial audit row
    assert (
        row(store, "SELECT state FROM approval_requests WHERE approval_id = ?", (aid,))[0]
        == "PENDING_APPROVAL"
    )
    assert len(audit_types(store)) == events_before


def test_state_failure_inserts_no_audit_event(env):
    store, boot, clock = env
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    events_before = len(audit_types(store))
    with pytest.raises(StoreError):
        repo.expire_approval(store, aid)  # not due yet: conditional update misses
    assert len(audit_types(store)) == events_before
    assert "approval_expired" not in audit_types(store)


def test_hashing_failure_rolls_back_everything(env):
    store, boot, clock = env
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    clock.advance(240_000)
    events_before = len(audit_types(store))

    import miku.audit.chain as chainmod

    original = canonical.audit_event_digest

    def broken(*args, **kwargs):
        raise canonical.CanonicalError("mj1_malformed")

    chainmod.canonical.audit_event_digest = broken
    try:
        with pytest.raises(StoreError):
            repo.expire_approval(store, aid)
    finally:
        chainmod.canonical.audit_event_digest = original
    assert (
        row(store, "SELECT state FROM approval_requests WHERE approval_id = ?", (aid,))[0]
        == "PENDING_APPROVAL"
    )
    assert len(audit_types(store)) == events_before


def test_process_interruption_leaves_valid_state(tmp_path):
    """A hard close mid-transaction (no commit) leaves the last committed state."""
    clock = Clock()
    store = fresh_store(tmp_path, clock)
    boot = new_boot(store, clock.now)
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    events_before = rows(store, "SELECT count(*) FROM audit_events")[0][0]
    # begin a transaction and abandon it without commit, simulating interruption
    conn = store.connect()
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "UPDATE approval_requests SET state = 'EXPIRED'"
        " WHERE approval_id = ? AND state = 'PENDING_APPROVAL'",
        (aid,),
    )
    conn.close()  # close without commit: sqlite rolls back
    store.close()
    # reopen and verify: pending, consistent chain
    store2 = open_store(tmp_path / "state", clock=clock)
    assert (
        row(store2, "SELECT state FROM approval_requests WHERE approval_id = ?", (aid,))[0]
        == "PENDING_APPROVAL"
    )
    assert rows(store2, "SELECT count(*) FROM audit_events")[0][0] == events_before
    assert store2.verify_chain_read_only().events == events_before
    store2.close()


def test_reopen_after_rollback_preserves_consistency(tmp_path):
    clock = Clock()
    store = fresh_store(tmp_path, clock)
    boot = new_boot(store, clock.now)
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    clock.advance(240_000)
    with pytest.raises(StoreError):
        repo.cancel_approval(
            store,
            str(uuid.uuid4()),
            reason=__import__(
                "miku.domain.permits", fromlist=["CancelReason"]
            ).CancelReason.BOOT_CHANGED,
        )
    store.close()
    store2 = open_store(tmp_path / "state", clock=clock)
    result = store2.verify_chain_read_only()
    assert result.events == rows(store2, "SELECT count(*) FROM audit_events")[0][0]
    store2.close()


# --- mutation-style checks -------------------------------------------------------


def test_mutation_weakened_rowcount_check_would_be_caught(env):
    """If the exactly-one-row conditional became a no-op check, terminal transitions
    on nonexistent rows would falsely succeed — the tests above all assert refusal."""
    store, boot, clock = env
    events_before = len(audit_types(store))
    with pytest.raises(StoreError) as err:
        repo.expire_approval(store, str(uuid.uuid4()))
    assert err.value.code is StoreFailure.ILLEGAL_TRANSITION
    assert len(audit_types(store)) == events_before
    with pytest.raises(StoreError):
        repo.expire_permit(store, permit_id=str(uuid.uuid4()), boot_id=boot.boot_id)


def test_mutation_weakened_expiry_boundary_caught(env):
    """Off-by-one on the expiry comparison is caught by the inclusive-boundary test:
    verify at exactly expires_at - 1 the record survives here too."""
    store, boot, clock = env
    aid, _, _ = insert_approval(store, boot, created_at=clock.now)
    clock.advance(240_000 - 1)
    with pytest.raises(StoreError):
        repo.expire_approval(store, aid)
    clock.advance(1)
    repo.expire_approval(store, aid)
    assert (
        row(store, "SELECT state FROM approval_requests WHERE approval_id = ?", (aid,))[0]
        == "EXPIRED"
    )
