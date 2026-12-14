"""M4.5-001 / RA-1: audit-chain identity is preserved across migrations.

Spec 14.1/14.2 orders startup as lock, quick_check, migrations, audit-chain
verification, then workspace/fingerprint verification, boot creation and
recovery. Migration 0002 rebuilds ``audit_events``. RA-1 requires more than a
valid post-migration chain: the migrated chain must have exactly the
pre-migration identity (event count and head hash), so a migration can neither
alter nor truncate history. The comparison happens inside the migration
transaction before COMMIT, again read-only after COMMIT, and a durable
``store_meta`` checkpoint keeps later starts fail-closed until the identity is
proven. All tests use real on-disk SQLite stores with real chained events.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path

import pytest

import miku.storage.database as dbmod
from miku.audit import chain as audit_chain
from miku.audit.chain import ActorKind, AuditEventType, EmptyPayload, append_event
from miku.storage.database import AUDIT_CHECKPOINT_KEY, MigrationSpec, open_store
from miku.storage.errors import StoreError, StoreErrorDetail, StoreFailure

V1_ONLY = (MigrationSpec(1, "0001_initial.sql"),)
IDENTITY = StoreErrorDetail.MIGRATION_AUDIT_IDENTITY_CHANGED


def _append_boot_stopped(conn: sqlite3.Connection, at: int) -> None:
    append_event(
        conn,
        at=at,
        boot_id=str(uuid.uuid4()),
        event_type=AuditEventType.BOOT_STOPPED,
        actor_kind=ActorKind.SYSTEM,
        payload=EmptyPayload(),
    )


def make_v1_store(state: Path, monkeypatch=None, events: int = 5) -> None:
    """A store at schema version 1 holding a real, valid chain of ``events``.

    ``monkeypatch`` is accepted for callers in other modules and is not used;
    the module attribute is restored explicitly so no unrelated patch is undone.
    """
    original = dbmod.MIGRATIONS
    dbmod.MIGRATIONS = V1_ONLY
    try:
        store = open_store(state)
        try:
            for _ in range(events):
                with store.write_tx() as conn:
                    _append_boot_stopped(conn, store.now_ms())
        finally:
            store.close()
    finally:
        dbmod.MIGRATIONS = original


def db(state: Path) -> sqlite3.Connection:
    return sqlite3.connect(state / dbmod.DATABASE_NAME)


def applied_versions(state: Path) -> list[int]:
    conn = db(state)
    try:
        return [int(r[0]) for r in conn.execute("SELECT version FROM schema_migrations")]
    finally:
        conn.close()


def audit_rows(state: Path) -> list[tuple]:
    conn = db(state)
    try:
        return conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()
    finally:
        conn.close()


def checkpoint(state: Path) -> str | None:
    conn = db(state)
    try:
        row = conn.execute(
            "SELECT value FROM store_meta WHERE key = ?", (AUDIT_CHECKPOINT_KEY,)
        ).fetchone()
        return None if row is None else str(row[0])
    finally:
        conn.close()


def identity_text(rows: list[tuple]) -> str:
    return f"{len(rows)}:{rows[-1][12] if rows else ''}"


def truncate_tail(state: Path, keep: int) -> None:
    """Out-of-band tampering: drop newest events, leaving a valid shorter chain."""
    conn = db(state)
    try:
        conn.execute("DROP TRIGGER audit_no_delete")
        conn.execute("DELETE FROM audit_events WHERE seq > ?", (keep,))
        conn.execute(
            "CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events"
            " BEGIN SELECT RAISE(ABORT, 'audit_append_only'); END"
        )
        conn.commit()
    finally:
        conn.close()


@contextmanager
def extra_migration(script: bytes):
    """Append a hostile/buggy version-4 migration to the real batch."""
    original_migrations, original_script = dbmod.MIGRATIONS, dbmod._migration_script

    def fake_script(name: str) -> bytes:
        return script if name == "0005_probe.sql" else original_script(name)

    dbmod.MIGRATIONS = original_migrations + (MigrationSpec(5, "0005_probe.sql"),)
    dbmod._migration_script = fake_script
    try:
        yield
    finally:
        dbmod.MIGRATIONS, dbmod._migration_script = original_migrations, original_script


def refused(state: Path) -> StoreError:
    with pytest.raises(StoreError) as caught:
        open_store(state)
    # The single-instance lock is always released on refusal: a lock leak would
    # surface as STORE_LOCKED on the next attempt instead of this closed code.
    assert caught.value.code is not StoreFailure.STORE_LOCKED
    return caught.value


def instrument(monkeypatch, sequence: list[str], *, on_verify=None):
    """Record verify/migration order; ``on_verify(n, conn)`` may intervene."""
    original_verify = audit_chain.verify_chain
    original_apply = dbmod._apply_migration
    calls = {"n": 0}

    def verify(conn):
        calls["n"] += 1
        sequence.append("verify_chain")
        if on_verify is not None:
            replaced = on_verify(calls["n"], conn, original_verify)
            if replaced is not None:
                return replaced
        return original_verify(conn)

    def apply(conn, version, name, now_ms):
        sequence.append(f"apply_migration_{version}")
        return original_apply(conn, version, name, now_ms)

    monkeypatch.setattr(audit_chain, "verify_chain", verify)
    monkeypatch.setattr(dbmod, "_apply_migration", apply)


MIGRATION_ORDER = [
    "verify_chain",  # 1. full read-only verification before any write
    "apply_migration_2",
    "apply_migration_3",
    "apply_migration_4",
    "verify_chain",  # 2. full verification inside the migration transaction
    "verify_chain",  # 3. full read-only verification of the committed store
]

DROP = b"DROP TRIGGER audit_no_delete;\n"
RESTORE_DELETE = (
    b"CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events\n"
    b"BEGIN SELECT RAISE(ABORT, 'audit_append_only'); END;\n"
)
TRUNCATE_LAST_TWO = DROP + b"DELETE FROM audit_events WHERE seq >= 4;\n" + RESTORE_DELETE
RESTORE_UPDATE = (
    b"CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events\n"
    b"BEGIN SELECT RAISE(ABORT, 'audit_append_only'); END;\n"
)


def assert_rolled_back(state: Path, before: list[tuple]) -> None:
    assert applied_versions(state) == [1]
    assert audit_rows(state) == before
    assert checkpoint(state) is None


# --- A. preserving migration --------------------------------------------------------


def test_a_migration_preserving_every_event_succeeds(tmp_path):
    state = tmp_path / "state"
    make_v1_store(state)
    before = audit_rows(state)

    store = open_store(state)
    try:
        assert store.verify_chain_read_only().events == 5
    finally:
        store.close()

    assert applied_versions(state) == [1, 2, 3, 4]
    assert audit_rows(state) == before  # all 13 columns, hashes included
    assert checkpoint(state) is None  # finalized after verification


def test_order_is_verify_migrate_verify_in_tx_verify_committed(tmp_path, monkeypatch):
    state = tmp_path / "state"
    make_v1_store(state)
    sequence: list[str] = []
    instrument(monkeypatch, sequence)

    open_store(state).close()

    assert sequence == MIGRATION_ORDER


# --- B-E. migrations that change audit history never commit -------------------------


@pytest.mark.parametrize(
    ("label", "script", "detail"),
    [
        (
            "b_modify_event",
            b"DROP TRIGGER audit_no_update;\n"
            b"UPDATE audit_events SET at = at + 1 WHERE seq = 2;\n" + RESTORE_UPDATE,
            None,
        ),
        (
            "c_delete_middle_event",
            DROP + b"DELETE FROM audit_events WHERE seq = 3;\n" + RESTORE_DELETE,
            None,
        ),
        (
            "d_remove_last_two_events",
            DROP + b"DELETE FROM audit_events WHERE seq >= 4;\n" + RESTORE_DELETE,
            IDENTITY,
        ),
        (
            "e_delete_all_events",
            DROP + b"DELETE FROM audit_events;\n" + RESTORE_DELETE,
            IDENTITY,
        ),
    ],
)
def test_history_changing_migration_is_refused_and_rolled_back(tmp_path, label, script, detail):
    state = tmp_path / "state"
    make_v1_store(state)
    before = audit_rows(state)

    with extra_migration(script):
        error = refused(state)
        # Refusal is persistent: the same migration set is refused again.
        assert refused(state).code is StoreFailure.AUDIT_CHAIN_INVALID

    assert error.code is StoreFailure.AUDIT_CHAIN_INVALID
    if detail is not None:
        assert error.detail is detail
    # Nothing committed: no migration row, no checkpoint, history byte-identical.
    assert_rolled_back(state, before)
    # Without the faulty migration the untouched store migrates normally.
    open_store(state).close()
    assert audit_rows(state) == before


# --- F. same count, different head (a genuinely valid substitute chain) -------------


def test_f_same_count_different_head_is_refused(tmp_path):
    state = tmp_path / "state"
    make_v1_store(state, events=4)
    # Branch the store: both copies share store_id and genesis.
    scratch = tmp_path / "branch.sqlite3"
    shutil.copyfile(state / dbmod.DATABASE_NAME, scratch)
    conn = sqlite3.connect(scratch, isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        _append_boot_stopped(conn, 1)
        conn.execute("COMMIT")
        substitute = conn.execute("SELECT * FROM audit_events WHERE seq = 5").fetchone()
    finally:
        conn.close()
    # The real store gets a different fifth event.
    conn = sqlite3.connect(state / dbmod.DATABASE_NAME, isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        _append_boot_stopped(conn, 2)
        conn.execute("COMMIT")
    finally:
        conn.close()
    before = audit_rows(state)
    assert before[4][12] != substitute[12]

    values = ", ".join(
        "X'" + bytes(v).hex() + "'"
        if isinstance(v, bytes)
        else "NULL"
        if v is None
        else str(v)
        if isinstance(v, int)
        else "'" + str(v).replace("'", "''") + "'"
        for v in substitute
    )
    script = (
        DROP
        + b"DELETE FROM audit_events WHERE seq = 5;\n"
        + f"INSERT INTO audit_events VALUES ({values});\n".encode()
        + RESTORE_DELETE
    )
    with extra_migration(script):
        error = refused(state)

    assert error.code is StoreFailure.AUDIT_CHAIN_INVALID
    assert error.detail is IDENTITY  # the substitute chain itself verifies
    assert_rolled_back(state, before)


# --- G. same head, different count (comparison logic; not constructible) ------------


def test_g_same_head_different_count_is_refused(tmp_path, monkeypatch):
    """A valid chain with the same head but another length would need a hash
    collision, so the count half of the comparison is exercised by fault
    injection on the in-transaction verification result."""
    state = tmp_path / "state"
    make_v1_store(state)
    before = audit_rows(state)

    def on_verify(n, conn, original):
        result = original(conn)
        if n == 2:
            return audit_chain.ChainVerification(
                events=result.events + 1, head_hash=result.head_hash
            )
        return result

    instrument(monkeypatch, [], on_verify=on_verify)
    error = refused(state)

    assert (error.code, error.detail) == (StoreFailure.AUDIT_CHAIN_INVALID, IDENTITY)
    monkeypatch.undo()
    assert_rolled_back(state, before)


# --- H. failure after the migration committed is never forgotten ---------------------


def test_h_post_commit_shortened_chain_stays_refused_across_restarts(tmp_path, monkeypatch):
    state = tmp_path / "state"
    make_v1_store(state)
    original_identity = identity_text(audit_rows(state))

    def on_verify(n, conn, original):
        if n == 3:  # after COMMIT, before the committed-store verification
            truncate_tail(state, keep=3)
        return None

    instrument(monkeypatch, [], on_verify=on_verify)
    error = refused(state)
    monkeypatch.undo()

    assert (error.code, error.detail) == (StoreFailure.AUDIT_CHAIN_INVALID, IDENTITY)
    assert applied_versions(state) == [1, 2, 3, 4]  # the migration itself committed
    assert checkpoint(state) == original_identity  # durable expected identity
    assert len(audit_rows(state)) == 3  # valid but shortened: never repaired
    for _ in range(3):
        again = refused(state)
        assert (again.code, again.detail) == (StoreFailure.AUDIT_CHAIN_INVALID, IDENTITY)
    assert checkpoint(state) == original_identity


def test_h_transient_post_commit_failure_is_resolved_only_by_proof(tmp_path, monkeypatch):
    """If the committed chain really is intact, the next start proves it against
    the checkpoint and only then finalizes; nothing is assumed."""
    state = tmp_path / "state"
    make_v1_store(state)
    before = audit_rows(state)

    def on_verify(n, conn, original):
        if n == 3:
            raise audit_chain.ChainVerificationError(
                1, audit_chain.ChainFailure.EVENT_HASH_MISMATCH
            )
        return None

    instrument(monkeypatch, [], on_verify=on_verify)
    refused(state)
    monkeypatch.undo()
    assert checkpoint(state) == identity_text(before)

    sequence: list[str] = []
    instrument(monkeypatch, sequence)
    open_store(state).close()

    assert sequence == ["verify_chain"]  # full verification, compared to checkpoint
    assert checkpoint(state) is None
    assert audit_rows(state) == before


def test_malformed_checkpoint_fails_closed(tmp_path):
    state = tmp_path / "state"
    open_store(state).close()
    conn = db(state)
    conn.execute(
        "INSERT INTO store_meta (key, value) VALUES (?, ?)", (AUDIT_CHECKPOINT_KEY, "garbage")
    )
    conn.commit()
    conn.close()

    error = refused(state)

    assert (error.code, error.detail) == (StoreFailure.AUDIT_CHAIN_INVALID, IDENTITY)


# --- I. real process crash around the migration transaction --------------------------

CHILD = r"""
import os, sys
from pathlib import Path
from miku.audit import chain as audit_chain
from miku.storage import database as dbmod
point, state = sys.argv[1], Path(sys.argv[2])
original_verify = audit_chain.verify_chain
original_clear = dbmod._clear_audit_checkpoint
calls = {"n": 0}
def verify(conn):
    calls["n"] += 1
    if point == "inside_tx" and calls["n"] == 2:
        os._exit(42)  # migration statements executed, COMMIT not reached
    if point == "after_commit" and calls["n"] == 3:
        os._exit(42)  # committed, committed-store verification not reached
    return original_verify(conn)
def clear(*args, **kwargs):
    if point == "before_finalize":
        os._exit(42)  # verified, checkpoint not yet removed
    return original_clear(*args, **kwargs)
audit_chain.verify_chain = verify
dbmod._clear_audit_checkpoint = clear
dbmod.open_store(state)
os._exit(3)
"""


def crash_during_open(state: Path, point: str) -> None:
    root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(root / "src"), str(root), env.get("PYTHONPATH", "")])
    result = subprocess.run(
        [sys.executable, "-c", CHILD, point, str(state)],
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 42, (result.returncode, result.stderr[-2000:])


def test_i_crash_inside_migration_transaction_rolls_back(tmp_path):
    state = tmp_path / "state"
    make_v1_store(state)
    before = audit_rows(state)

    crash_during_open(state, "inside_tx")

    assert_rolled_back(state, before)
    open_store(state).close()
    assert audit_rows(state) == before
    assert applied_versions(state) == [1, 2, 3, 4]


@pytest.mark.parametrize("point", ["after_commit", "before_finalize"])
def test_i_crash_after_commit_requires_proof_on_restart(tmp_path, point):
    state = tmp_path / "state"
    make_v1_store(state)
    before = audit_rows(state)

    crash_during_open(state, point)

    assert applied_versions(state) == [1, 2, 3, 4]
    assert checkpoint(state) == identity_text(before)  # durable, survived the crash
    store = open_store(state)  # proves the identity, then finalizes
    store.close()
    assert checkpoint(state) is None
    assert audit_rows(state) == before


def test_i_crash_after_commit_then_tamper_stays_fail_closed(tmp_path):
    state = tmp_path / "state"
    make_v1_store(state)
    original_identity = identity_text(audit_rows(state))

    crash_during_open(state, "after_commit")
    truncate_tail(state, keep=2)

    for _ in range(2):
        error = refused(state)
        assert (error.code, error.detail) == (StoreFailure.AUDIT_CHAIN_INVALID, IDENTITY)
    assert checkpoint(state) == original_identity
    assert len(audit_rows(state)) == 2


# --- J. no migration required ---------------------------------------------------------


def test_j_no_migration_needs_single_verification_and_no_checkpoint(tmp_path, monkeypatch):
    state = tmp_path / "state"
    open_store(state).close()
    sequence: list[str] = []
    instrument(monkeypatch, sequence)

    open_store(state).close()

    assert sequence == ["verify_chain"]
    assert checkpoint(state) is None


# --- K / M4.5-001 regressions: abort, lock release and diagnostics --------------------


def test_k_injected_in_transaction_failure_refuses_and_releases_lock(tmp_path, monkeypatch):
    state = tmp_path / "state"
    make_v1_store(state)
    sequence: list[str] = []

    def on_verify(n, conn, original):
        if n == 2:
            raise audit_chain.ChainVerificationError(
                1, audit_chain.ChainFailure.EVENT_HASH_MISMATCH
            )
        return None

    instrument(monkeypatch, sequence, on_verify=on_verify)
    error = refused(state)

    assert error.code is StoreFailure.AUDIT_CHAIN_INVALID
    assert sequence == MIGRATION_ORDER[:5]
    monkeypatch.undo()
    open_store(state).close()  # lock released, store unharmed


def test_failure_is_reported_to_diagnostics_only(tmp_path, monkeypatch):
    state = tmp_path / "state"
    make_v1_store(state)
    before = audit_rows(state)
    reported: list[tuple[object, object]] = []
    monkeypatch.setattr(
        dbmod,
        "_report_integrity_failure",
        lambda code, detail, store_detail=None: reported.append((code, store_detail)),
    )

    with extra_migration(DROP + b"DELETE FROM audit_events WHERE seq >= 4;\n" + RESTORE_DELETE):
        refused(state)

    assert reported == [(StoreFailure.AUDIT_CHAIN_INVALID, IDENTITY)]
    assert audit_rows(state) == before  # nothing appended to the refused store


def test_migrated_store_checkpoint_is_absent_from_reported_meta(tmp_path):
    state = tmp_path / "state"
    make_v1_store(state)
    open_store(state).close()
    conn = db(state)
    try:
        keys = {r[0] for r in conn.execute("SELECT key FROM store_meta")}
    finally:
        conn.close()
    assert AUDIT_CHECKPOINT_KEY not in keys
    assert {"store_id", "audit_genesis", "edges_sealed"} <= keys


def test_checkpoint_holds_only_count_and_head_hash(tmp_path, monkeypatch):
    """The checkpoint holds only an integer count and a hash: no payload data."""
    state = tmp_path / "state"
    make_v1_store(state)

    def on_verify(n, conn, original):
        if n == 3:
            raise audit_chain.ChainVerificationError(
                1, audit_chain.ChainFailure.EVENT_HASH_MISMATCH
            )
        return None

    instrument(monkeypatch, [], on_verify=on_verify)
    refused(state)
    value = checkpoint(state)
    assert value is not None
    count, _, head = value.partition(":")
    assert count == "5" and head.startswith("sha256:") and len(head) == 71
