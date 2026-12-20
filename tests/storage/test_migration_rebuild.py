"""F2 regression: migration 0002 rebuilds audit_events on FK-populated stores.

The pre-remediation runner relied on ``PRAGMA defer_foreign_keys`` inside the
transaction, which does not defer DROP TABLE's implicit-delete enforcement —
any store containing permit_transitions rows failed to upgrade. These tests
use real SQLite files with real approval/permit/transition history.
"""

from __future__ import annotations

import sqlite3

import pytest

import miku.storage.database as dbmod
from miku.audit.chain import verify_chain
from miku.storage.database import MigrationSpec, open_store
from miku.storage.errors import StoreError
from miku.storage.repositories import get_approval_row
from tests.control.support import composition, write_request


@pytest.fixture()
def v1_populated(tmp_path, monkeypatch):
    """A store created with ONLY migration 0001, then populated with a full
    approval + permit + transition chain — state no post-M4.3 migration may lose."""
    monkeypatch.setattr(dbmod, "MIGRATIONS", (MigrationSpec(1, "0001_initial.sql"),))
    case, boot, registry, service, credentials = composition(tmp_path)
    monkeypatch.undo()
    outcome = service.request_approval(write_request(case, boot), boot)
    row = get_approval_row(case.store, approval_id=outcome.approval_id)
    conn = case.store.connect(read_only=True)
    operator_id = str(conn.execute("SELECT operator_id FROM operators LIMIT 1").fetchone()[0])
    conn.close()
    # This store deliberately has ONLY migration 0001, whose audit CHECK predates
    # the control_read event (added by 0002), so the ADR-058 retrieval record
    # cannot exist here. Production never runs at schema 1: open_store always
    # migrates first. The evidence check is stubbed for this legacy fixture only.
    import miku.storage.repositories as repos

    monkeypatch.setattr(repos, "_content_retrieval_recorded", lambda *a, **k: True)
    permit_id = service.approve(
        outcome.approval_id,
        operator_id=operator_id,
        boot=boot,
        echo_intent_hash=row["intent_hash"],
        echo_content_sha256=row["content_sha256"],
    )
    monkeypatch.undo()
    conn = case.store.connect(read_only=True)
    snapshot = {
        "events": conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall(),
        "transitions": conn.execute("SELECT * FROM permit_transitions").fetchall(),
        "head": verify_chain(conn).head_hash,
    }
    conn.close()
    case.close()
    return case, snapshot, permit_id


def test_rebuild_on_fk_populated_store_preserves_everything(v1_populated):
    case, snapshot, permit_id = v1_populated
    assert len(snapshot["transitions"]) >= 1, "fixture must contain transition rows"
    store = open_store(case.state_dir)
    conn = store.connect(read_only=True)
    after = conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()
    transitions = conn.execute("SELECT * FROM permit_transitions").fetchall()
    head = verify_chain(conn).head_hash
    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    triggers = sorted(
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_schema WHERE type='trigger' AND tbl_name='audit_events'"
        ).fetchall()
    )
    versions = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
    conn.close()

    assert after == snapshot["events"], "all 13 audit columns must survive byte-identical"
    seqs_before = [row[0] for row in snapshot["events"]]
    seqs_after = [row[0] for row in after]
    assert seqs_before == seqs_after
    hashes_before = [(row[11], row[12]) for row in snapshot["events"]]
    hashes_after = [(row[11], row[12]) for row in after]
    assert hashes_before == hashes_after, "prev_hash/event_hash pairs unchanged"
    assert head == snapshot["head"]
    assert transitions == snapshot["transitions"]
    assert violations == []
    assert triggers == ["audit_contiguous", "audit_no_delete", "audit_no_update"]
    assert versions == [(1,), (2,), (3,), (4,)]

    # Chain verification passes on the migrated store.
    conn = store.connect(read_only=True)
    result = verify_chain(conn)
    conn.close()
    assert result.events == len(after)
    store.close()


def test_reopening_migrated_store_does_not_rebuild(v1_populated):
    case, snapshot, permit_id = v1_populated
    store = open_store(case.state_dir)
    store.close()
    store = open_store(case.state_dir)
    conn = store.connect(read_only=True)
    after = conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()
    conn.close()
    assert after == snapshot["events"]
    store.close()


def test_audit_triggers_still_enforced_after_rebuild(v1_populated):
    case, snapshot, permit_id = v1_populated
    store = open_store(case.state_dir)
    conn = store.connect(read_only=False)
    try:
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM audit_events WHERE seq = 1")
        conn.execute("ROLLBACK")
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE audit_events SET event_type = 'boot_started' WHERE seq = 1")
        conn.execute("ROLLBACK")
    finally:
        conn.close()
    store.close()


def test_empty_store_upgrade_still_works(tmp_path):
    store = open_store(tmp_path / "state")
    conn = store.connect(read_only=True)
    versions = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
    conn.close()
    assert versions == [(1,), (2,), (3,), (4,)]
    store.close()


def test_ordinary_upgrade_without_transitions(tmp_path):
    """The realistic M4.2→M4.3 path: audit history exists, no permit rows."""
    original = dbmod.MIGRATIONS
    dbmod.MIGRATIONS = (MigrationSpec(1, "0001_initial.sql"),)
    try:
        store = open_store(tmp_path / "state")
        store.close()
    finally:
        dbmod.MIGRATIONS = original
    store = open_store(tmp_path / "state")
    conn = store.connect(read_only=True)
    versions = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
    conn.close()
    assert versions == [(1,), (2,), (3,), (4,)]
    store.close()


def test_failed_rebuild_migration_rolls_back(tmp_path, monkeypatch):
    """A migration failure mid-batch leaves the store exactly as it was."""
    store = open_store(tmp_path / "state")
    store.close()
    original = dbmod.MIGRATIONS
    original_script = dbmod._migration_script

    def fake_script(name: str) -> bytes:
        if name == "0005_broken.sql":
            return b"CREATE TABLE t1 (x); INVALID SQL HERE;"
        return original_script(name)

    def fake_hash(name: str) -> str:
        import hashlib

        return hashlib.sha256(fake_script(name)).hexdigest()

    monkeypatch.setattr(dbmod, "MIGRATIONS", original + (MigrationSpec(5, "0005_broken.sql"),))
    monkeypatch.setattr(dbmod, "_migration_script", fake_script)
    monkeypatch.setattr(dbmod, "_script_hash", fake_hash)
    with pytest.raises(StoreError) as caught:
        open_store(tmp_path / "state")
    assert caught.value.code == "store_schema_mismatch"
    # Rollback complete: no version-4 row, no t1 table, store still opens cleanly.
    conn = sqlite3.connect(tmp_path / "state" / "miku.sqlite3")
    versions = conn.execute("SELECT version FROM schema_migrations").fetchall()
    tables = conn.execute("SELECT name FROM sqlite_schema WHERE name = 't1'").fetchall()
    conn.close()
    assert sorted(v[0] for v in versions) == [1, 2, 3, 4]
    assert tables == []
    monkeypatch.undo()
    store = open_store(tmp_path / "state")
    store.close()


def test_previously_applied_migration_hash_immutable(tmp_path):
    """A tampered already-applied script is detected by hash, never silently rerun."""
    store = open_store(tmp_path / "state")
    conn = store.connect(read_only=True)
    recorded = conn.execute(
        "SELECT script_sha256 FROM schema_migrations WHERE version = 2"
    ).fetchone()[0]
    conn.close()
    store.close()
    assert len(str(recorded)) == 64
    # Corrupt the recorded hash: startup must fail closed, not reapply.
    conn = sqlite3.connect(tmp_path / "state" / "miku.sqlite3")
    conn.execute("UPDATE schema_migrations SET script_sha256 = ? WHERE version = 2", ("0" * 64,))
    conn.commit()
    conn.close()
    with pytest.raises(StoreError):
        open_store(tmp_path / "state")


def test_fk_violation_inside_rebuild_batch_is_caught_before_commit(tmp_path, monkeypatch):
    """If a rebuild migration produced FK violations, the batch must roll back
    with the migration_fk_violation diagnostic detail."""
    store = open_store(tmp_path / "state")
    store.close()
    original = dbmod.MIGRATIONS
    original_script = dbmod._migration_script

    # A hostile rebuild migration that corrupts a reference then finishes:
    # foreign_key_check inside the transaction must catch it.
    evil = (
        b"CREATE TABLE audit_events_new (seq INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE,\n"
        b" at INTEGER NOT NULL, boot_id TEXT NOT NULL, event_type TEXT NOT NULL,\n"
        b" actor_kind TEXT NOT NULL, actor_id TEXT, approval_id TEXT, permit_id TEXT,\n"
        b" request_id TEXT, payload_mj1 BLOB NOT NULL, prev_hash TEXT NOT NULL,\n"
        b" event_hash TEXT NOT NULL);\n"
        b"INSERT INTO permit_transitions (permit_id, from_state, to_state, at, actor_kind,\n"
        b" actor_id, reason, audit_seq) VALUES ('nonexistent', NULL, 'ISSUED', 1, 'system',\n"
        b" NULL, NULL, 99999);\n"
    )

    def fake_script(name: str) -> bytes:
        if name == "0005_evil.sql":
            return evil
        return original_script(name)

    def fake_hash(name: str) -> str:
        import hashlib

        return hashlib.sha256(fake_script(name)).hexdigest()

    monkeypatch.setattr(
        dbmod,
        "MIGRATIONS",
        original + (MigrationSpec(5, "0005_evil.sql", fk_disabled_rebuild=True),),
    )
    monkeypatch.setattr(dbmod, "_migration_script", fake_script)
    monkeypatch.setattr(dbmod, "_script_hash", fake_hash)
    with pytest.raises(StoreError) as caught:
        open_store(tmp_path / "state")
    assert caught.value.detail == "migration_fk_violation"
    conn = sqlite3.connect(tmp_path / "state" / "miku.sqlite3")
    versions = conn.execute("SELECT version FROM schema_migrations").fetchall()
    orphans = conn.execute("SELECT count(*) FROM permit_transitions").fetchone()[0]
    conn.close()
    assert sorted(v[0] for v in versions) == [1, 2, 3, 4]
    assert orphans == 0
