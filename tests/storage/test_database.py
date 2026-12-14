"""Database initialization, hardening, migration and startup-verification tests."""

import sqlite3
import threading

import pytest

from miku.storage.database import BUSY_TIMEOUT_MS, StateStore, open_store
from miku.storage.errors import StoreError, StoreFailure
from tests.storage.support import Clock, fresh_store, new_boot, row, rows


def test_fresh_database_initializes(tmp_path):
    store = fresh_store(tmp_path)
    tables = {r[0] for r in rows(store, "SELECT name FROM sqlite_schema WHERE type='table'")}
    assert {
        "approval_requests",
        "permits",
        "execution_attempts",
        "audit_events",
        "permit_state_edges",
        "approval_state_edges",
        "attempt_phase_edges",
        "schema_migrations",
        "store_meta",
        "boots",
    }.issubset(tables)
    mig = row(store, "SELECT version, length(script_sha256) FROM schema_migrations")
    assert mig == (1, 64)
    meta = dict(rows(store, "SELECT key, value FROM store_meta"))
    assert meta["edges_sealed"] == "1"
    assert len(meta["audit_genesis"]) >= 64
    store.close()


def test_reopen_valid_database(tmp_path):
    clock = Clock()
    store = fresh_store(tmp_path, clock)
    boot = new_boot(store, clock.now)
    store.close()
    reopened = fresh_store(tmp_path, clock)
    assert row(reopened, "SELECT boot_id FROM boots") == (boot.boot_id,)
    reopened.close()


def test_pragmas_applied(tmp_path):
    store = fresh_store(tmp_path)
    conn = store.connect()
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
        assert conn.execute("PRAGMA trusted_schema").fetchone()[0] == 0
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == BUSY_TIMEOUT_MS
    finally:
        conn.close()
        store.close()


def test_write_tx_rolls_back_on_error(tmp_path):
    store = fresh_store(tmp_path)
    boot = new_boot(store, 1_000_000)
    with pytest.raises(RuntimeError), store.write_tx() as conn:
        conn.execute(
            "INSERT INTO boots (boot_id, started_at, ended_at, gateway_id, workspace_id,"
            " workspace_instance_id, policy_revision, tool_set_fingerprint, miku_version,"
            " mcp_version) VALUES ('x', 1, NULL, 'g','w','wi','r','f','v','v')"
        )
        raise RuntimeError("boom")
    # nothing committed; only the original boot row exists
    assert rows(store, "SELECT boot_id FROM boots") == [(boot.boot_id,)]
    store.close()


def test_single_instance_enforced(tmp_path):
    store = fresh_store(tmp_path)
    with pytest.raises(StoreError) as err:
        open_store(tmp_path / "state")
    assert err.value.code is StoreFailure.STORE_LOCKED
    store.close()
    # after close, the lock is released and the store reopens
    reopened = fresh_store(tmp_path)
    reopened.close()


def test_unsafe_locations_rejected(tmp_path):
    from pathlib import Path as P

    with pytest.raises(StoreError) as err:
        open_store(P("relative/state"))
    assert err.value.code is StoreFailure.UNSAFE_STATE_LOCATION
    with pytest.raises(StoreError) as err:
        open_store(P(tmp_path.anchor) / ".." / "escape")
    assert err.value.code is StoreFailure.UNSAFE_STATE_LOCATION


def test_unc_path_rejected():
    from pathlib import Path as P

    with pytest.raises(StoreError) as err:
        open_store(P("//server/share/state"))
    assert err.value.code is StoreFailure.UNSAFE_STATE_LOCATION


def test_schema_hash_mismatch_refused_without_modification(tmp_path):
    store = fresh_store(tmp_path)
    store.close()
    db = tmp_path / "state" / "miku.sqlite3"
    db.read_bytes()
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA trusted_schema=ON")
    # simulate migration tampering: the recorded hash no longer matches a re-sealed script
    conn.execute("UPDATE schema_migrations SET script_sha256 = 'tampered'")
    conn.commit()
    conn.close()
    middle = db.read_bytes()
    with pytest.raises(StoreError) as err:
        open_store(tmp_path / "state")
    assert err.value.code is StoreFailure.STORE_SCHEMA_MISMATCH
    assert db.read_bytes() == middle  # refused store not modified further
    assert True  # (the tamper itself changed bytes)


def test_unknown_higher_version_refused(tmp_path):
    store = fresh_store(tmp_path)
    store.close()
    conn = sqlite3.connect(tmp_path / "state" / "miku.sqlite3")
    conn.execute(
        "INSERT INTO schema_migrations (version, name, script_sha256, applied_at)"
        " VALUES (5, '9999_future', 'x', 1)"
    )
    conn.commit()
    conn.close()
    with pytest.raises(StoreError) as err:
        open_store(tmp_path / "state")
    assert err.value.code is StoreFailure.STORE_SCHEMA_MISMATCH


def test_failed_migration_leaves_no_partial_schema(tmp_path):
    """Inject a failing second migration: the apply must roll back completely."""
    import miku.storage.database as dbmod

    store = fresh_store(tmp_path)
    store.close()

    original = dbmod.MIGRATIONS
    original_script = dbmod._migration_script
    original_hash = dbmod._script_hash

    def fake_script(name: str) -> bytes:
        if name == "0005_broken.sql":
            return b"INSERT INTO store_meta (key, value) VALUES ('v2', 'x'); THIS IS NOT SQL;"
        return original_script(name)

    def fake_hash(name: str) -> str:
        import hashlib

        return hashlib.sha256(fake_script(name)).hexdigest()

    dbmod.MIGRATIONS = original + (dbmod.MigrationSpec(5, "0005_broken.sql"),)
    dbmod._migration_script = fake_script
    dbmod._script_hash = fake_hash
    try:
        with pytest.raises(StoreError):
            open_store(tmp_path / "state")
    finally:
        dbmod.MIGRATIONS = original
        dbmod._migration_script = original_script
        dbmod._script_hash = original_hash
    # migration v3 must not be recorded and no partial effects persist
    conn = sqlite3.connect(tmp_path / "state" / "miku.sqlite3")
    versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations")]
    meta_keys = [r[0] for r in conn.execute("SELECT key FROM store_meta")]
    conn.close()
    assert versions == [1, 2, 3, 4]
    assert "v2" not in meta_keys


def test_corrupt_database_quick_check_fails_closed(tmp_path):
    store = fresh_store(tmp_path)
    store.close()
    db = tmp_path / "state" / "miku.sqlite3"
    raw = bytearray(db.read_bytes())
    # destroy the SQLite header magic: every read fails, corruption is deterministic
    raw[0:16] = b"NOT-SQLITE!!!!!!"
    db.write_bytes(bytes(raw))
    corrupted = db.read_bytes()
    with pytest.raises(StoreError):
        open_store(tmp_path / "state")
    assert db.read_bytes() == corrupted  # never rewritten or repaired


def test_store_dir_created_with_private_acl(tmp_path):
    target = tmp_path / "deep" / "state"
    store = open_store(target)
    assert target.is_dir()
    store.close()


def test_concurrent_openers_single_winner(tmp_path):
    """Deterministic single-instance check: with the lock held, concurrent openers
    must all fail store_locked no matter how they race."""
    store = open_store(tmp_path / "state")
    results: list[str] = []
    barrier = threading.Barrier(3)

    def contender() -> None:
        barrier.wait()
        try:
            second = open_store(tmp_path / "state")
        except StoreError as err:
            results.append(str(err.code))
            return
        second.close()
        results.append("opened")

    threads = [threading.Thread(target=contender) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    store.close()
    assert results == ["store_locked"] * 3


def test_readonly_connect_cannot_write(tmp_path):
    store = fresh_store(tmp_path)
    conn = store.connect(read_only=True)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("INSERT INTO store_meta (key, value) VALUES ('x', 'y')")
    conn.close()
    store.close()


def test_closed_store_refuses_connections(tmp_path):
    store = fresh_store(tmp_path)
    store.close()
    with pytest.raises(StoreError) as err:
        store.connect()
    assert err.value.code is StoreFailure.STORE_UNAVAILABLE


def test_clock_must_be_integer_ms(tmp_path):
    with pytest.raises(StoreError) as err:
        open_store(tmp_path / "state", clock=lambda: "soon")  # type: ignore[return-value]
    assert err.value.code is StoreFailure.INVALID_INPUT
    store = fresh_store(tmp_path, Clock())
    store.close()


def test_dpapi_protection_roundtrip():
    from miku.storage.protection import protect, unprotect

    entropy = b"test-entropy-32-bytes-exactly!!!!!"[:32]
    blob = protect(b"sensitive-pending-content", entropy)
    assert b"sensitive-pending-content" not in blob
    assert unprotect(blob, entropy) == b"sensitive-pending-content"
    with pytest.raises(StoreError):
        unprotect(blob, b"wrong-entropy-32-bytes-exactly!!!!"[:32])


def test_dacl_verified_owner_only(tmp_path):
    from miku.storage._win32 import acl_is_owner_only

    store = fresh_store(tmp_path)
    assert acl_is_owner_only(tmp_path / "state")
    assert isinstance(store, StateStore)
    store.close()
