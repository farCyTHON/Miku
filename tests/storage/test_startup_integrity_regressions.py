"""Independent-audit regression tests: startup integrity ordering.

Converts three independently reproduced scenarios into permanent tests:

C. Transient checkpoint-finalization failure: the first startup refuses with
   the checkpoint intact; a later startup re-verifies the full chain and
   finalizes only after that fresh proof — never by assumption.

D. Zero-row conditional checkpoint deletion: a missing or changed checkpoint
   row is never treated as a successful deletion — the rowcount-!=-1 guard
   raises the identity-changed sentinel.

E. Pre-migration foreign-key corruption (F-01): foreign-key integrity is
   verified read-only BEFORE any migration transaction, so a corrupt legacy
   store is refused without migrations 3/4 ever applying, without a checkpoint
   being created, and without any Miku write committing.

All tests use real on-disk SQLite stores; corruption is introduced by direct
out-of-band SQL, exactly as an external actor or legacy damage would produce it.
"""

from __future__ import annotations

import sqlite3
import sys
import uuid
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("storage startup integrity tests use the Windows backend", allow_module_level=True)

import miku.storage.database as dbmod
from miku.audit import chain as audit_chain
from miku.audit.chain import ActorKind, AuditEventType, EmptyPayload, append_event
from miku.storage.database import AUDIT_CHECKPOINT_KEY, MigrationSpec, open_store
from miku.storage.errors import StoreErrorDetail, StoreFailure
from tests.storage.test_post_migration_chain import (
    applied_versions,
    audit_rows,
    checkpoint,
    db,
    identity_text,
    make_v1_store,
    refused,
)

V1_V2 = (
    MigrationSpec(1, "0001_initial.sql"),
    MigrationSpec(2, "0002_control_read_events.sql"),
)


def make_v2_store(state: Path, events: int = 3) -> None:
    """A store at schema version 2 holding a real, valid audit chain."""
    original = dbmod.MIGRATIONS
    dbmod.MIGRATIONS = V1_V2
    try:
        store = open_store(state)
        try:
            for _ in range(events):
                with store.write_tx() as conn:
                    append_event(
                        conn,
                        at=store.now_ms(),
                        boot_id=str(uuid.uuid4()),
                        event_type=AuditEventType.BOOT_STOPPED,
                        actor_kind=ActorKind.SYSTEM,
                        payload=EmptyPayload(),
                    )
        finally:
            store.close()
    finally:
        dbmod.MIGRATIONS = original


# ==================================================================================
# C — transient checkpoint-finalization failure
# ==================================================================================


def test_transient_finalization_failure_retries_only_with_fresh_proof(tmp_path, monkeypatch):
    state = tmp_path / "state"
    make_v1_store(state)
    before = audit_rows(state)

    original_clear = dbmod._clear_audit_checkpoint
    injected = {"done": False}

    def failing_once(db_path, identity):
        if not injected["done"]:
            injected["done"] = True
            raise sqlite3.Error("injected transient I/O failure")
        return original_clear(db_path, identity)

    monkeypatch.setattr(dbmod, "_clear_audit_checkpoint", failing_once)

    # First start: migrations commit, finalization fails transiently — refused,
    # and the durable checkpoint is intact and unmodified.
    error = refused(state)
    assert error.code is StoreFailure.STORE_UNAVAILABLE
    assert checkpoint(state) == identity_text(before)
    assert audit_rows(state) == before

    # Second start without the transient failure: the full chain is verified
    # again before finalization — count the verification to prove it ran.
    verifications = {"n": 0}
    original_verify = audit_chain.verify_chain

    def counting_verify(conn):
        verifications["n"] += 1
        return original_verify(conn)

    monkeypatch.setattr(audit_chain, "verify_chain", counting_verify)
    open_store(state).close()

    assert verifications["n"] >= 1  # fresh full verification preceded finalization
    assert checkpoint(state) is None  # finalization now succeeds
    assert audit_rows(state) == before  # chain identity byte-identical throughout


# ==================================================================================
# D — zero-row conditional checkpoint deletion is never a silent success
# ==================================================================================


def test_conditional_checkpoint_deletion_missing_row_raises(tmp_path):
    state = tmp_path / "state"
    open_store(state).close()
    db_path = state / dbmod.DATABASE_NAME
    identity = (1, "sha256:" + "ab" * 32)

    # No checkpoint row exists at all: the conditional delete affects zero rows
    # and must raise rather than report success.
    with pytest.raises(dbmod._AuditIdentityChanged):
        dbmod._clear_audit_checkpoint(db_path, identity)


def test_conditional_checkpoint_deletion_changed_value_raises(tmp_path):
    state = tmp_path / "state"
    open_store(state).close()
    db_path = state / dbmod.DATABASE_NAME
    identity = (1, "sha256:" + "ab" * 32)

    conn = db(state)
    conn.execute(
        "INSERT INTO store_meta (key, value) VALUES (?, ?)",
        (AUDIT_CHECKPOINT_KEY, "2:sha256:" + "cd" * 32),  # different value
    )
    conn.commit()
    conn.close()

    # The checkpoint exists but its value differs: the conditional delete again
    # affects zero rows and must raise — a changed checkpoint is never cleared.
    with pytest.raises(dbmod._AuditIdentityChanged):
        dbmod._clear_audit_checkpoint(db_path, identity)
    # The mismatched checkpoint row survives untouched.
    assert checkpoint(state) == "2:sha256:" + "cd" * 32


def test_conditional_checkpoint_deletion_exact_value_succeeds(tmp_path):
    state = tmp_path / "state"
    open_store(state).close()
    db_path = state / dbmod.DATABASE_NAME
    identity = (1, "sha256:" + "ab" * 32)

    conn = db(state)
    conn.execute(
        "INSERT INTO store_meta (key, value) VALUES (?, ?)",
        (AUDIT_CHECKPOINT_KEY, f"{identity[0]}:{identity[1]}"),
    )
    conn.commit()
    conn.close()

    # Control case: exactly the expected row is removed — the guard is precise,
    # not simply always-failing.
    dbmod._clear_audit_checkpoint(db_path, identity)
    assert checkpoint(state) is None


# ==================================================================================
# E — pre-migration foreign-key corruption refuses before any migration (F-01)
# ==================================================================================


def test_pre_migration_foreign_key_violation_refuses_before_migrations(tmp_path):
    """Corruption procedure: a schema-version-2 store is built through the
    genuine startup path; then, using a raw sqlite3 connection (foreign-key
    enforcement is off by default outside Miku's connections), a
    ``tool_fingerprints`` row referencing a nonexistent boot is inserted —
    precisely the referential corruption a legacy or externally modified store
    could carry. This is realistic legacy damage, not a mocked violation.
    """
    state = tmp_path / "state"
    make_v2_store(state)
    before = audit_rows(state)
    assert applied_versions(state) == [1, 2]

    conn = db(state)  # raw connection: PRAGMA foreign_keys defaults OFF
    conn.execute(
        "INSERT INTO tool_fingerprints (boot_id, tool, fingerprint) VALUES (?, ?, ?)",
        (str(uuid.uuid4()), "write_file", "sha256:" + "0" * 64),
    )
    conn.commit()
    conn.close()

    # Startup must refuse with the established error — before any migration.
    error = refused(state)
    assert error.code is StoreFailure.STATE_INVARIANT_VIOLATED
    assert error.detail is StoreErrorDetail.SCHEMA_FK_VIOLATION

    # Proof that migrations did not execute: versions unchanged at [1, 2].
    assert applied_versions(state) == [1, 2]
    # No migration checkpoint was created.
    assert checkpoint(state) is None
    # No Miku write committed: the audit chain is byte-identical and the
    # corrupting row itself is untouched — the rejected startup modified nothing.
    assert audit_rows(state) == before
    conn = db(state)
    leftover = conn.execute("SELECT COUNT(*) FROM tool_fingerprints").fetchone()[0]
    conn.close()
    assert leftover == 1


def test_foreign_key_clean_legacy_store_still_upgrades(tmp_path):
    """Control: the same version-2 store without corruption must still upgrade
    through migrations 3 and 4 — the pre-write check refuses only genuine
    violations, never healthy stores."""
    state = tmp_path / "state"
    make_v2_store(state)

    store = open_store(state)
    store.close()

    assert applied_versions(state) == [1, 2, 3, 4]
