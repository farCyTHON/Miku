"""M4.5 IF-1: the strengthened attempts_cleanup_id_unfinished_only trigger.

Migration 0003's version of the trigger evaluated only OLD.phase, so one SQL
statement could combine the terminal phase transition with the first
cleanup-identity assignment and leave a DONE row carrying a cleanup identity.
Migration 0004 drops and recreates the trigger so the invariant is enforced on
both sides of the statement: a cleanup identity may be established only while
the row is unfinished (RESERVED or COMMIT_ISSUED) before AND after the UPDATE.

These tests use direct SQL against real on-disk SQLite stores — never mocked
repository calls — because the property under test is schema-level enforcement
beneath every repository write path.
"""

import sqlite3
import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("recovery requires the Windows handle backend", allow_module_level=True)

import miku.storage.database as dbmod
from miku.storage.database import open_store
from tests.permit_support import permit_case
from tests.security.test_recovery import commit_issued_with_staging, reserve_approved_write


def raw_sql(base: Path, sql: str, *args) -> str:
    """Execute one direct SQL statement against the durable store; commit it."""
    conn = sqlite3.connect(base / "state" / dbmod.DATABASE_NAME)
    try:
        conn.execute(sql, args)
        conn.commit()
        return "executed"
    finally:
        conn.close()


def attempt_row(base: Path, attempt_id: str):
    conn = sqlite3.connect(base / "state" / dbmod.DATABASE_NAME)
    try:
        return conn.execute(
            "SELECT phase, staging_file_id, cleanup_staging_file_id, outcome"
            " FROM execution_attempts WHERE attempt_id = ?",
            (attempt_id,),
        ).fetchone()
    finally:
        conn.close()


def assert_blocked(base: Path, sql: str, *args) -> str:
    with pytest.raises(sqlite3.IntegrityError) as caught:
        raw_sql(base, sql, *args)
    return str(caught.value)


def trigger_body(base: Path) -> str:
    conn = sqlite3.connect(base / "state" / dbmod.DATABASE_NAME)
    try:
        row = conn.execute(
            "SELECT sql FROM sqlite_schema WHERE type = 'trigger'"
            " AND name = 'attempts_cleanup_id_unfinished_only'"
        ).fetchone()
        assert row is not None, "the trigger must exist"
        return str(row[0])
    finally:
        conn.close()


@pytest.fixture()
def reserved_attempt(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        yield tmp_path, case, interrupted
    finally:
        case.close()


@pytest.fixture()
def commit_issued_attempt(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        handle, identity = commit_issued_with_staging(case, interrupted)
        handle.close()
        yield tmp_path, case, interrupted, identity
    finally:
        case.close()


# ==============================================================================
# Prohibited combined statements — the exact IF-1 gap
# ==============================================================================


def test_reserved_to_done_combined_with_first_cleanup_identity_is_rejected(reserved_attempt):
    base, _case, interrupted = reserved_attempt
    attempt_id = interrupted.reservation.attempt_id
    assert attempt_row(base, attempt_id)[:3] == ("RESERVED", None, None)

    error = assert_blocked(
        base,
        "UPDATE execution_attempts SET phase = 'DONE', outcome = 'FAILED',"
        " outcome_source = 'recovery', cleanup_staging_file_id = 'aa:1', updated_at = 2"
        " WHERE attempt_id = ?",
        attempt_id,
    )

    assert "illegal_attempt_transition" in error
    assert attempt_row(base, attempt_id)[:3] == ("RESERVED", None, None)


def test_commit_issued_to_done_combined_with_first_cleanup_identity_is_rejected(
    commit_issued_attempt,
):
    base, _case, interrupted, identity = commit_issued_attempt
    attempt_id = interrupted.reservation.attempt_id
    # Use the identity that satisfies the matches-commit-gate trigger, so the
    # ONLY possible blocker is the strengthened unfinished-only trigger.
    conn = sqlite3.connect(base / "state" / dbmod.DATABASE_NAME)
    staging_id = conn.execute(
        "SELECT staging_file_id FROM execution_attempts WHERE attempt_id = ?", (attempt_id,)
    ).fetchone()[0]
    conn.close()

    error = assert_blocked(
        base,
        "UPDATE execution_attempts SET phase = 'DONE', outcome = 'FAILED',"
        " outcome_source = 'recovery', cleanup_staging_file_id = ?, updated_at = 2"
        " WHERE attempt_id = ?",
        staging_id,
        attempt_id,
    )

    assert "illegal_attempt_transition" in error
    row = attempt_row(base, attempt_id)
    assert row[0] == "COMMIT_ISSUED" and row[2] is None


# ==============================================================================
# Legitimate assignments and transitions remain accepted
# ==============================================================================


def test_reserved_identity_assignment_with_unchanged_phase_is_accepted(reserved_attempt):
    base, _case, interrupted = reserved_attempt
    attempt_id = interrupted.reservation.attempt_id

    raw_sql(
        base,
        "UPDATE execution_attempts SET cleanup_staging_file_id = 'aa:5', updated_at = 2"
        " WHERE attempt_id = ?",
        attempt_id,
    )

    row = attempt_row(base, attempt_id)
    assert row[0] == "RESERVED" and row[2] == "aa:5"


def test_commit_issued_identity_assignment_with_unchanged_phase_is_accepted(
    commit_issued_attempt,
):
    base, _case, interrupted, identity = commit_issued_attempt
    attempt_id = interrupted.reservation.attempt_id
    conn = sqlite3.connect(base / "state" / dbmod.DATABASE_NAME)
    staging_id = conn.execute(
        "SELECT staging_file_id FROM execution_attempts WHERE attempt_id = ?", (attempt_id,)
    ).fetchone()[0]
    conn.close()

    raw_sql(
        base,
        "UPDATE execution_attempts SET cleanup_staging_file_id = ?, updated_at = 2"
        " WHERE attempt_id = ?",
        staging_id,
        attempt_id,
    )

    row = attempt_row(base, attempt_id)
    assert row[0] == "COMMIT_ISSUED" and row[2] == staging_id


def test_normal_terminal_transition_without_identity_assignment_is_accepted(reserved_attempt):
    base, _case, interrupted = reserved_attempt
    attempt_id = interrupted.reservation.attempt_id

    raw_sql(
        base,
        "UPDATE execution_attempts SET phase = 'DONE', outcome = 'FAILED',"
        " outcome_source = 'recovery', error_code = 'recovery_no_rename', updated_at = 2"
        " WHERE attempt_id = ?",
        attempt_id,
    )

    row = attempt_row(base, attempt_id)
    assert row[0] == "DONE" and row[2] is None and row[3] == "FAILED"


# ==============================================================================
# Pre-existing invariants are not weakened
# ==============================================================================


@pytest.fixture()
def established_cleanup(reserved_attempt):
    base, case, interrupted = reserved_attempt
    attempt_id = interrupted.reservation.attempt_id
    raw_sql(
        base,
        "UPDATE execution_attempts SET cleanup_staging_file_id = 'aa:5', updated_at = 2"
        " WHERE attempt_id = ?",
        attempt_id,
    )
    return base, case, attempt_id


def test_cleanup_identity_reset_to_null_is_rejected(established_cleanup):
    base, _case, attempt_id = established_cleanup
    error = assert_blocked(
        base,
        "UPDATE execution_attempts SET cleanup_staging_file_id = NULL WHERE attempt_id = ?",
        attempt_id,
    )
    assert "immutable_attempt_field" in error
    assert attempt_row(base, attempt_id)[2] == "aa:5"


def test_cleanup_identity_replacement_is_rejected(established_cleanup):
    base, _case, attempt_id = established_cleanup
    error = assert_blocked(
        base,
        "UPDATE execution_attempts SET cleanup_staging_file_id = 'aa:9' WHERE attempt_id = ?",
        attempt_id,
    )
    assert "immutable_attempt_field" in error
    assert attempt_row(base, attempt_id)[2] == "aa:5"


def test_conflicting_commit_gate_and_cleanup_identities_are_rejected(established_cleanup):
    base, _case, attempt_id = established_cleanup
    error = assert_blocked(
        base,
        "UPDATE execution_attempts SET staging_file_id = 'aa:7' WHERE attempt_id = ?",
        attempt_id,
    )
    assert "attempt_identity_conflict" in error
    assert attempt_row(base, attempt_id)[1] is None


def test_assignment_on_already_finished_attempt_is_rejected(reserved_attempt):
    base, _case, interrupted = reserved_attempt
    attempt_id = interrupted.reservation.attempt_id
    raw_sql(
        base,
        "UPDATE execution_attempts SET phase = 'DONE', outcome = 'FAILED',"
        " outcome_source = 'recovery', updated_at = 2 WHERE attempt_id = ?",
        attempt_id,
    )

    error = assert_blocked(
        base,
        "UPDATE execution_attempts SET cleanup_staging_file_id = 'aa:1' WHERE attempt_id = ?",
        attempt_id,
    )

    assert "illegal_attempt_transition" in error
    assert attempt_row(base, attempt_id)[2] is None


# ==============================================================================
# Transactional behavior and durability across reopen
# ==============================================================================


def test_transaction_rollback_preserves_both_identities_and_phase(commit_issued_attempt):
    base, _case, interrupted, identity = commit_issued_attempt
    attempt_id = interrupted.reservation.attempt_id
    conn0 = sqlite3.connect(base / "state" / dbmod.DATABASE_NAME)
    staging_id = conn0.execute(
        "SELECT staging_file_id FROM execution_attempts WHERE attempt_id = ?", (attempt_id,)
    ).fetchone()[0]
    conn0.close()
    raw_sql(
        base,
        "UPDATE execution_attempts SET cleanup_staging_file_id = ?, updated_at = 2"
        " WHERE attempt_id = ?",
        staging_id,
        attempt_id,
    )
    before = attempt_row(base, attempt_id)

    # A rolled-back transaction must leave every recorded value exactly as committed.
    conn = sqlite3.connect(base / "state" / dbmod.DATABASE_NAME)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE execution_attempts SET updated_at = 999 WHERE attempt_id = ?", (attempt_id,)
        )
        conn.execute("ROLLBACK")
    finally:
        conn.close()

    row = attempt_row(base, attempt_id)
    assert row == before
    assert row[0] == "COMMIT_ISSUED"
    assert row[1] == staging_id and row[2] == staging_id


def test_trigger_enforcement_survives_store_reopen_and_schema_verification(reserved_attempt):
    base, case, interrupted = reserved_attempt
    attempt_id = interrupted.reservation.attempt_id
    case.close()

    # Reopening runs the full startup verification, including REQUIRED_TRIGGERS.
    store = open_store(base / "state")
    store.close()

    body = trigger_body(base)
    assert "OLD.phase NOT IN" in body
    assert "NEW.phase NOT IN" in body

    error = assert_blocked(
        base,
        "UPDATE execution_attempts SET phase = 'DONE', outcome = 'FAILED',"
        " outcome_source = 'recovery', cleanup_staging_file_id = 'aa:1', updated_at = 2"
        " WHERE attempt_id = ?",
        attempt_id,
    )
    assert "illegal_attempt_transition" in error
    assert attempt_row(base, attempt_id)[:3] == ("RESERVED", None, None)


def test_strengthened_trigger_definition_is_the_enforced_schema_object(reserved_attempt):
    """Startup schema verification proves the trigger's presence; the stored
    definition must be the strengthened one guarding both sides of the statement."""
    base, case, interrupted = reserved_attempt
    body = trigger_body(base)
    normalized = " ".join(body.split())
    assert "OLD.phase NOT IN ('RESERVED', 'COMMIT_ISSUED')" in normalized
    assert "NEW.phase NOT IN ('RESERVED', 'COMMIT_ISSUED')" in normalized
    assert "illegal_attempt_transition" in normalized


# ==============================================================================
# Migration 0004 upgrade of an already-migrated v3 store
# ==============================================================================


def test_v3_store_upgrades_convergently_preserving_audit_chain(tmp_path, monkeypatch):
    """A database that already applied migration 0003 must apply only 0004 on the
    next open and converge to the identical strengthened trigger, with the audit
    chain's count and head hash exactly preserved (RA-1 invariant)."""
    import miku.storage.database as dbmod_inner
    from miku.storage.database import MigrationSpec

    state = tmp_path / "state"
    monkeypatch.setattr(
        dbmod_inner,
        "MIGRATIONS",
        (
            MigrationSpec(1, "0001_initial.sql"),
            MigrationSpec(2, "0002_control_read_events.sql", fk_disabled_rebuild=True),
            MigrationSpec(3, "0003_cleanup_staging_identity.sql"),
        ),
    )
    store = open_store(state)
    conn = store.connect(read_only=True)
    try:
        head_before = store.verify_chain_read_only()
        events_before = conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()
        weak_body = conn.execute(
            "SELECT sql FROM sqlite_schema WHERE name = 'attempts_cleanup_id_unfinished_only'"
        ).fetchone()[0]
    finally:
        conn.close()
    store.close()
    monkeypatch.undo()
    assert "NEW.phase NOT IN" not in str(weak_body)  # genuinely the pre-0004 trigger

    store = open_store(state)
    conn = store.connect(read_only=True)
    try:
        versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations")]
        events_after = conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()
    finally:
        conn.close()
    head_after = store.verify_chain_read_only()
    store.close()

    assert versions == [1, 2, 3, 4]
    assert events_after == events_before  # migration 0004 touches no table or row
    assert head_after.events == head_before.events
    assert head_after.head_hash == head_before.head_hash

    body = trigger_body(tmp_path)
    assert "NEW.phase NOT IN" in body  # converged to the strengthened definition
