"""M4.5 RA-2 and RA-3: separate cleanup identity and remaining adversarial paths.

RA-2: ``staging_file_id`` is exclusively the commit-gate identity (spec P5).
The recovery deletion intent binds the identity of the exact staging object it
verified to ``cleanup_staging_file_id`` (migration 0003). These tests prove the
two identities never alias, are write-once, agree whenever both exist, and that
existing stores migrate without changing any recorded identity or state.

RA-3: workspace unavailability, directory and junction substitution, a real
process crash inside the intent transaction, and ``staging_cleanup_failed``
reached on a later startup. All use real on-disk SQLite stores and real NTFS
workspaces; real crashes terminate a child process with ``os._exit``.
"""

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("recovery requires the Windows handle backend", allow_module_level=True)

import miku.storage.database as dbmod
from miku.authorization.recovery import RecoveryError, RecoveryFailure, recover_interrupted_boot
from miku.storage import repositories
from miku.storage.database import MigrationSpec
from miku.storage.errors import StoreError, StoreFailure
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import file_identity_text
from tests.permit_support import permit_case
from tests.security.test_recovery import (
    attempt_state,
    commit_issued_with_staging,
    permit_state,
    reserve_approved_write,
    restart_composition,
)
from tests.security.test_recovery_deletion_intent import (
    CRASH_EXIT,
    FAILED_ROW,
    Restarted,
    annotations,
    events,
    recorded_identities,
    redeeming_transitions,
    repo_root,
    run_child,
)

INTENT = "staging_deletion_intended"
UNRESOLVED = "staging_deletion_unresolved"
CLEANUP_FAILED = "staging_cleanup_failed"
V3_TRIGGERS = frozenset(
    {
        "attempts_cleanup_id_initial",
        "attempts_cleanup_id_write_once",
        "attempts_cleanup_id_unfinished_only",
        "attempts_cleanup_id_matches_commit_gate",
    }
)


def assert_chain(store) -> None:
    assert store.verify_chain_read_only().events == len(events(store))


def on_disk_identity(restarted: Restarted, name: str) -> str:
    entry = restarted.workspace.inspect_recovery_file("", name)
    assert entry is not None
    return file_identity_text(entry.identity)


def raw_sql(base: Path, sql: str, *args) -> None:
    """Direct SQL against the durable store, bypassing every repository API."""
    conn = sqlite3.connect(base / "state" / dbmod.DATABASE_NAME)
    try:
        conn.execute(sql, args)
        conn.commit()
    finally:
        conn.close()


def assert_trigger_blocks(base: Path, sql: str, *args) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        raw_sql(base, sql, *args)


# ==================================================================================
# RA-2 — commit-gate identity and cleanup identity are distinct
# ==================================================================================


def test_reserved_intent_records_cleanup_identity_without_commit_gate_identity(tmp_path):
    base, meta = run_child(tmp_path, "after_intent_before_delete", "reserved")
    restarted = Restarted(base)
    try:
        commit_gate_id, cleanup_id = recorded_identities(restarted.store, meta["attempt_id"])
        assert commit_gate_id is None  # the commit gate never ran
        assert cleanup_id == on_disk_identity(restarted, meta["staging_name"])
        row = attempt_state(restarted.store, meta["attempt_id"])
        assert row[0] == "RESERVED"  # recording cleanup identity issues no commit
    finally:
        restarted.close()


def test_commit_issued_intent_keeps_original_commit_gate_identity(tmp_path):
    base, meta = run_child(tmp_path, "after_intent_before_delete", "commit_issued")
    restarted = Restarted(base)
    try:
        commit_gate_id, cleanup_id = recorded_identities(restarted.store, meta["attempt_id"])
        assert commit_gate_id == on_disk_identity(restarted, meta["staging_name"])
        assert cleanup_id == commit_gate_id
    finally:
        restarted.close()


def test_commit_issued_cleanup_identity_must_match_commit_gate(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        handle, identity = commit_issued_with_staging(case, interrupted)
        handle.close()
        boot = restart_composition(case)
        store = case.integrity.store
        attempt_id = interrupted.reservation.attempt_id
        before_events = events(store)

        with pytest.raises(StoreError) as caught:
            repositories.record_staging_deletion_intent(
                store,
                attempt_id=attempt_id,
                permit_id=interrupted.permit_id,
                owner_boot_id=case.boot.boot_id,
                recovery_boot_id=boot.boot_id,
                cleanup_staging_file_id="dead:beef",
            )

        assert caught.value.code is StoreFailure.ILLEGAL_TRANSITION
        assert recorded_identities(store, attempt_id) == (file_identity_text(identity), None)
        assert events(store) == before_events
        # The schema enforces the same rule beneath the repository.
        assert_trigger_blocks(
            tmp_path,
            "UPDATE execution_attempts SET cleanup_staging_file_id = 'dead:beef'"
            " WHERE attempt_id = ?",
            attempt_id,
        )
    finally:
        case.close()


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_cleanup_identity_is_immutable_once_established(tmp_path, phase):
    base, meta = run_child(tmp_path, "after_intent_before_delete", phase)
    attempt_id = meta["attempt_id"]
    restarted = Restarted(base)
    try:
        established = recorded_identities(restarted.store, attempt_id)
        # A second intent through the repository is refused.
        with pytest.raises(StoreError) as caught:
            repositories.record_staging_deletion_intent(
                restarted.store,
                attempt_id=attempt_id,
                permit_id=meta["permit_id"],
                owner_boot_id=_owner_boot(restarted.store, meta["permit_id"]),
                recovery_boot_id=restarted.boot.boot_id,
                cleanup_staging_file_id=established[1],
            )
        assert caught.value.code is StoreFailure.ILLEGAL_TRANSITION
    finally:
        restarted.close()
    # Raw SQL cannot change it, clear it, or make the commit-gate identity disagree.
    update = "UPDATE execution_attempts SET {} WHERE attempt_id = ?"
    assert_trigger_blocks(base, update.format("cleanup_staging_file_id = 'aa:1'"), attempt_id)
    assert_trigger_blocks(base, update.format("cleanup_staging_file_id = NULL"), attempt_id)
    assert_trigger_blocks(base, update.format("staging_file_id = 'aa:2'"), attempt_id)
    restarted = Restarted(base)
    try:
        assert recorded_identities(restarted.store, attempt_id) == established
    finally:
        restarted.close()


def _owner_boot(store, permit_id: str) -> str:
    conn = store.connect(read_only=True)
    try:
        return str(
            conn.execute(
                "SELECT boot_id FROM permits WHERE permit_id = ?", (permit_id,)
            ).fetchone()[0]
        )
    finally:
        conn.close()


def test_cleanup_identity_cannot_be_inserted_or_set_on_finished_attempt(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)  # no staging: recovery finalizes
        boot = restart_composition(case)
        recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
        attempt_id = interrupted.reservation.attempt_id
        assert tuple(attempt_state(case.integrity.store, attempt_id)) == FAILED_ROW
    finally:
        case.close()
    assert_trigger_blocks(
        tmp_path,
        "UPDATE execution_attempts SET cleanup_staging_file_id = 'aa:1' WHERE attempt_id = ?",
        attempt_id,
    )
    assert_trigger_blocks(
        tmp_path,
        "INSERT INTO execution_attempts (attempt_id, permit_id, request_id, phase,"
        " parent_path, target_name, staging_name, staging_file_id, cleanup_staging_file_id,"
        " outcome, outcome_source, error_code, started_at, updated_at)"
        " SELECT 'x-' || attempt_id, permit_id, 'r-' || request_id, 'RESERVED', parent_path,"
        " target_name, 'n-' || staging_name, NULL, 'aa:1', NULL, NULL, NULL, 1, 1"
        " FROM execution_attempts WHERE attempt_id = ?",
        attempt_id,
    )


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_repeated_recovery_never_changes_either_identity(tmp_path, phase):
    base, meta = run_child(tmp_path, "after_intent_before_delete", phase)
    seen = []
    for _ in range(3):
        restarted = Restarted(base)
        try:
            restarted.recover()
            seen.append(recorded_identities(restarted.store, meta["attempt_id"]))
            assert tuple(attempt_state(restarted.store, meta["attempt_id"])) == FAILED_ROW
            assert annotations(restarted.store).count(INTENT) == 1
            assert events(restarted.store).count("staging_orphan_deleted") == 1
        finally:
            restarted.close()
    assert seen[0] == seen[1] == seen[2]
    assert seen[0][1] is not None
    if phase == "reserved":
        assert seen[0][0] is None
    else:
        assert seen[0][0] == seen[0][1]


def test_committed_and_d10_use_commit_gate_identity_only(tmp_path):
    case = permit_case(tmp_path)
    try:
        # Live COMMITTED: commit-gate identity present, no cleanup identity.
        result = case.approved_write("committed.txt", "committed content")
        assert result.bytes_written == len(b"committed content")
        # Recovery COMMITTED: target carries the commit-gate identity.
        interrupted = reserve_approved_write(case, path="renamed.txt")
        handle, identity = commit_issued_with_staging(case, interrupted)
        from miku.workspace import _windows

        _windows.rename_created(
            handle,
            case.integrity.workspace._root,
            interrupted.reservation.target_name,
            replace=False,
        )
        handle.close()

        boot = restart_composition(case)
        summary = recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)

        store = case.integrity.store
        assert summary.attempts_committed == 1
        assert summary.committed_mismatch_annotations == 0  # D-10 verified intact target
        conn = store.connect(read_only=True)
        try:
            rows = conn.execute(
                "SELECT outcome, outcome_source, staging_file_id, cleanup_staging_file_id"
                " FROM execution_attempts ORDER BY started_at"
            ).fetchall()
        finally:
            conn.close()
        assert [(r[0], r[1]) for r in rows] == [("COMMITTED", "live"), ("COMMITTED", "recovery")]
        assert all(r[2] is not None and r[3] is None for r in rows)
        assert rows[1][2] == file_identity_text(identity)
        assert INTENT not in annotations(store)
    finally:
        case.close()


def test_m44_schema_store_migrates_preserving_identities_and_state(tmp_path, monkeypatch):
    """A store written by the M4.4 schema (migrations 1-2) migrates to 3 with every
    attempt identity, state and audit row unchanged; recovery then works."""
    monkeypatch.setattr(dbmod, "MIGRATIONS", dbmod.MIGRATIONS[:2])
    monkeypatch.setattr(dbmod, "REQUIRED_TRIGGERS", dbmod.REQUIRED_TRIGGERS - V3_TRIGGERS)
    case = permit_case(tmp_path)
    try:
        assert case.approved_write("committed.txt", "committed").bytes_written == 9
        reserved = reserve_approved_write(case, path="reserved.txt")
        issued = reserve_approved_write(case, path="issued.txt")
        handle, issued_identity = commit_issued_with_staging(case, issued)
        handle.close()
        conn = case.integrity.store.connect(read_only=True)
        try:
            columns = [r[1] for r in conn.execute("PRAGMA table_info(execution_attempts)")]
            attempts_before = conn.execute(
                "SELECT * FROM execution_attempts ORDER BY attempt_id"
            ).fetchall()
            permits_before = conn.execute("SELECT * FROM permits ORDER BY permit_id").fetchall()
            audit_before = conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()
            versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations")]
        finally:
            conn.close()
        assert "cleanup_staging_file_id" not in columns and versions == [1, 2]
    finally:
        case.close()
    monkeypatch.undo()

    restarted = Restarted(tmp_path)  # opens with all migrations: applies 0003
    try:
        conn = restarted.store.connect(read_only=True)
        try:
            versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations")]
            attempts_after = conn.execute(
                f"SELECT {', '.join(columns)}, cleanup_staging_file_id"
                " FROM execution_attempts ORDER BY attempt_id"
            ).fetchall()
            permits_after = conn.execute("SELECT * FROM permits ORDER BY permit_id").fetchall()
            audit_prefix = conn.execute(
                "SELECT * FROM audit_events WHERE seq <= ? ORDER BY seq", (len(audit_before),)
            ).fetchall()
        finally:
            conn.close()
        assert versions == [1, 2, 3, 4]
        assert [row[:-1] for row in attempts_after] == attempts_before
        assert all(row[-1] is None for row in attempts_after)
        assert permits_after == permits_before
        assert audit_prefix == audit_before  # the migration preserved audit history

        summary = restarted.recover()
        store = restarted.store
        assert summary.attempts_failed == 2
        assert summary.committed_mismatch_annotations == 0
        assert recorded_identities(store, reserved.reservation.attempt_id) == (None, None)
        assert recorded_identities(store, issued.reservation.attempt_id) == (
            file_identity_text(issued_identity),
            file_identity_text(issued_identity),
        )
        assert not (tmp_path / "workspace" / issued.reservation.staging_name).exists()
        assert_chain(store)
    finally:
        restarted.close()


# ==================================================================================
# RA-3 A — workspace unavailable with a pending deletion intent
# ==================================================================================


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_ra3_a_workspace_unavailable_with_pending_intent(tmp_path, phase):
    base, meta = run_child(tmp_path, "after_intent_before_delete", phase)
    staging = base / "workspace" / meta["staging_name"]
    restarted = Restarted(base)
    try:
        restarted.workspace.close()
        with pytest.raises(RecoveryError) as caught:
            restarted.recover()
        store = restarted.store
        assert caught.value.code is RecoveryFailure.WORKSPACE_UNAVAILABLE
        assert tuple(attempt_state(store, meta["attempt_id"])) == (
            "DONE",
            "INDETERMINATE",
            "recovery",
            None,
        )
        assert permit_state(store, meta["permit_id"])[0] == "INDETERMINATE"
        assert annotations(store) == [INTENT, UNRESOLVED]
        assert "staging_orphan_deleted" not in events(store)
        assert "recovery_completed" not in events(store)
        assert staging.exists()
        assert_chain(store)
    finally:
        restarted.store.close()

    # Repeated recovery with the workspace back is consistent and deletes nothing.
    for _ in range(2):
        again = Restarted(base)
        try:
            again.recover()
            store = again.store
            assert tuple(attempt_state(store, meta["attempt_id"]))[1] == "INDETERMINATE"
            assert annotations(store) == [INTENT, UNRESOLVED]
            assert "staging_orphan_deleted" not in events(store)
            assert redeeming_transitions(store, meta["permit_id"]) == 1
            assert staging.exists()
            assert_chain(store)
        finally:
            again.close()


# ==================================================================================
# RA-3 B — directory or junction substituted at the recorded staging name
# ==================================================================================


def _substitution_setup(tmp_path, phase):
    base, meta = run_child(tmp_path, "after_intent_before_delete", phase)
    workspace = base / "workspace"
    (workspace / "sibling.txt").write_bytes(b"sibling canary")
    staging = workspace / meta["staging_name"]
    staging.unlink()
    return base, meta, workspace, staging


def _assert_substitution_unresolved(base, meta, workspace):
    restarted = Restarted(base)
    try:
        with pytest.raises(RecoveryError) as caught:
            # The attempt is finalized first; the later workspace scan then fails
            # closed on the unsafe entry, exactly as without an intent.
            restarted.recover()
        store = restarted.store
        assert caught.value.code is RecoveryFailure.WORKSPACE_UNAVAILABLE
        assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
        assert annotations(store) == [INTENT, UNRESOLVED]
        assert "staging_orphan_deleted" not in events(store)
        assert "recovery_completed" not in events(store)
        assert (workspace / "sibling.txt").read_bytes() == b"sibling canary"
        assert_chain(store)
    finally:
        restarted.close()


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_ra3_b_directory_at_staging_name_is_never_deleted(tmp_path, phase):
    base, meta, workspace, staging = _substitution_setup(tmp_path, phase)
    staging.mkdir()
    (staging / "inner.txt").write_bytes(b"inner canary")

    _assert_substitution_unresolved(base, meta, workspace)

    assert staging.is_dir()
    assert (staging / "inner.txt").read_bytes() == b"inner canary"


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_ra3_b_junction_at_staging_name_is_never_deleted_or_followed(tmp_path, phase):
    base, meta, workspace, staging = _substitution_setup(tmp_path, phase)
    outside = tmp_path / f"outside-{phase}"
    outside.mkdir()
    (outside / "canary.txt").write_bytes(b"outside canary")
    made = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(staging), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    if made.returncode != 0:
        pytest.skip("NTFS junction creation is unavailable in this environment")
    try:
        _assert_substitution_unresolved(base, meta, workspace)
        assert os.path.lexists(staging)  # the junction itself is untouched
        assert (outside / "canary.txt").read_bytes() == b"outside canary"
        assert sorted(p.name for p in outside.iterdir()) == ["canary.txt"]
    finally:
        os.rmdir(staging)  # removes the junction only, never its target


# ==================================================================================
# RA-3 C — real process crash inside the uncommitted intent transaction
# ==================================================================================

CRASH_IN_INTENT_TX = r"""
import json, os, sys
from pathlib import Path
from miku.authorization.recovery import recover_interrupted_boot
from miku.storage import repositories
from tests.permit_support import permit_case
from tests.security.test_recovery import (
    commit_issued_with_staging, create_staging, reserve_approved_write, restart_composition,
)
phase, base = sys.argv[1], Path(sys.argv[2])
case = permit_case(base)
it = reserve_approved_write(case)
make = commit_issued_with_staging if phase == "commit_issued" else create_staging
handle, _ = make(case, it)
handle.close()
print(json.dumps({"attempt_id": it.reservation.attempt_id, "permit_id": it.permit_id,
                  "staging_name": it.reservation.staging_name}), flush=True)
boot = restart_composition(case)
original_append = repositories.append_event
def append(conn, **kwargs):
    reason = getattr(kwargs["payload"], "reason", None)
    if reason is not None and str(reason) == "staging_deletion_intended":
        # The cleanup-identity UPDATE has executed inside BEGIN IMMEDIATE; the
        # process dies before the audit row and COMMIT.
        os._exit(42)
    return original_append(conn, **kwargs)
repositories.append_event = append
recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
os._exit(3)
"""


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_ra3_c_crash_inside_intent_transaction_rolls_back(tmp_path, phase):
    base = tmp_path / f"intent-tx-{phase}"
    base.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root()) + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-c", CRASH_IN_INTENT_TX, phase, str(base)],
        cwd=str(repo_root()),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    assert result.returncode == CRASH_EXIT, (result.returncode, result.stderr[-2000:])
    meta = json.loads(result.stdout.strip().splitlines()[-1])
    staging = base / "workspace" / meta["staging_name"]

    restarted = Restarted(base)
    try:
        store = restarted.store
        # Rolled back: no intent, no completion, no cleanup identity, file intact.
        assert staging.exists()
        assert INTENT not in annotations(store)
        assert "staging_orphan_deleted" not in events(store)
        commit_gate_id, cleanup_id = recorded_identities(store, meta["attempt_id"])
        assert cleanup_id is None
        assert (commit_gate_id is None) == (phase == "reserved")
        assert tuple(attempt_state(store, meta["attempt_id"]))[1] is None  # unfinished
        assert_chain(store)

        summary = restarted.recover()

        assert summary.attempts_failed == 1
        assert not staging.exists()
        assert annotations(store) == [INTENT]
        assert events(store).count("staging_orphan_deleted") == 1
        assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
        assert redeeming_transitions(store, meta["permit_id"]) == 1
        assert_chain(store)
    finally:
        restarted.close()


# ==================================================================================
# RA-3 D — staging_cleanup_failed reached on a later startup
# ==================================================================================


def _later_startup_cleanup_failure(tmp_path, monkeypatch, phase, failure):
    base, meta = run_child(tmp_path, "after_intent_before_delete", phase)
    staging = base / "workspace" / meta["staging_name"]
    restarted = Restarted(base)
    try:
        calls = []

        def failing_delete(*args, **kwargs):
            calls.append(args)
            if failure == "returns_false":
                return False
            raise WorkspaceError("filesystem_unavailable")

        # SIMULATED cleanup failure (fault injection at the workspace boundary):
        # the object is the verified one, so recovery reaches the delete step.
        monkeypatch.setattr(restarted.workspace, "delete_recorded_staging", failing_delete)
        summary = restarted.recover()
        store = restarted.store

        assert len(calls) == 1
        assert summary.attempts_failed == 1
        assert staging.exists()
        assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
        assert annotations(store) == [INTENT, CLEANUP_FAILED]
        assert "staging_orphan_deleted" not in events(store)
        assert redeeming_transitions(store, meta["permit_id"]) == 1
        assert_chain(store)
    finally:
        monkeypatch.undo()
        restarted.close()

    # Retry: terminal attempt untouched, file left for the operator, no new claim.
    for _ in range(2):
        again = Restarted(base)
        try:
            again.recover()
            store = again.store
            assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
            assert annotations(store) == [INTENT, CLEANUP_FAILED]
            assert "staging_orphan_deleted" not in events(store)
            assert "staging_orphan_found" not in events(store)  # recorded location
            assert staging.exists()
            assert_chain(store)
        finally:
            again.close()


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
@pytest.mark.parametrize("failure", ["returns_false", "raises"])
def test_ra3_d_simulated_cleanup_failure_on_later_startup(tmp_path, monkeypatch, phase, failure):
    _later_startup_cleanup_failure(tmp_path, monkeypatch, phase, failure)


def test_ra3_d_real_acl_denied_delete_on_later_startup(tmp_path):
    """REAL ACL coverage: a deny-DELETE ACE on the staging object. In this Windows
    environment the ACE also makes the object uninspectable, so recovery records
    ``staging_deletion_unresolved`` rather than reaching the delete step; either
    way nothing is deleted and no deletion is claimed."""
    base, meta = run_child(tmp_path, "after_intent_before_delete")
    staging = base / "workspace" / meta["staging_name"]
    user = os.environ.get("USERNAME", "")
    denied = subprocess.run(
        ["icacls", str(staging), "/deny", f"{user}:(D)"], capture_output=True, check=False
    )
    if not user or denied.returncode != 0:
        pytest.skip("icacls deny ACE could not be applied in this environment")
    try:
        restarted = Restarted(base)
        try:
            try:
                restarted.recover()
            except RecoveryError as error:
                assert error.code is RecoveryFailure.WORKSPACE_UNAVAILABLE
            store = restarted.store
            assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
            recorded = annotations(store)
            assert recorded[0] == INTENT and recorded[1] in (UNRESOLVED, CLEANUP_FAILED)
            assert len(recorded) == 2
            assert "staging_orphan_deleted" not in events(store)
            assert_chain(store)
        finally:
            restarted.close()
        assert staging.exists()
    finally:
        subprocess.run(["icacls", str(staging), "/reset"], capture_output=True, check=False)


def test_migration_spec_registers_cleanup_identity_migration():
    assert dbmod.MIGRATIONS[-2] == MigrationSpec(3, "0003_cleanup_staging_identity.sql")
    assert dbmod.MIGRATIONS[-1] == MigrationSpec(4, "0004_strengthen_cleanup_identity.sql")
    assert V3_TRIGGERS <= dbmod.REQUIRED_TRIGGERS
