"""M4.5-002 remediation: write-ahead staging deletion during startup recovery.

Protocol under test (ADR-052 amendment):

1. the exact recorded staging object is verified by handle;
2. ``staging_deletion_intended`` commits, binding the verified identity to the
   attempt, before anything irreversible happens;
3. the object is deleted by handle after the workspace re-checks it;
4. ``staging_orphan_deleted`` commits with the attempt outcome only after this
   process observed its own deletion succeed;
5. a later recovery reconciles an unresolved intent without claiming an
   unattributable deletion and without deleting a different object.

Crash scenarios terminate a real child process with ``os._exit`` against a real
on-disk SQLite store and a real NTFS workspace.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from secrets import token_urlsafe

import pytest
from pydantic import SecretStr

if sys.platform != "win32":
    pytest.skip("recovery requires the Windows handle backend", allow_module_level=True)

from miku.authorization.recovery import RecoveryError, recover_interrupted_boot
from miku.authorization.service import ToolExecutor
from miku.config import Settings
from miku.gateway.server import create_mcp_server
from miku.integrity.boot import verify_startup_integrity
from miku.storage import repositories
from miku.storage.database import open_store
from miku.storage.errors import StoreError, StoreFailure
from miku.workspace.sandbox import RestrictedWorkspace
from tests.integrity.support import audit_events, run_async
from tests.permit_support import permit_case
from tests.security.test_recovery import (
    attempt_state,
    commit_issued_with_staging,
    create_staging,
    permit_state,
    reserve_approved_write,
    restart_composition,
)

CRASH_EXIT = 42
FAILED_ROW = ("DONE", "FAILED", "recovery", "recovery_no_rename")

CHILD_PROGRAM = r"""
import json
import os
import sys
from pathlib import Path

from miku.authorization.recovery import RecoveryError, recover_interrupted_boot
from miku.workspace.sandbox import RestrictedWorkspace
from tests.permit_support import permit_case
from tests.security.test_recovery import (
    commit_issued_with_staging,
    create_staging,
    reserve_approved_write,
    restart_composition,
)

scenario, phase, base = sys.argv[1], sys.argv[2], Path(sys.argv[3])
case = permit_case(base)
interrupted = reserve_approved_write(case)
if phase == "commit_issued":
    handle, _identity = commit_issued_with_staging(case, interrupted)
else:
    handle, _identity = create_staging(case, interrupted)
handle.close()
print(json.dumps({
    "attempt_id": interrupted.reservation.attempt_id,
    "permit_id": interrupted.permit_id,
    "staging_name": interrupted.reservation.staging_name,
    "target_name": interrupted.reservation.target_name,
}), flush=True)

boot = restart_composition(case)
original_delete = RestrictedWorkspace.delete_recorded_staging
if scenario == "after_intent_before_delete":
    def delete(self, *args, **kwargs):
        os._exit(42)
elif scenario == "immediately_after_delete":
    def delete(self, *args, **kwargs):
        if original_delete(self, *args, **kwargs):
            os._exit(42)
        os._exit(4)
else:
    raise SystemExit("unknown scenario")
RestrictedWorkspace.delete_recorded_staging = delete
recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
os._exit(3)
"""


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def run_child(
    tmp_path: Path, scenario: str, phase: str = "reserved"
) -> tuple[Path, dict[str, str]]:
    base = tmp_path / f"{scenario}-{phase}"
    base.mkdir()
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root()) + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-c", CHILD_PROGRAM, scenario, phase, str(base)],
        cwd=str(repo_root()),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    assert result.returncode == CRASH_EXIT, (result.returncode, result.stdout, result.stderr)
    return base, json.loads(result.stdout.strip().splitlines()[-1])


class Restarted:
    """A fresh process-equivalent composition over a crashed child's durable state."""

    def __init__(self, base: Path) -> None:
        self.root = base / "workspace"
        self.workspace = RestrictedWorkspace(self.root, "demo-workspace")
        settings = Settings(
            mcp_bearer_token=SecretStr(token_urlsafe(32)),
            workspace_root=self.root,
            state_dir=base / "state",
            gateway_id="test-gateway",
        )
        server = create_mcp_server(ToolExecutor(self.workspace), settings)
        self.store = open_store(base / "state")
        self.boot = run_async(
            verify_startup_integrity(self.store, self.workspace, server, settings)
        )

    def recover(self):
        return recover_interrupted_boot(self.store, self.workspace, self.boot)

    def close(self) -> None:
        self.store.close()
        self.workspace.close()


def events(store) -> list[str]:
    return [event for event, _ in audit_events(store)]


def annotations(store) -> list[str]:
    reasons = []
    for event, payload in audit_events(store):
        if event == "attempt_annotated":
            reasons.append(json.loads(bytes(payload))["reason"])
    return reasons


def redeeming_transitions(store, permit_id: str) -> int:
    conn = store.connect(read_only=True)
    try:
        return conn.execute(
            "SELECT count(*) FROM permit_transitions"
            " WHERE permit_id = ? AND from_state = 'REDEEMING'",
            (permit_id,),
        ).fetchone()[0]
    finally:
        conn.close()


def recorded_file_id(store, attempt_id: str):
    conn = store.connect(read_only=True)
    try:
        return conn.execute(
            "SELECT staging_file_id FROM execution_attempts WHERE attempt_id = ?", (attempt_id,)
        ).fetchone()[0]
    finally:
        conn.close()


def recorded_identities(store, attempt_id: str) -> tuple[str | None, str | None]:
    """``(staging_file_id, cleanup_staging_file_id)``: commit-gate vs cleanup identity."""
    conn = store.connect(read_only=True)
    try:
        row = conn.execute(
            "SELECT staging_file_id, cleanup_staging_file_id FROM execution_attempts"
            " WHERE attempt_id = ?",
            (attempt_id,),
        ).fetchone()
        return row[0], row[1]
    finally:
        conn.close()


def fail_append_for(monkeypatch, event_type: str, reason: bytes | None = None) -> None:
    original = repositories.append_event

    def append(conn, **kwargs):
        if kwargs["event_type"].value == event_type and (
            reason is None or reason.decode() == str(getattr(kwargs["payload"], "reason", ""))
        ):
            raise ValueError("injected audit failure")
        return original(conn, **kwargs)

    monkeypatch.setattr(repositories, "append_event", append)


def assert_chain(store) -> None:
    assert store.verify_chain_read_only().events == len(events(store))


# --- A. intent persistence fails ----------------------------------------------------


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_a_intent_audit_failure_deletes_nothing_and_fails_closed(tmp_path, monkeypatch, phase):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        make = commit_issued_with_staging if phase == "commit_issued" else create_staging
        handle, _identity = make(case, interrupted)
        handle.close()
        staging = case.integrity.root / interrupted.reservation.staging_name
        file_id_before = recorded_file_id(case.integrity.store, interrupted.reservation.attempt_id)
        boot = restart_composition(case)
        fail_append_for(monkeypatch, "attempt_annotated", b"staging_deletion_intended")

        with pytest.raises(StoreError) as caught:
            recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
        monkeypatch.undo()

        assert caught.value.code is StoreFailure.AUDIT_UNAVAILABLE
        assert staging.read_bytes() == interrupted.content
        store = case.integrity.store
        row = attempt_state(store, interrupted.reservation.attempt_id)
        assert row[1] is None and row[0] in ("RESERVED", "COMMIT_ISSUED")
        assert permit_state(store, interrupted.permit_id)[0] == "REDEEMING"
        # The identity binding rolled back with the failed intent; the commit-gate
        # identity is untouched and no cleanup identity was established.
        assert recorded_identities(store, interrupted.reservation.attempt_id) == (
            file_id_before,
            None,
        )
        assert "staging_deletion_intended" not in annotations(store)
        assert "staging_orphan_deleted" not in events(store)
        assert "recovery_completed" not in events(store)
        assert_chain(store)
    finally:
        case.close()


# --- B. intent persisted, crash before deletion -------------------------------------


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_b_crash_after_intent_before_delete_reconciles_existing_object(tmp_path, phase):
    base, meta = run_child(tmp_path, "after_intent_before_delete", phase)
    staging = base / "workspace" / meta["staging_name"]
    assert staging.exists()

    restarted = Restarted(base)
    try:
        store = restarted.store
        # Before reconciliation: an honest intent exists and no completion claim.
        assert annotations(store) == ["staging_deletion_intended"]
        assert "staging_orphan_deleted" not in events(store)
        commit_gate_id, cleanup_id = recorded_identities(store, meta["attempt_id"])
        assert cleanup_id is not None  # bound by the durable intent (RA-2)
        if phase == "reserved":
            assert commit_gate_id is None  # no commit gate is implied
        else:
            assert commit_gate_id == cleanup_id  # same object as the commit gate

        summary = restarted.recover()

        assert summary.attempts_failed == 1
        assert not staging.exists()
        assert not (base / "workspace" / meta["target_name"]).exists()
        assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
        assert permit_state(store, meta["permit_id"])[0] == "FAILED"
        assert annotations(store) == ["staging_deletion_intended"]
        assert events(store).count("staging_orphan_deleted") == 1
        assert redeeming_transitions(store, meta["permit_id"]) == 1
        assert_chain(store)
    finally:
        restarted.close()


# --- C. deletion succeeds, completion audit fails -----------------------------------


def test_c_completion_audit_failure_retains_intent_and_reconciles_honestly(tmp_path, monkeypatch):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        handle, _identity = create_staging(case, interrupted)
        handle.close()
        staging = case.integrity.root / interrupted.reservation.staging_name
        boot = restart_composition(case)
        fail_append_for(monkeypatch, "staging_orphan_deleted")

        with pytest.raises(StoreError) as caught:
            recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
        monkeypatch.undo()

        store = case.integrity.store
        assert caught.value.code is StoreFailure.AUDIT_UNAVAILABLE
        assert not staging.exists()
        row = attempt_state(store, interrupted.reservation.attempt_id)
        assert tuple(row[:2]) == ("RESERVED", None)
        assert annotations(store) == ["staging_deletion_intended"]
        assert "staging_orphan_deleted" not in events(store)
        assert "recovery_completed" not in events(store)

        # A later startup reconciles the missing object without a second delete
        # and without claiming a deletion it cannot attribute.
        boot = restart_composition(case)
        store = case.integrity.store
        workspace = case.integrity.workspace
        deletes = []
        original = workspace.delete_recorded_staging
        monkeypatch.setattr(
            workspace,
            "delete_recorded_staging",
            lambda *a, **k: deletes.append(a) or original(*a, **k),
        )
        summary = recover_interrupted_boot(store, workspace, boot)

        assert deletes == []
        assert summary.attempts_failed == 1
        assert tuple(attempt_state(store, interrupted.reservation.attempt_id)) == FAILED_ROW
        assert permit_state(store, interrupted.permit_id)[0] == "FAILED"
        assert annotations(store) == ["staging_deletion_intended", "staging_deletion_unconfirmed"]
        assert "staging_orphan_deleted" not in events(store)
        assert events(store).count("execution_failed") == 1
        assert redeeming_transitions(store, interrupted.permit_id) == 1
        assert_chain(store)
    finally:
        case.close()


# --- D. crash immediately after deletion --------------------------------------------


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_d_crash_immediately_after_delete_reconstructs_outcome(tmp_path, phase):
    base, meta = run_child(tmp_path, "immediately_after_delete", phase)
    assert not (base / "workspace" / meta["staging_name"]).exists()

    restarted = Restarted(base)
    try:
        store = restarted.store
        summary = restarted.recover()

        assert summary.attempts_failed == 1
        assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
        assert permit_state(store, meta["permit_id"])[0] == "FAILED"
        assert not (base / "workspace" / meta["target_name"]).exists()
        assert annotations(store) == ["staging_deletion_intended", "staging_deletion_unconfirmed"]
        assert "staging_orphan_deleted" not in events(store)
        assert events(store).count("execution_failed") == 1
        assert redeeming_transitions(store, meta["permit_id"]) == 1
        assert_chain(store)
    finally:
        restarted.close()


# --- E. recorded staging object replaced before reconciliation ----------------------


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_e_replacement_object_is_never_deleted(tmp_path, phase):
    base, meta = run_child(tmp_path, "after_intent_before_delete", phase)
    staging = base / "workspace" / meta["staging_name"]
    staging.unlink()
    staging.write_bytes(b"replacement object, not Miku's verified staging")

    restarted = Restarted(base)
    try:
        store = restarted.store
        summary = restarted.recover()

        assert summary.attempts_failed == 1
        assert staging.read_bytes() == b"replacement object, not Miku's verified staging"
        assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
        assert annotations(store) == ["staging_deletion_intended", "staging_deletion_unresolved"]
        assert "staging_orphan_deleted" not in events(store)
        # The replacement sits at a recorded location, so it is not reported as
        # an unknown orphan either; the unresolved annotation is the record.
        assert "staging_orphan_found" not in events(store)
        assert_chain(store)
    finally:
        restarted.close()


def test_e_hardlinked_object_under_intent_is_never_deleted(tmp_path):
    base, meta = run_child(tmp_path, "after_intent_before_delete")
    staging = base / "workspace" / meta["staging_name"]
    alias = base / "workspace" / "alias.txt"
    os.link(staging, alias)

    restarted = Restarted(base)
    try:
        store = restarted.store
        with pytest.raises(RecoveryError):
            # The attempt is finalized first; the later workspace scan then fails
            # closed on the multi-link entry, exactly as without an intent.
            restarted.recover()
        assert staging.exists() and alias.exists()
        assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
        assert annotations(store) == ["staging_deletion_intended", "staging_deletion_unresolved"]
        assert "staging_orphan_deleted" not in events(store)
        assert "recovery_completed" not in events(store)
    finally:
        restarted.close()


# --- F. repeated interrupted recovery -----------------------------------------------


def test_f_repeated_interrupted_recovery_has_no_duplicate_effects(tmp_path, monkeypatch):
    # 1st recovery: crashes after the intent, before deletion.
    base, meta = run_child(tmp_path, "after_intent_before_delete")
    staging = base / "workspace" / meta["staging_name"]

    # 2nd recovery: deletes under the existing intent, then completion audit fails.
    second = Restarted(base)
    try:
        fail_append_for(monkeypatch, "staging_orphan_deleted")
        with pytest.raises(StoreError):
            second.recover()
        monkeypatch.undo()
        assert not staging.exists()
        assert annotations(second.store) == ["staging_deletion_intended"]
    finally:
        second.close()

    # 3rd recovery: reconciles honestly; nothing is deleted twice or claimed.
    third = Restarted(base)
    try:
        store = third.store
        summary = third.recover()
        assert summary.attempts_failed == 1
        assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
        assert annotations(store) == ["staging_deletion_intended", "staging_deletion_unconfirmed"]
        recorded = events(store)
        assert "staging_orphan_deleted" not in recorded
        assert recorded.count("execution_failed") == 1
        assert recorded.count("recovery_completed") == 3
        assert redeeming_transitions(store, meta["permit_id"]) == 1
        assert_chain(store)
        # 4th run: fully idempotent.
        before = events(store)
        again = third.recover()
        assert again.attempts_failed == 0
        assert events(store) == before
    finally:
        third.close()


def test_f_intent_is_not_lost_across_multiple_unclean_boots(tmp_path):
    base, meta = run_child(tmp_path, "after_intent_before_delete")
    # An unrelated unclean boot that never reaches recovery completion.
    interim = Restarted(base)
    interim.store.close()
    interim.workspace.close()

    restarted = Restarted(base)
    try:
        store = restarted.store
        summary = restarted.recover()
        # The child's original boot, its crashed recovery boot and the interim boot.
        assert len(summary.reconciled_prior_boots) == 3
        assert tuple(attempt_state(store, meta["attempt_id"])) == FAILED_ROW
        assert annotations(store) == ["staging_deletion_intended"]
        assert events(store).count("staging_orphan_deleted") == 1
        assert_chain(store)
    finally:
        restarted.close()
