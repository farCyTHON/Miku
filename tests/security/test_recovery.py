"""M4.5 startup recovery and reconciliation tests.

These tests use real SQLite stores and real handle-relative Windows workspaces.
Most rows in the crash matrix are constructed by driving the genuine permit
flow up to the durable boundary, then simulating the missing process cleanup;
real ``os._exit`` subprocess coverage is in ``test_recovery_crashes.py``.
"""

import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("recovery requires the Windows handle backend", allow_module_level=True)

from miku.authorization.permits import Reservation
from miku.authorization.recovery import RecoveryError, RecoveryFailure, recover_interrupted_boot
from miku.integrity.boot import verify_startup_integrity
from miku.storage import repositories
from miku.storage.errors import StoreError
from miku.workspace import _windows
from miku.workspace.models import file_identity_text
from tests.integrity.support import audit_events, run_async
from tests.permit_support import permit_case, permit_id_for_approval


@dataclass
class InterruptedWrite:
    reservation: Reservation
    permit_id: str
    approval_id: str
    content: bytes


def reserve_approved_write(case, path="target.txt", content=b"recovery content"):
    """Drive the real approval flow and the real atomic reservation transaction."""
    text = content.decode("utf-8")
    approval_id = case.approval_id_for_first_call(path, text)
    case.approve(approval_id)
    permit_id = permit_id_for_approval(case, approval_id)
    outcome = case.service.lookup_and_reserve(
        case.request("write_file", path, text), revision=case.boot.policy_revision
    )
    assert isinstance(outcome, Reservation)
    return InterruptedWrite(outcome, permit_id, approval_id, content)


def create_staging(case, interrupted: InterruptedWrite):
    """Create exactly the recorded staging entry through the handle primitives."""
    assert interrupted.reservation.parent_path == ""
    workspace = case.integrity.workspace
    handle = _windows.open_child(
        workspace._root,
        interrupted.reservation.staging_name,
        directory=False,
        write=True,
        create=True,
    )
    assert handle is not None
    _windows.write_bytes(handle, interrupted.content)
    info = _windows.inspect_handle(handle, expected_name=interrupted.reservation.staging_name)
    return handle, info.identity


def restart_composition(case):
    """Reopen the store and pinned workspace, then run genuine startup verification."""
    case.integrity.reopen_store()
    case.integrity.reopen_workspace()
    return run_async(
        verify_startup_integrity(
            case.integrity.store,
            case.integrity.workspace,
            case.integrity.server,
            case.integrity.settings,
        )
    )


def recover_after_restart(case):
    boot = restart_composition(case)
    return boot, recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)


def one_row(store, sql: str, *args: str):
    conn = store.connect(read_only=True)
    try:
        row = conn.execute(sql, args).fetchone()
        assert row is not None
        return row
    finally:
        conn.close()


def attempt_state(store, attempt_id: str):
    return one_row(
        store,
        "SELECT phase, outcome, outcome_source, error_code FROM execution_attempts"
        " WHERE attempt_id = ?",
        attempt_id,
    )


def permit_state(store, permit_id: str):
    return one_row(
        store, "SELECT state, terminal_reason FROM permits WHERE permit_id = ?", permit_id
    )


def event_types(store) -> list[str]:
    return [event for event, _ in audit_events(store)]


def assert_target(root: Path, name: str, content: bytes | None):
    path = root / name
    if content is None:
        assert not path.exists()
    else:
        assert path.read_bytes() == content


def test_scan_recovery_staging_recurses_into_plain_subdirectories(tmp_path):
    """M4.7.2 regression: workspaces containing ordinary subdirectories must scan.

    Before the fix, scanning any workspace with a subdirectory failed closed
    with filesystem_unavailable — making every Cedar-configured restart
    impossible after a single write into a policy-permitted subdirectory such
    as drafts/. The scan must recurse, find staging-like files at depth, and
    leave ordinary files and directories untouched.
    """
    from miku.workspace.sandbox import RestrictedWorkspace

    root = tmp_path / "workspace"
    root.mkdir()
    (root / "drafts").mkdir()
    (root / "drafts" / "notes.txt").write_text("ordinary content", encoding="utf-8")
    staging = root / "drafts" / ".miku-stage-deadbeefdeadbeefdeadbeefdeadbeef-target.txt"
    staging.write_bytes(b"staged bytes")
    (root / "normal.txt").write_text("root file", encoding="utf-8")
    with RestrictedWorkspace(root, "test-workspace") as workspace:
        entries = workspace.scan_recovery_staging()
    assert len(entries) == 1
    entry = entries[0]
    assert entry.parent_path == "drafts"
    assert entry.name == staging.name
    assert entry.size == len(b"staged bytes")


def test_unclean_issued_permit_is_revoked_and_pending_approval_cancelled(tmp_path):
    case = permit_case(tmp_path)
    try:
        pending_approval = case.approval_id_for_first_call("pending.txt", "pending")
        issued_approval = case.approval_id_for_first_call("issued.txt", "issued")
        case.approve(issued_approval)
        issued_permit = permit_id_for_approval(case, issued_approval)

        boot, summary = recover_after_restart(case)

        assert summary.unclean_prior_boots == (case.boot.boot_id,)
        assert summary.reconciled_prior_boots == (case.boot.boot_id,)
        assert summary.cancelled_approvals == 1
        assert summary.revoked_permits == 1
        approval = one_row(
            case.integrity.store,
            "SELECT state, reason_code FROM approval_requests WHERE approval_id = ?",
            pending_approval,
        )
        assert tuple(approval) == ("CANCELLED", "boot_changed")
        assert permit_state(case.integrity.store, issued_permit)[0] == "REVOKED"
        events = event_types(case.integrity.store)
        assert events.count("recovery_started") == 1
        assert events.count("recovery_completed") == 1
        assert "approval_cancelled" in events
        assert "permit_revoked" in events
        assert case.integrity.store.verify_chain_read_only().events == len(events)
        assert boot.boot_id != case.boot.boot_id
    finally:
        case.close()


def test_reserved_without_staging_recovers_failed(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        _boot, summary = recover_after_restart(case)

        assert summary.attempts_failed == 1
        assert tuple(attempt_state(case.integrity.store, interrupted.reservation.attempt_id)) == (
            "DONE",
            "FAILED",
            "recovery",
            "recovery_no_rename",
        )
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "FAILED"
        events = event_types(case.integrity.store)
        assert "execution_failed" in events
        assert "staging_orphan_deleted" not in events
        assert case.integrity.store.verify_chain_read_only().events == len(events)
    finally:
        case.close()


def test_reserved_with_verified_staging_is_deleted_and_failed(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        handle, _identity = create_staging(case, interrupted)
        handle.close()
        staging_path = case.integrity.root / interrupted.reservation.staging_name
        assert staging_path.exists()

        _boot, summary = recover_after_restart(case)

        assert summary.attempts_failed == 1
        assert not staging_path.exists()
        assert tuple(attempt_state(case.integrity.store, interrupted.reservation.attempt_id)) == (
            "DONE",
            "FAILED",
            "recovery",
            "recovery_no_rename",
        )
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "FAILED"
        events = event_types(case.integrity.store)
        assert "staging_orphan_deleted" in events
        assert "execution_failed" in events
        assert case.integrity.store.verify_chain_read_only().events == len(events)
    finally:
        case.close()


def commit_issued_with_staging(case, interrupted):
    handle, identity = create_staging(case, interrupted)
    repositories.commit_gate(
        case.integrity.store,
        attempt_id=interrupted.reservation.attempt_id,
        permit_id=interrupted.permit_id,
        staging_file_id=file_identity_text(identity),
        boot_id=case.boot.boot_id,
    )
    return handle, identity


def test_commit_issued_with_staging_identity_recovers_failed_and_deletes(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        handle, _identity = commit_issued_with_staging(case, interrupted)
        handle.close()
        staging_path = case.integrity.root / interrupted.reservation.staging_name

        _boot, summary = recover_after_restart(case)

        assert summary.attempts_failed == 1
        assert not staging_path.exists()
        assert not (case.integrity.root / interrupted.reservation.target_name).exists()
        assert tuple(attempt_state(case.integrity.store, interrupted.reservation.attempt_id)) == (
            "DONE",
            "FAILED",
            "recovery",
            "recovery_no_rename",
        )
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "FAILED"
        assert case.integrity.store.verify_chain_read_only().events == len(
            event_types(case.integrity.store)
        )
    finally:
        case.close()


def test_commit_issued_failed_recovery_preserves_an_existing_target(tmp_path):
    case = permit_case(tmp_path)
    try:
        target = case.integrity.root / "target.txt"
        target.write_bytes(b"original target")
        interrupted = reserve_approved_write(case)
        handle, _identity = commit_issued_with_staging(case, interrupted)
        handle.close()

        _boot, summary = recover_after_restart(case)

        assert summary.attempts_failed == 1
        assert target.read_bytes() == b"original target"
        assert not (case.integrity.root / interrupted.reservation.staging_name).exists()
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "FAILED"
        recovered_events = event_types(case.integrity.store)
        assert case.integrity.store.verify_chain_read_only().events == len(recovered_events)
    finally:
        case.close()


def test_commit_issued_with_target_identity_recovers_committed_without_reexecution(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        handle, identity = commit_issued_with_staging(case, interrupted)
        _windows.rename_created(
            handle,
            case.integrity.workspace._root,
            interrupted.reservation.target_name,
            replace=False,
        )
        renamed = _windows.inspect_handle(handle, expected_name=interrupted.reservation.target_name)
        assert renamed.identity == identity
        handle.close()
        target = case.integrity.root / interrupted.reservation.target_name
        before = target.read_bytes()

        _boot, summary = recover_after_restart(case)

        assert summary.attempts_committed == 1
        assert target.read_bytes() == before == interrupted.content
        assert tuple(attempt_state(case.integrity.store, interrupted.reservation.attempt_id)) == (
            "DONE",
            "COMMITTED",
            "recovery",
            None,
        )
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "COMMITTED"
        events = event_types(case.integrity.store)
        assert "execution_committed" in events
        assert "execution_failed" not in events[events.index("recovery_started") :]
        assert case.integrity.store.verify_chain_read_only().events == len(events)
    finally:
        case.close()


def test_commit_issued_with_neither_identity_is_indeterminate_and_nothing_deleted(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        handle, _identity = commit_issued_with_staging(case, interrupted)
        _windows.discard_created(handle)
        handle.close()
        unrelated = case.integrity.root / interrupted.reservation.target_name
        unrelated.write_bytes(b"unrelated operator content")

        _boot, summary = recover_after_restart(case)

        assert summary.attempts_indeterminate == 1
        assert unrelated.read_bytes() == b"unrelated operator content"
        assert tuple(attempt_state(case.integrity.store, interrupted.reservation.attempt_id)) == (
            "DONE",
            "INDETERMINATE",
            "recovery",
            None,
        )
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "INDETERMINATE"
        assert "execution_indeterminate" in event_types(case.integrity.store)
        assert case.integrity.store.verify_chain_read_only().events == len(
            event_types(case.integrity.store)
        )
    finally:
        case.close()


def test_unknown_staging_orphan_is_reported_but_never_deleted(tmp_path):
    case = permit_case(tmp_path)
    try:
        orphan = case.integrity.root / ".miku-stage-unknown.tmp"
        orphan.write_bytes(b"unknown")

        _boot, summary = recover_after_restart(case)

        assert summary.staging_orphans_found == 1
        assert orphan.read_bytes() == b"unknown"
        payloads = [
            payload
            for event, payload in audit_events(case.integrity.store)
            if event == "staging_orphan_found"
        ]
        assert len(payloads) == 1
        assert b".miku-stage-unknown.tmp" in payloads[0]
        assert case.integrity.store.verify_chain_read_only().events == len(
            event_types(case.integrity.store)
        )
    finally:
        case.close()


def test_failed_staging_cleanup_is_annotated_atomically_and_not_hidden(tmp_path, monkeypatch):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        handle, _identity = create_staging(case, interrupted)
        handle.close()
        boot = restart_composition(case)
        workspace = case.integrity.workspace
        monkeypatch.setattr(
            workspace,
            "delete_recorded_staging",
            lambda *args, **kwargs: False,
        )

        summary = recover_interrupted_boot(case.integrity.store, workspace, boot)

        assert summary.attempts_failed == 1
        assert (case.integrity.root / interrupted.reservation.staging_name).exists()
        events = audit_events(case.integrity.store)
        annotations = [payload for event, payload in events if event == "attempt_annotated"]
        # Write-ahead protocol: the durable intent precedes the attempted delete;
        # the failed cleanup is then annotated and no deletion is claimed.
        assert len(annotations) == 2
        assert b"staging_deletion_intended" in annotations[0]
        assert b"staging_cleanup_failed" in annotations[1]
        assert "staging_orphan_deleted" not in [event for event, _ in events]
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "FAILED"
        assert case.integrity.store.verify_chain_read_only().events == len(events)
    finally:
        case.close()


def test_successful_recovery_is_idempotent(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        handle, _identity = create_staging(case, interrupted)
        handle.close()
        boot, first = recover_after_restart(case)
        events_first = event_types(case.integrity.store)
        state_first = attempt_state(case.integrity.store, interrupted.reservation.attempt_id)

        second = recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)

        assert first.attempts_failed == 1
        assert second.attempts_failed == 0
        assert second.reconciled_prior_boots == ()
        assert event_types(case.integrity.store) == events_first
        assert (
            attempt_state(case.integrity.store, interrupted.reservation.attempt_id) == state_first
        )
        assert case.integrity.store.verify_chain_read_only().events == len(events_first)
    finally:
        case.close()


def test_recovery_audit_failure_rolls_back_attempt_transition_and_fails_closed(
    tmp_path, monkeypatch
):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        boot = restart_composition(case)
        original_append = repositories.append_event

        def failing_append(conn, **kwargs):
            if kwargs.get("event_type").value == "execution_failed":
                raise ValueError("injected recovery audit failure")
            return original_append(conn, **kwargs)

        monkeypatch.setattr(repositories, "append_event", failing_append)
        with pytest.raises(StoreError):
            recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
        monkeypatch.undo()

        row = one_row(
            case.integrity.store,
            "SELECT phase, outcome FROM execution_attempts WHERE attempt_id = ?",
            interrupted.reservation.attempt_id,
        )
        assert tuple(row) == ("RESERVED", None)
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "REDEEMING"
        assert "recovery_completed" not in event_types(case.integrity.store)

        summary = recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
        assert summary.attempts_failed == 1
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "FAILED"
    finally:
        case.close()


def test_workspace_unavailable_classifies_attempts_indeterminate_then_fails_startup(tmp_path):
    case = permit_case(tmp_path)
    try:
        interrupted = reserve_approved_write(case)
        boot = restart_composition(case)
        case.integrity.workspace.close()

        with pytest.raises(RecoveryError) as error:
            recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)

        assert error.value.code is RecoveryFailure.WORKSPACE_UNAVAILABLE
        assert tuple(attempt_state(case.integrity.store, interrupted.reservation.attempt_id)) == (
            "DONE",
            "INDETERMINATE",
            "recovery",
            None,
        )
        assert permit_state(case.integrity.store, interrupted.permit_id)[0] == "INDETERMINATE"
        assert "recovery_completed" not in event_types(case.integrity.store)
    finally:
        case.close()


def test_unclean_boot_live_committed_identity_mismatch_is_annotated_not_rewritten(tmp_path):
    case = permit_case(tmp_path)
    try:
        result = case.approved_write("committed.txt", "committed content")
        assert result.bytes_written == len(b"committed content")
        target = case.integrity.root / "committed.txt"
        target.unlink()
        target.write_bytes(b"tampered replacement")

        _boot, summary = recover_after_restart(case)

        assert summary.committed_mismatch_annotations == 1
        assert target.read_bytes() == b"tampered replacement"
        events = event_types(case.integrity.store)
        assert "execution_indeterminate" in events
        conn = case.integrity.store.connect(read_only=True)
        try:
            row = conn.execute(
                "SELECT p.state, a.outcome, a.outcome_source FROM permits p"
                " JOIN execution_attempts a ON a.permit_id = p.permit_id"
            ).fetchone()
        finally:
            conn.close()
        assert row == ("COMMITTED", "COMMITTED", "live")
        assert case.integrity.store.verify_chain_read_only().events == len(events)
    finally:
        case.close()


def test_clean_prior_boot_is_not_recovered(tmp_path):
    case = permit_case(tmp_path)
    try:
        assert repositories.close_boot(case.integrity.store, boot_id=case.boot.boot_id)
        boot = restart_composition(case)
        summary = recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
        assert summary.unclean_prior_boots == ()
        assert summary.reconciled_prior_boots == ()
        assert "recovery_started" not in event_types(case.integrity.store)
    finally:
        case.close()
