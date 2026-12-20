"""Independent-audit regression tests: hard-link substitution safety.

Converts two independently reproduced scenarios into permanent tests:

A. A multiply-linked regular file at a recorded staging name is never deleted;
   recovery finalizes the attempt without any deletion claim, and the later
   workspace scan fails closed on the unsafe entry, so startup refuses and no
   listener can start. Both filesystem entries and the audit chain survive
   byte-identically.

B. The hard-linked both-match combination — target and staging names referencing
   the same object — never reaches the COMMITTED recognition path: the
   single-link enforcement in handle inspection makes both entries uninspectable,
   so the attempt finalizes INDETERMINATE, nothing is deleted, and no
   execution_committed event exists. Failure-closed by construction.

All tests use real on-disk SQLite stores, real NTFS workspaces and real NTFS
hard links; no mocking of filesystem behavior.
"""

import os
import sys

import pytest

if sys.platform != "win32":
    pytest.skip("recovery requires the Windows handle backend", allow_module_level=True)

from miku.authorization.recovery import RecoveryError, RecoveryFailure, recover_interrupted_boot
from tests.permit_support import permit_case
from tests.security.test_recovery import (
    attempt_state,
    commit_issued_with_staging,
    create_staging,
    one_row,
    permit_state,
    reserve_approved_write,
    restart_composition,
)
from tests.security.test_recovery_deletion_intent import annotations, events


def _outcome(store, attempt_id):
    row = attempt_state(store, attempt_id)
    return row  # (phase, outcome, outcome_source, error_code) per the shared helper


@pytest.mark.parametrize("phase", ["reserved", "commit_issued"])
def test_multiply_linked_staging_file_is_never_deleted_and_scan_fails_closed(tmp_path, phase):
    case = permit_case(tmp_path)
    interrupted = reserve_approved_write(case)
    if phase == "commit_issued":
        handle, _identity = commit_issued_with_staging(case, interrupted)
    else:
        handle, _identity = create_staging(case, interrupted)
    handle.close()
    staging_path = case.integrity.root / interrupted.reservation.staging_name
    original_content = staging_path.read_bytes()

    # A second hard link outside the workspace: the staging object now has two
    # links, which is precisely the adversarial substitution shape.
    second_link = tmp_path / "outside-hardlink"
    os.link(staging_path, second_link)

    boot = restart_composition(case)
    with pytest.raises(RecoveryError) as caught:
        recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
    # The attempt outcome commits first; the workspace scan then fails closed on
    # the multiply-linked entry, so startup refuses and no listener can start.
    assert caught.value.code is RecoveryFailure.WORKSPACE_UNAVAILABLE

    # Nothing was deleted: both links survive byte-identically.
    assert staging_path.read_bytes() == original_content
    assert second_link.read_bytes() == original_content

    # No completion event and no deletion claim of any kind.
    assert "staging_orphan_deleted" not in events(case.integrity.store)
    assert "recovery_completed" not in events(case.integrity.store)

    # The attempt is terminal and honest: never COMMITTED, never a deletion claim.
    # RESERVED first-pass unsafe substitution finalizes FAILED (unsafe entry);
    # COMMIT_ISSUED cannot prove either side and finalizes INDETERMINATE.
    state = _outcome(case.integrity.store, interrupted.reservation.attempt_id)
    assert state[0] == "DONE"
    assert state[1] == ("FAILED" if phase == "reserved" else "INDETERMINATE")

    # Chain integrity survives the refused startup.
    assert case.integrity.store.verify_chain_read_only().events == len(events(case.integrity.store))
    case.close()


def test_commit_issued_recovery_hardlinked_both_match_never_committed_and_never_deleted(tmp_path):
    """Target and staging names referencing the same object (one hard-linked
    file) must not produce a committed-outcome claim: the multi-link inspection
    guard makes both entries uninspectable, so classification is INDETERMINATE.
    """
    case = permit_case(tmp_path)
    interrupted = reserve_approved_write(case)
    handle, _identity = commit_issued_with_staging(case, interrupted)
    handle.close()
    staging_path = case.integrity.root / interrupted.reservation.staging_name
    target_path = case.integrity.root / interrupted.reservation.target_name
    original_content = staging_path.read_bytes()
    assert not target_path.exists()

    # Both names now reference the same object — the adversarial both-match.
    os.link(staging_path, target_path)

    boot = restart_composition(case)
    with pytest.raises(RecoveryError) as caught:
        recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
    # Scan fails closed on the multiply-linked entries after finalization.
    assert caught.value.code is RecoveryFailure.WORKSPACE_UNAVAILABLE

    # Conservative classification: INDETERMINATE, never COMMITTED — the
    # committed-recognition path is unreachable for multiply-linked objects.
    state = _outcome(case.integrity.store, interrupted.reservation.attempt_id)
    assert state[0] == "DONE"
    assert state[1] == "INDETERMINATE"
    assert state[2] == "recovery"

    # No deletion, no committed claim, both entries intact.
    assert staging_path.read_bytes() == original_content
    assert target_path.read_bytes() == original_content
    assert "execution_committed" not in events(case.integrity.store)
    assert "staging_orphan_deleted" not in events(case.integrity.store)
    # The uninspectable entries are honestly annotated.
    assert annotations(case.integrity.store)  # non-empty: uninspected evidence exists
    case.close()


def test_d10_verify_live_committed_hardlinked_staging_entry_annotated_not_rewritten(tmp_path):
    """Distinct from the COMMIT_ISSUED reconciliation tests above: this exercises
    ``_verify_live_committed`` — D-10 re-verification of an already terminal
    COMMITTED attempt (outcome_source 'live') from an unclean previous boot.

    After the live commit, a hard link is created at the recorded staging name
    referencing the very object the commit gate recorded (the target). Both
    entries are now multiply-linked, so target inspection fails closed and D-10
    must detect the unsafe identity — yet the terminal outcome is evidence, not
    a verdict to rewrite: COMMITTED stays COMMITTED, annotated exactly once.
    """
    case = permit_case(tmp_path)
    result = case.approved_write("committed.txt", "committed content")
    assert result.bytes_written == len(b"committed content")
    target_path = case.integrity.root / "committed.txt"
    original_content = target_path.read_bytes()

    row = one_row(
        case.integrity.store,
        "SELECT attempt_id, permit_id, parent_path, staging_name, outcome, outcome_source"
        " FROM execution_attempts",
    )
    attempt_id, permit_id, parent_path, staging_name = row[0], row[1], row[2], row[3]
    assert (row[4], row[5]) == ("COMMITTED", "live")
    assert parent_path == ""  # root-level write in this fixture

    # The hard-linked staging entry references the target's recorded commit-gate
    # identity — the same object, now multiply-linked and therefore uninspectable.
    staging_path = case.integrity.root / staging_name
    assert not staging_path.exists()
    os.link(target_path, staging_path)

    boot = restart_composition(case)

    # Recovery finalizes nothing here — the attempt is already terminal — but
    # D-10 re-verification runs before the workspace scan; the scan then fails
    # closed on the multiply-linked staging entry, so startup refuses.
    with pytest.raises(RecoveryError) as caught:
        recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
    assert caught.value.code is RecoveryFailure.WORKSPACE_UNAVAILABLE

    # D-10 detected the unsafe target identity: exactly one execution_indeterminate.
    assert events(case.integrity.store).count("execution_indeterminate") == 1

    # The scan failure means recovery never completes, so a repeated recovery
    # reprocesses the same prior boot — and the per-permit guard still appends
    # no duplicate annotation.
    with pytest.raises(RecoveryError):
        recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
    assert events(case.integrity.store).count("execution_indeterminate") == 1

    # Nothing rewritten: outcome, permit and outcome source are exactly as committed live.
    state = attempt_state(case.integrity.store, attempt_id)
    assert (state[0], state[1], state[2]) == ("DONE", "COMMITTED", "live")
    assert permit_state(case.integrity.store, permit_id)[0] == "COMMITTED"

    # No deletion of anything: both entries survive byte-identically, and no
    # deletion or committed-outcome claim was ever recorded by recovery.
    assert target_path.read_bytes() == original_content
    assert staging_path.read_bytes() == original_content
    assert "staging_orphan_deleted" not in events(case.integrity.store)
    assert "recovery_completed" not in events(case.integrity.store)
    case.close()
