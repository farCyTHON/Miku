"""Startup crash recovery and reconciliation for interrupted write attempts.

Security-sensitive (M4.5, spec section 14). Recovery examines only durable
reservation evidence and the pinned workspace through handle-relative operations.
It never writes file content, never renames, never re-executes an attempt and
never reconstructs host filesystem paths. Every durable state transition is a
single repository transaction with its audit event.

Staging deletion is write-ahead (ADR-052 amendment): a durable
``staging_deletion_intended`` annotation, binding the verified identity to the
attempt, commits before the irreversible delete-by-handle; the completion record
``staging_orphan_deleted`` commits only after this process observed its own
delete succeed. A later recovery that finds an unresolved intent never claims a
deletion it cannot attribute and never deletes a different object.
"""

import logging
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from miku.audit.chain import AttemptAnnotationReason
from miku.domain.permits import AttemptError, AttemptOutcome, AttemptPhase, BootState
from miku.logging import LogEvent, log_event
from miku.storage import repositories
from miku.storage.database import StateStore
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import RecoveryFileEntry, file_identity_text
from miku.workspace.sandbox import RestrictedWorkspace


class RecoveryFailure(StrEnum):
    """Closed recovery failure reasons; never native operating-system text."""

    INVALID_INPUT = "invalid_input"
    WORKSPACE_UNAVAILABLE = "workspace_unavailable"


class RecoveryError(ValueError):
    """Recovery cannot complete honestly, so startup must fail closed."""

    def __init__(self, code: RecoveryFailure) -> None:
        self.code = code
        super().__init__(str(code))


class RegistryCleanup(Protocol):
    """The one registry operation startup reconciliation is allowed to perform."""

    def clear(self) -> None:
        """Drop all process-local secrets for a restarted composition."""


@dataclass(frozen=True)
class RecoverySummary:
    """Closed counts returned to trusted startup code and tests."""

    unclean_prior_boots: tuple[str, ...]
    reconciled_prior_boots: tuple[str, ...]
    cancelled_approvals: int
    revoked_permits: int
    attempts_committed: int
    attempts_failed: int
    attempts_indeterminate: int
    committed_mismatch_annotations: int
    staging_orphans_found: int


def _inspect(
    workspace: RestrictedWorkspace, parent_path: str, name: str
) -> tuple[bool, RecoveryFileEntry | None]:
    try:
        return True, workspace.inspect_recovery_file(parent_path, name)
    except WorkspaceError:
        return False, None


def _finalize(
    store: StateStore,
    attempt: repositories.RecoveryAttemptRow,
    recovery_boot_id: str,
    outcome: AttemptOutcome,
    *,
    staging_deleted: bool = False,
    annotation_reason: AttemptAnnotationReason | None = None,
) -> None:
    repositories.finalize_recovery_attempt(
        store,
        attempt_id=attempt.attempt_id,
        permit_id=attempt.permit_id,
        owner_boot_id=attempt.boot_id,
        recovery_boot_id=recovery_boot_id,
        outcome=outcome,
        error_code=(AttemptError.RECOVERY_NO_RENAME if outcome is AttemptOutcome.FAILED else None),
        staging_deleted=staging_deleted,
        annotation_reason=annotation_reason,
    )


def _delete_with_intent(
    store: StateStore,
    workspace: RestrictedWorkspace,
    attempt: repositories.RecoveryAttemptRow,
    recovery_boot_id: str,
    staging: RecoveryFileEntry,
) -> bool:
    """Write-ahead deletion of one verified recorded staging object.

    The intent transaction must commit first; if it raises, the error propagates
    and nothing is deleted, so startup fails closed with the file intact. Only
    then is the exact object deleted by handle after the workspace re-checks
    name, type, reparse status, link count and identity. ``True`` means this
    process observed its own deletion succeed.
    """
    repositories.record_staging_deletion_intent(
        store,
        attempt_id=attempt.attempt_id,
        permit_id=attempt.permit_id,
        owner_boot_id=attempt.boot_id,
        recovery_boot_id=recovery_boot_id,
        cleanup_staging_file_id=file_identity_text(staging.identity),
    )
    try:
        return workspace.delete_recorded_staging(
            attempt.parent_path,
            attempt.staging_name,
            expected_identity=staging.identity,
        )
    except WorkspaceError:
        return False


def _reconcile_deletion_intent(
    store: StateStore,
    workspace: RestrictedWorkspace,
    attempt: repositories.RecoveryAttemptRow,
    recovery_boot_id: str,
) -> None:
    """Resolve an attempt whose earlier recovery durably intended a deletion.

    The intent was written only after the exact recorded staging object was
    verified, which already proved that no Miku rename happened; the writing
    process is gone, so the write outcome stays ``FAILED``. Only the disposition
    of the staging object is reconciled, under the identity bound by the intent:

    - the same object is still present: delete it by handle now (the existing
      intent covers it; no second intent is written) and record completion;
    - the name is absent: the deletion may have happened but cannot be
      attributed, so ``staging_deletion_unconfirmed`` is recorded and no
      ``staging_orphan_deleted`` is claimed;
    - a different object, or an uninspectable entry, is at the name: nothing is
      deleted and ``staging_deletion_unresolved`` is recorded.
    """
    # The cleanup identity bound by the intent (RA-2), not the commit-gate
    # identity: for a RESERVED attempt the commit gate never recorded one.
    expected = attempt.cleanup_staging_file_id
    if expected is None:
        # The intent transaction binds the identity atomically; its absence is
        # durable-state corruption, not a recoverable filesystem condition.
        raise RecoveryError(RecoveryFailure.INVALID_INPUT)
    inspected, staging = _inspect(workspace, attempt.parent_path, attempt.staging_name)
    deleted = False
    annotation: AttemptAnnotationReason | None
    if not inspected:
        annotation = AttemptAnnotationReason.STAGING_DELETION_UNRESOLVED
    elif staging is None:
        annotation = AttemptAnnotationReason.STAGING_DELETION_UNCONFIRMED
    elif file_identity_text(staging.identity) != expected:
        annotation = AttemptAnnotationReason.STAGING_DELETION_UNRESOLVED
    else:
        try:
            deleted = workspace.delete_recorded_staging(
                attempt.parent_path,
                attempt.staging_name,
                expected_identity=staging.identity,
            )
        except WorkspaceError:
            deleted = False
        annotation = None if deleted else AttemptAnnotationReason.STAGING_CLEANUP_FAILED
    _finalize(
        store,
        attempt,
        recovery_boot_id,
        AttemptOutcome.FAILED,
        staging_deleted=deleted,
        annotation_reason=annotation,
    )


def _reconcile_reserved(
    store: StateStore,
    workspace: RestrictedWorkspace,
    attempt: repositories.RecoveryAttemptRow,
    recovery_boot_id: str,
) -> bool:
    """Resolve RESERVED as FAILED; the commit gate never authorized a rename."""
    inspected, staging = _inspect(workspace, attempt.parent_path, attempt.staging_name)
    deleted = False
    annotation = None
    if not inspected:
        annotation = AttemptAnnotationReason.UNSAFE_STAGING_ENTRY
    elif staging is not None:
        deleted = _delete_with_intent(store, workspace, attempt, recovery_boot_id, staging)
        if not deleted:
            annotation = AttemptAnnotationReason.STAGING_CLEANUP_FAILED
    _finalize(
        store,
        attempt,
        recovery_boot_id,
        AttemptOutcome.FAILED,
        staging_deleted=deleted,
        annotation_reason=annotation,
    )
    return deleted


def _reconcile_commit_issued(
    store: StateStore,
    workspace: RestrictedWorkspace,
    attempt: repositories.RecoveryAttemptRow,
    recovery_boot_id: str,
) -> AttemptOutcome:
    """Classify a post-gate interruption by NTFS identity without re-execution."""
    expected = attempt.staging_file_id
    if expected is None:
        _finalize(store, attempt, recovery_boot_id, AttemptOutcome.INDETERMINATE)
        return AttemptOutcome.INDETERMINATE

    target_ok, target = _inspect(workspace, attempt.parent_path, attempt.target_name)
    if target_ok and target is not None and file_identity_text(target.identity) == expected:
        _finalize(store, attempt, recovery_boot_id, AttemptOutcome.COMMITTED)
        return AttemptOutcome.COMMITTED

    staging_ok, staging = _inspect(workspace, attempt.parent_path, attempt.staging_name)
    annotation = None
    if not staging_ok:
        annotation = AttemptAnnotationReason.STAGING_UNINSPECTED
    elif not target_ok:
        annotation = AttemptAnnotationReason.TARGET_UNINSPECTED

    if staging_ok and staging is not None and file_identity_text(staging.identity) == expected:
        deleted = _delete_with_intent(store, workspace, attempt, recovery_boot_id, staging)
        if not deleted:
            annotation = AttemptAnnotationReason.STAGING_CLEANUP_FAILED
        # The verified staging identity already proves that Miku's rename did not
        # happen. Cleanup failure never converts that certain outcome into a
        # committed one; the file is simply left for operator investigation.
        _finalize(
            store,
            attempt,
            recovery_boot_id,
            AttemptOutcome.FAILED,
            staging_deleted=deleted,
            annotation_reason=annotation,
        )
        return AttemptOutcome.FAILED

    _finalize(
        store,
        attempt,
        recovery_boot_id,
        AttemptOutcome.INDETERMINATE,
        annotation_reason=annotation,
    )
    return AttemptOutcome.INDETERMINATE


def _verify_live_committed(
    store: StateStore,
    workspace: RestrictedWorkspace,
    boot: BootState,
    prior_boot_id: str,
) -> int:
    """D-10: re-verify live COMMITTED target identities after an unclean boot."""
    annotations = 0
    for attempt in repositories.list_live_committed_attempts_for_boot(
        store, prior_boot_id=prior_boot_id
    ):
        expected = attempt.staging_file_id
        mismatch = expected is None
        if expected is not None:
            inspected, target = _inspect(workspace, attempt.parent_path, attempt.target_name)
            mismatch = (
                not inspected or target is None or file_identity_text(target.identity) != expected
            )
        if not mismatch:
            continue
        log_event(
            LogEvent.RECOVERY_ALERT,
            reason_code="committed_identity_mismatch",
            level=logging.ERROR,
        )
        if not repositories.has_committed_indeterminate_annotation(
            store, permit_id=attempt.permit_id
        ):
            repositories.audit_committed_identity_mismatch(
                store,
                recovery_boot_id=boot.boot_id,
                attempt_id=attempt.attempt_id,
                permit_id=attempt.permit_id,
            )
            annotations += 1
    return annotations


def recover_interrupted_boot(
    store: StateStore,
    workspace: RestrictedWorkspace,
    boot: BootState,
    *,
    registry: RegistryCleanup | None = None,
) -> RecoverySummary:
    """Reconcile durable evidence left by boots before ``boot``.

    Startup calls this after storage integrity, workspace-instance and tool
    fingerprint verification, and before any listener accepts connections. Any
    store or audit error propagates as a fail-closed startup error. Workspace
    access failure first classifies unfinished attempts conservatively, then
    raises ``RecoveryError`` so listeners still do not start.
    """
    if type(store) is not StateStore or type(workspace) is not RestrictedWorkspace:
        raise RecoveryError(RecoveryFailure.INVALID_INPUT)
    if type(boot) is not BootState:
        raise RecoveryError(RecoveryFailure.INVALID_INPUT)

    boot_rows = repositories.list_boots(store)
    unclean = tuple(
        row.boot_id for row in boot_rows if row.boot_id != boot.boot_id and row.ended_at is None
    )
    already_completed = repositories.recovered_boot_ids(store)
    to_reconcile = tuple(boot_id for boot_id in unclean if boot_id not in already_completed)

    for prior_boot_id in to_reconcile:
        repositories.audit_recovery_started(
            store, boot_id=boot.boot_id, prior_boot_id=prior_boot_id
        )

    cancelled, revoked = repositories.cancel_prior_boot_rows(store, boot_id=boot.boot_id)
    if registry is not None:
        registry.clear()

    attempts = repositories.list_unfinished_recovery_attempts(store, current_boot_id=boot.boot_id)
    intents = repositories.staging_deletion_intent_attempts(store)
    try:
        workspace.verify_recovery_access()
        workspace_available = True
    except WorkspaceError:
        workspace_available = False

    committed = 0
    failed = 0
    indeterminate = 0
    if not workspace_available:
        for attempt in attempts:
            _finalize(
                store,
                attempt,
                boot.boot_id,
                AttemptOutcome.INDETERMINATE,
                annotation_reason=(
                    AttemptAnnotationReason.STAGING_DELETION_UNRESOLVED
                    if attempt.attempt_id in intents
                    else None
                ),
            )
            indeterminate += 1
        raise RecoveryError(RecoveryFailure.WORKSPACE_UNAVAILABLE)

    for attempt in attempts:
        if attempt.phase not in (AttemptPhase.RESERVED, AttemptPhase.COMMIT_ISSUED):
            # The query excludes DONE rows. Anything else is storage corruption.
            raise RecoveryError(RecoveryFailure.INVALID_INPUT)
        if attempt.attempt_id in intents:
            # Checked before identity classification: a durable intent means an
            # earlier recovery already proved the rename did not happen.
            _reconcile_deletion_intent(store, workspace, attempt, boot.boot_id)
            failed += 1
        elif attempt.phase is AttemptPhase.RESERVED:
            _reconcile_reserved(store, workspace, attempt, boot.boot_id)
            failed += 1
        else:
            outcome = _reconcile_commit_issued(store, workspace, attempt, boot.boot_id)
            if outcome is AttemptOutcome.COMMITTED:
                committed += 1
            elif outcome is AttemptOutcome.FAILED:
                failed += 1
            else:
                indeterminate += 1

    annotations = 0
    for prior_boot_id in to_reconcile:
        annotations += _verify_live_committed(store, workspace, boot, prior_boot_id)

    try:
        scan_entries = workspace.scan_recovery_staging()
    except WorkspaceError:
        raise RecoveryError(RecoveryFailure.WORKSPACE_UNAVAILABLE) from None
    known_locations = repositories.all_attempt_staging_locations(store)
    already_reported = repositories.reported_staging_orphans(store)
    orphans = 0
    for entry in scan_entries:
        if (entry.parent_path, entry.name) in known_locations:
            continue
        file_id = file_identity_text(entry.identity)
        key = (entry.parent_path, entry.name, file_id)
        if key in already_reported:
            continue
        repositories.audit_staging_orphan_found(
            store,
            recovery_boot_id=boot.boot_id,
            parent_path=entry.parent_path,
            name=entry.name,
            size=entry.size,
            file_id=file_id,
        )
        orphans += 1

    for prior_boot_id in to_reconcile:
        repositories.audit_recovery_completed(
            store, boot_id=boot.boot_id, prior_boot_id=prior_boot_id
        )

    return RecoverySummary(
        unclean_prior_boots=unclean,
        reconciled_prior_boots=to_reconcile,
        cancelled_approvals=cancelled,
        revoked_permits=revoked,
        attempts_committed=committed,
        attempts_failed=failed,
        attempts_indeterminate=indeterminate,
        committed_mismatch_annotations=annotations,
        staging_orphans_found=orphans,
    )
