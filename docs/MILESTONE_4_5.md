# Milestone 4.5 — Crash Recovery and Reconciliation

Status: implemented on `milestone/m4.5`; not committed. The independent audit
(`Miku_M4_5_Independent_Security_Audit.md`, outside the repository) returned
**PASS WITH CONDITIONS** with findings M4.5-001 and M4.5-002, remediated in
section 9. The re-audit (`Miku_M4_5_Remediation_ReAudit.md`) returned **PASS WITH
CONDITIONS** with RA-1, RA-2 and RA-3, remediated in section 9.1. All of it is
pending genuinely independent review; M4.5 is **not** signed off. The M4.4 checkpoint parent is the signed-off
commit `1391a3762c101e4e3041b3d63eedc8a023dc4e90`.

## 1. Scope

M4.5 implements the spec 14 startup recovery flow for interrupted `write_file`
attempts. Production remains deny-all and does not gain permit execution. Recovery
is a trusted startup activity over durable state and the pinned workspace; it is not
a generic repair tool, not a retry mechanism and not an authorization path.

Implemented behavior:

- clean versus unclean boot detection from `boots.ended_at`;
- `boot_stopped` on normal gateway shutdown;
- `recovery_started` and durable `recovery_completed` markers;
- prior-boot `PENDING_APPROVAL -> CANCELLED/boot_changed` cleanup;
- prior-boot `ISSUED -> REVOKED/boot_changed` cleanup;
- per-attempt reconciliation of prior-boot `REDEEMING` attempts;
- `RESERVED` and `COMMIT_ISSUED` recovery classification;
- exact-handle staging deletion only after name/type/reparse/link/identity checks;
- unknown `.miku-stage-*` reporting without deletion;
- unclean-boot re-verification of live `COMMITTED` target identities (D-10);
- recovery annotations for uninspectable or uncleaned recorded staging evidence;
- recovery-before-listener startup integration and fail-closed startup errors.

## 2. NTFS identity-preservation proof

Spec 14.4 required empirical verification before using file identity for optimistic
`COMMITTED` classification. `tests/security/test_ntfs_rename_identity.py` uses a real
temporary Windows workspace and the production handle primitives (`open_child`,
`write_bytes`, `inspect_handle`, `rename_created`). It compares the exact tuple
`(volume_serial, file_index_high, file_index_low)` before and after
`FileRenameInformation` in both modes.

Result on the supported local NTFS backend:

| Rename mode | Result |
|---|---|
| `replace=False` | identity preserved exactly; post-rename name was the target |
| `replace=True` with an existing target | staging identity preserved exactly on the target; post-rename name was the target |

An earlier direct probe printed `(611032513, 1769472, 1706350)` before and after a
non-replacing rename and `(611032513, 720896, 1713580)` before and after a replacing
rename. The regression test does not depend on those machine-specific numbers.

Consequence: identity-based `COMMITTED` classification is implemented. This remains
strong evidence, not cryptographic proof. File-reference sequence reuse, power-loss
journaling behavior, filter drivers and in-place modification are outside the proof.

## 3. Recovery classification matrix

| Interruption point | Durable state before recovery | Filesystem evidence | Recovery classification | Verified by |
|---|---|---|---|---|
| Crash before reservation commits | `ISSUED` (transaction rolls back); no attempt | unchanged | `REVOKED/boot_changed` | real `os._exit` test |
| Crash after reservation, before staging creation | `REDEEMING/RESERVED` | no staging | `FAILED`, `recovery_no_rename` | real `os._exit` test |
| Crash during staging write | `REDEEMING/RESERVED` | recorded staging may exist | delete exact verified staging by handle; `FAILED` | real `os._exit` test |
| Crash after staging flush/inspection, before commit gate | `REDEEMING/RESERVED` | recorded staging exists | delete exact verified staging by handle; `FAILED` | real `os._exit` test |
| Commit-gate transaction interrupted/fails | `REDEEMING/RESERVED` after rollback | staging exists | delete verified staging; `FAILED` | real `os._exit` test and M4.4 audit-failure test |
| Crash after `COMMIT_ISSUED`, before rename | `REDEEMING/COMMIT_ISSUED` | staging identity equals recorded ID | delete verified staging; `FAILED` | real `os._exit` test |
| Crash immediately after rename, before post-rename inspection | `REDEEMING/COMMIT_ISSUED` | target identity equals recorded ID | `COMMITTED`, source `recovery` | real `os._exit` test |
| Crash after post-rename inspection, before final transaction | `REDEEMING/COMMIT_ISSUED` | target identity equals recorded ID | `COMMITTED`, source `recovery` | real `os._exit` test |
| Crash inside finalization transaction | transaction rolls back to `REDEEMING/COMMIT_ISSUED` | target identity equals recorded ID | `COMMITTED`, source `recovery` | real `os._exit` test |
| Neither target nor staging identity matches recorded ID | `REDEEMING/COMMIT_ISSUED` | no matching identity | terminal `INDETERMINATE`; no write, rename or retry | engine test |
| Workspace cannot be inspected | unfinished `REDEEMING` | unavailable | terminal `INDETERMINATE`; startup fails closed | engine test |
| Unknown `.miku-stage-*` entry | not linked to `(parent_path, staging_name)` of any attempt | present | `staging_orphan_found`; never deleted or renamed | engine test |

No interruption point is left without a tested classification in the supported
Windows/local-NTFS composition.

## 4. State, transaction and audit behavior

`storage/repositories.py` now has explicit recovery operations rather than generic
setters. `finalize_recovery_attempt` performs one `BEGIN IMMEDIATE` transaction per
attempt containing:

1. conditional attempt finalization to `DONE`;
2. conditional permit terminal transition;
3. optional `staging_orphan_deleted` — only after a separately committed
   `staging_deletion_intended` intent and an observed successful delete (section 9);
4. optional closed `attempt_annotated` event;
5. the execution outcome event;
6. the permit transition row;
7. terminal pending-content deletion.

An audit insertion failure rolls back all seven effects. The test proves the attempt
remains `REDEEMING/RESERVED`, the permit remains `REDEEMING`, no completion marker is
written, startup recovery fails closed, and a later unimpaired recovery can classify
the same evidence exactly once.

Terminal states are never rewritten. Live `COMMITTED` rows from the unclean boot are
only re-verified. A mismatch appends a recovery-sourced `execution_indeterminate`
annotation and a closed diagnostic alert while preserving the original terminal
`COMMITTED` state and history.

The only state-rule refinement is spec-driven: when the workspace itself cannot be
inspected, spec 14.3 requires every unfinished `REDEEMING` attempt — including a
`RESERVED` one — to become `INDETERMINATE`. The live executor repository path still
refuses `RESERVED + INDETERMINATE`; only recovery finalization can use that outcome.
This is documented in ADR-052.

## 5. Filesystem safety boundary

Recovery does not use path-based `os` filesystem operations. `RestrictedWorkspace`
exposes only narrow handle-relative operations for startup recovery:

- verify the pinned root identity;
- inspect one recorded file below a validated workspace-relative parent;
- delete one exact recorded staging file by handle after revalidating exact stored
  name, regular-file type, non-reparse status, one link and expected identity;
- enumerate the pinned tree without following reparse points.

Recovery never writes bytes, never calls `rename_created`, never re-executes the
operation and never treats a staging-looking name alone as ownership. Unknown orphan
audit metadata is limited to workspace-relative parent path, exact name, size and
file identity.

## 6. Startup ordering and production boundary

`server_cli.py` now opens the verified store before constructing the runtime server
and performs verified boot registration. The exact order is: single-instance lock →
`quick_check` and migration-row verification → audit-chain verification (pre-write)
→ pending migrations in one transaction, whose full in-transaction chain
verification must reproduce the pre-migration identity before COMMIT (RA-1) →
read-only chain verification of the committed store against the same identity →
checkpoint finalization → schema-object verification → workspace-instance
verification → tool-fingerprint verification → boot registration → recovery →
Starlette app creation → uvicorn. Recovery then runs before the Starlette app
is passed to uvicorn. Integration tests prove:

- recovery is invoked before the listener start function;
- a recovery failure returns exit code 2 and the listener function is never called.

Production composition remains `ToolExecutor(workspace)` with no `PermitGate`, no
`PermitService`, no Cedar selection, and no environment-variable bypass. The Cedar
import regression found during development was fixed by keeping the fingerprint
module's protected-tool catalog adapter-neutral; the production-composition test
again passes. Recovery does not enable protected writes.

Because recovery is a reviewed security-relevant implementation change,
`implementation.version` is `2`; the static tool manifest was regenerated and the
source tripwire baseline now includes `authorization/recovery.py`.

## 7. Test evidence

Focused suites currently established on this branch:

- `tests/security/test_ntfs_rename_identity.py`: 2 passed;
- `tests/security/test_recovery.py`: 14 passed;
- `tests/security/test_recovery_crashes.py`: 10 passed;
- `tests/integration/test_startup_recovery.py`: 2 passed;
- recovery-related storage/domain subset: 69 passed in the focused run;
- permit adversarial, refusal-audit and executor-audit suites: 87 passed;
- strict mypy: no issues in 46 source files;
- Ruff format and lint: clean;
- `uv lock --check` with uv 0.13.12: passed;
- `git diff --check`: passed;
- clean wheel build: passed;
- wheel installation smoke test: `miku` ran and reported the deny-all foundation status.

The full-suite result is reported in the final milestone message after the final
run. Six Windows symlink privilege skips are expected and must be reported as skips,
never as passes.

## 8. Known limitations and residual risk

- NTFS identity is strong evidence, not cryptographic proof. Sequence-number reuse
  is unlikely but not impossible.
- The target-content hash is not recomputed for recovery `COMMITTED`; in-place writes
  that preserve a file index cannot be detected by the identity check.
- Power loss can interleave NTFS journal durability and SQLite WAL durability in ways
  a process-crash test cannot reproduce. D-10 verification is implemented, but exact
  power-failure semantics remain a residual risk.
- The workspace scan fails closed when it cannot safely inspect entries. That can
  prevent startup until a trusted operator removes hostile or corrupted artifacts;
  this is deliberate fail-closed behavior, not automatic cleanup.
- Recovery audit completion is idempotent after success, but a crash in the middle of
  recovery can honestly produce another `recovery_started` event on retry. State
  transitions remain conditional and terminal.
- The recovery tests are Windows/local-NTFS-only. No POSIX recovery behavior is
  claimed.
- The audit chain remains unkeyed; it detects ordinary tampering within this trust
  model but is not a cryptographic remote-attestation mechanism.
- Production is still deny-all, so these tests exercise permit-capable isolated test
  compositions, not a production authorization enablement.

## 9. Independent-audit remediation (M4.5-001, M4.5-002)

### M4.5-001 — post-migration audit-chain verification

Root cause: `open_store` verified the chain before migrations and never again,
although migration 0002 rebuilds `audit_events`. The startup could therefore reach
workspace verification, boot creation, recovery and the listener without the
post-migration chain ever having been verified.

Fix: after pending migrations commit, `open_store` verifies the full chain again on
a fresh read-only connection before schema-object verification and before
returning. The pre-migration verification is kept, so nothing is ever written to a
store whose chain already failed. A failure is diagnostics-only
(`audit_chain_invalid`), raises `StoreError`, and `server_cli` exits 2 before any
boot row, recovery or listener. No schema or migration change.

### M4.5-002 — write-ahead staging deletion

Root cause: recovery deleted the verified staging file before the finalization
transaction that carried `staging_orphan_deleted`; an audit failure rolled back the
record but could not roll back the deletion.

Protocol now:

| Step | Durable effect | Failure here |
|---|---|---|
| 1. verify exact recorded staging object by handle | none | unsafe entry → annotated, never deleted |
| 2. `staging_deletion_intended` + identity bound to attempt | one transaction | nothing deleted; startup fails closed |
| 3. delete by handle (unchanged re-checks) | file removed | `staging_cleanup_failed`, no deletion claimed |
| 4. attempt `FAILED` + `staging_orphan_deleted` + outcome | one transaction | startup fails closed; intent retained |

Reconciliation of an unfinished attempt carrying an intent (always `FAILED`, since
the intent proves no rename happened):

| Object at recorded name | Action | Recorded |
|---|---|---|
| same identity as the intent | delete by handle now (no second intent) | `staging_orphan_deleted` |
| absent | nothing | `staging_deletion_unconfirmed`; no deletion claimed |
| different identity, reparse, multi-link or uninspectable | nothing deleted | `staging_deletion_unresolved` |
| workspace unavailable | spec 14.3 `INDETERMINATE` | `staging_deletion_unresolved` |

The identity is bound to the attempt in the intent transaction through the
dedicated write-once column `cleanup_staging_file_id` (section 9.1, RA-2); it equals
the commit-gate `staging_file_id` for `COMMIT_ISSUED` and leaves `staging_file_id`
NULL for `RESERVED`. The three new reasons are closed `AttemptAnnotationReason`
values inside the existing `attempt_annotated` event, so no event type was added.

Remaining limit: NTFS and SQLite cannot commit atomically together. A crash or audit
failure between a successful delete and its completion record leaves the deletion
recorded only as `staging_deletion_unconfirmed` — honest, but not proof of who
removed the file.

### Remediation tests

- `tests/storage/test_post_migration_chain.py` (6): exact order
  `verify_chain → apply_migration_2 → verify_chain`; no redundant verification
  without a migration; injected post-migration failure refuses the store and
  releases the lock; a migration that corrupts chained bytes is refused after it
  commits; diagnostics-only reporting with no audit append; a valid migrated store
  opens with its chain byte-identical.
- `tests/integration/test_startup_recovery.py` (+2): the full migrated-store startup
  order through integrity, recovery, app creation and uvicorn; a post-migration
  chain failure exits 2 before integrity verification, recovery, app creation and
  uvicorn.
- `tests/security/test_recovery_deletion_intent.py` (12): A intent-audit failure
  deletes nothing (both phases); B real `os._exit` after intent, before delete,
  reconciled by deletion (both phases); C completion-audit failure retains the
  intent and reconciles as unconfirmed without a second delete; D real `os._exit`
  immediately after delete (both phases); E replacement object and hard-linked
  object are never deleted (unresolved); F repeated interrupted recovery and
  multiple unclean boots with no duplicate effects, no lost intent, and an
  idempotent final rerun.
- `test_failed_staging_cleanup_is_annotated_atomically_and_not_hidden` now asserts
  the intent annotation followed by `staging_cleanup_failed` and no deletion claim
  (previously exactly one annotation; the intent is new required evidence).

Negative control: the 20 new remediation tests were also run against an unmodified
copy of the pre-remediation tree: 18 of the 20 failed there. The 2 that passed are
the intended controls (no redundant verification without a migration; a valid
migrated store opens unchanged), as did the 2 pre-existing startup tests.

### 9.1 Re-audit conditions RA-1, RA-2, RA-3

**RA-1 — audit-chain identity across migration.** Root cause: the pre-migration
verification result was discarded, and `verify_chain` alone cannot detect that the
newest events are missing; the reviewer reproduced acceptance of a migration that
dropped the last two of five events and of one that deleted all events. Fix (ADR-052
RA amendment): the identity (event count, head hash) from the full pre-write
verification is bound into the migration transaction, a full in-transaction
verification must reproduce it before COMMIT (otherwise ROLLBACK), a durable
`store_meta['migration_audit_identity']` checkpoint commits with the batch, the
committed store is verified read-only against it, and only then is the checkpoint
removed. A start that finds a checkpoint must prove it before doing anything else,
so a failed or interrupted post-migration verification is never forgotten.

**RA-2 — separate cleanup identity.** Root cause: the first remediation stored the
recovery cleanup identity of `RESERVED` attempts in `staging_file_id`, giving one
column two meanings contrary to spec §8. Fix: migration
`0003_cleanup_staging_identity.sql` adds `cleanup_staging_file_id` with four
required triggers (NULL on insert; write-once; settable only while unfinished; equal
to `staging_file_id` whenever both exist). `staging_file_id` is again written only
by the commit gate.

| Column | Written by | When | Read by |
|---|---|---|---|
| `staging_file_id` | `commit_gate` (P5) | `RESERVED → COMMIT_ISSUED` | recovery `COMMIT_ISSUED` classification, D-10, live post-rename check |
| `cleanup_staging_file_id` | `record_staging_deletion_intent` | with the `staging_deletion_intended` annotation, attempt still unfinished | reconciliation of an attempt carrying an intent |

**RA-3 — added adversarial tests** (all real SQLite and NTFS; crashes are real
`os._exit` child processes): workspace unavailable with a pending intent
(`INDETERMINATE` + `staging_deletion_unresolved`, nothing deleted, fail-closed,
consistent on repeat); a directory and an NTFS junction at the recorded name under
an intent (never deleted or followed; parent, sibling and outside canaries intact);
a crash inside the uncommitted intent transaction (rolled back: no intent, no
cleanup identity, file intact; next recovery proceeds once); and
`staging_cleanup_failed` reached on a later startup (fault-injected `False` and
`WorkspaceError`, plus a real deny-DELETE ACE, which in this environment makes the
object uninspectable and therefore yields `staging_deletion_unresolved`). Cleanup
failure keeps the approved semantics: annotated, attempt `FAILED`, startup
continues; it does not fail closed because spec 14.3 requires reporting, not
refusal.

New and changed tests:

- `tests/storage/test_post_migration_chain.py` (20): RA-1 cases A–K including a
  genuinely valid same-length substitute chain (F), real `os._exit` crashes inside
  the migration transaction, after COMMIT and before checkpoint finalization (I),
  durable refusal across repeated restarts after a post-commit shortened chain (H),
  malformed checkpoint, and lock release on every refusal.
- `tests/integration/test_startup_recovery.py` (6): updated order including
  migration 3 and the in-transaction verification; a truncating migration and a
  durable checkpoint mismatch each keep the gateway offline.
- `tests/security/test_recovery_identity.py` (24): RA-2 identity invariants, trigger
  enforcement, repeated recovery, COMMITTED/D-10 identity use, M4.4-schema store
  migration preserving identities, state and audit history; RA-3 A–D.
- `tests/security/test_recovery_deletion_intent.py`: assertions now distinguish the
  commit-gate and cleanup identities.
- Migration-version updates required by migration 0003 in `test_database.py`,
  `test_diagnostic_propagation.py` and `test_migration_rebuild.py` (fault-injection
  migrations renumbered 3 → 4; expected applied versions now include 3).
- `test_post_migration_chain.py` no longer expects a history-corrupting migration to
  commit (it is now rolled back), and `make_v1_store` no longer calls
  `monkeypatch.undo()`.

## 10. Next milestone

M4.6 may build on the recovery boundary only after independent review of this branch.
No M4.6 feature is implemented here.
