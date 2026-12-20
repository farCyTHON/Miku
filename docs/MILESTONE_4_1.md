# Milestone 4.1 — Durable SQLite State Store & Audit Chain

Date: 2026-12-13. Scope: the durable store, migration `0001`, transition
enforcement, transactional admission mechanics, lazy expiry, append-only audit
chain and startup verification of `docs/MILESTONE_4_SPEC.md` (sections 8, 12 and
the store part of 14). **M4.2–M4.5 have not started.** There is no approval
creation (A1/A1′), no pending caps, no pending-content DPAPI wiring, no permit
issuance service, no redemption through MCP, no `ToolExecutor` integration, no
filesystem commit gate, no operator control plane, no automatic approval and no
boot reconciliation. Production still composes `DenyAllPolicyEngine`, and the
store is not wired into application startup at all.

## 1. Storage package boundary

`src/miku/storage/` is independent of the MCP transport, Starlette/Uvicorn, the
Cedar policy runtime, the native filesystem implementation, `ToolExecutor` and
the (future) operator control plane:

| Module | Responsibility |
|---|---|
| `database.py` | Location validation, instance lock, connection hardening, migrations, startup verification, `StateStore` with explicit `write_tx` boundaries |
| `repositories.py` | One typed function per legal transition; transactional admission; lazy expiry; sweep. No generic state setter |
| `migrations/0001_initial.sql` | Versioned schema, triggers, partial unique indexes |
| `_win32.py` | Exclusive-file-lock instance enforcement, NTFS/local-path validation, owner-only DACL verification (ctypes) |
| `protection.py` | DPAPI user-scope protect/unprotect primitive with entropy binding |
| `errors.py` | Closed `StoreFailure` codes; raw sqlite/OS errors never escape |

`src/miku/audit/chain.py` implements the audit event model, canonical
representation, hash-chain append and full verification. It reuses
`canonical.audit_event_digest` / `canonical.audit_genesis_digest` — no additional
hashing formats exist.

## 2. Schema (migration 0001)

Tables: `schema_migrations`, `store_meta`, `boots`, `workspace_registry`,
`tool_fingerprints`, `operators`, `operator_sessions`, `approval_requests`,
`pending_contents`, `permits`, `execution_attempts`, `permit_state_edges`,
`approval_state_edges`, `attempt_phase_edges`, `audit_events`,
`permit_transitions`. All tables are `STRICT`.

Key constraints:

- **Partial unique indexes**: `one_pending_per_intent` on
  `approval_requests(session_id, intent_hash) WHERE state = 'PENDING_APPROVAL'`;
  `one_active_permit_per_intent` on `permits(session_id, intent_hash)
  WHERE state IN ('ISSUED','REDEEMING')`. These make duplicate active admission
  states impossible even under a bypassed Python layer.
- **Permit/approval binding**: `permits.approval_id` is `UNIQUE` and references
  `approval_requests`; `execution_attempts.permit_id` is `UNIQUE` — at most one
  redemption attempt per permit, enforced structurally.
- **TTL invariants**: `CHECK (expires_at = created_at + 240000)` on approvals and
  `CHECK (expires_at = issued_at + 120000)` on permits match the M4.0 domain
  constants exactly.
- **Approval decision invariant** (implementation correction, ADR-040):
  `(state IN ('APPROVED','REJECTED')) = (decided_at IS NOT NULL)`. `EXPIRED` and
  `CANCELLED` are system transitions and never carry `decided_at`.
- **Attempt/outcome invariant**: `(phase = 'DONE') = (outcome IS NOT NULL)`.
- **No plaintext secrets**: `permits` stores `secret_hash` only. No column for a
  plaintext permit secret exists anywhere in the schema.
- `pending_contents` holds the blob and its digest per approval (the table is
  schema foundation for M4.3; M4.1 has no production write path into it).

### Triggers (defense in depth)

32 triggers enforce, at the database level, independent of the Python layer:

- initial-state purity (inserts only into the correct start states);
- transition-edge validity on every state/phase update, driven by the seeded
  edge tables — illegal jumps, terminal-state exits and consumed-permit
  resurrection (`EXPIRED`/`COMMITTED`/… → `ISSUED`) are all rejected;
- immutability of binding/identity columns after insert;
- write-once `staging_file_id`;
- permit/approval consistency on insert (a permit requires an `APPROVED`
  approval with matching binding fields);
- append-only audit: no `UPDATE`/`DELETE` on `audit_events`, and inserts must be
  contiguous (`seq = max(seq) + 1`);
- no deletion of approvals, permits, attempts or boots;
- edge tables are sealed after initialization.

Startup verification requires the exact presence of every required trigger, so a
tampered store that dropped one is refused even if the chain itself verifies.

## 3. Migration mechanism

Migrations are `(version, resource)` pairs in `database.MIGRATIONS`, applied in
order inside one `BEGIN IMMEDIATE` transaction together with the version row
(script SHA-256 over LF-normalized bytes — ADR-040), the domain-derived edge
seeds and store meta (including the `audit_genesis` digest bound to the random
`store_id`). `sqlite3.executescript` is deliberately not used because it commits
any open transaction first; a custom splitter keeps trigger bodies intact, so a
failed migration rolls back atomically and leaves no partial schema. Edge rows
are generated from `APPROVAL_TRANSITIONS` / `PERMIT_TRANSITIONS` /
`ATTEMPT_TRANSITIONS` — there is no hand-maintained duplicate list.

For an existing database, startup verifies (read-only) that applied migrations
are contiguous from version 1, every row matches a known migration's hash, and
no unknown or higher version exists. Hash mismatch, gaps or future versions fail
closed as `store_schema_mismatch`. Missing later migrations are applied in one
transaction only after quick-check, migration verification and full chain
verification have already passed.

## 4. Transaction boundaries

Every repository operation is exactly one `BEGIN IMMEDIATE … COMMIT` unit of
work through `StateStore.write_tx`; any exception rolls back. Connections are
per-operation (never shared), autocommit-mode with `foreign_keys=ON`,
`trusted_schema=OFF`, `recursive_triggers=OFF`, `secure_delete=ON`,
`journal_mode=WAL`, `synchronous=FULL` and a 2-second busy timeout. Transactions
are never held open across filesystem I/O.

The atomicity rule holds per operation: the state mutation and its audit event
are inserted in the same transaction, so either both commit or neither does.
Refusals are the one deliberate exception by design (ADR-040):
`permit_unavailable` and `revoke_too_late` are not audits of rolled-back
transitions — no transition was attempted — they are the durable evidence of the
refusal itself, committed in their own transaction while the state stays
untouched.

## 5. State-transition enforcement

Implemented primitives (`repositories.py`), each enforcing exactly-one-row
conditional updates (`rowcount != 1` → rollback + `illegal_transition`):

- **Approvals**: `expire_approval` (A4, conditional on `expires_at <= now`),
  `cancel_approval` (A5, closed `CancelReason`); both delete pending content in
  the same transaction. Approval creation (A1) and operator decisions (A2/A3)
  are **not implemented** — they are M4.3.
- **Permits**: `reserve_permit` (P1: conditional `ISSUED → REDEEMING` matching
  permit, boot, deadline, secret hash and intent hash, plus attempt-row insert),
  `commit_gate` (P5: attempt `RESERVED → COMMIT_ISSUED`, requires the permit
  still `REDEEMING` for the same boot), `finalize_attempt` (P6/P7/P8: attempt →
  `DONE` with the outcome legality decided by the domain `check_attempt_outcome`
  — `RESERVED` may only end `FAILED`; the permit transitions to the matching
  terminal state in the same transaction), `expire_permit` (P2, only `ISSUED`
  and only when due — a `REDEEMING` permit never expires lazily), `revoke_permit`
  (P3/P4: `ISSUED` directly; `REDEEMING` only while its attempt is `RESERVED`,
  finalizing the attempt as `DONE/FAILED/revoked` atomically; past the commit
  gate the refusal is audited `revoke_too_late`).
- **Admission**: `decide_admission` is the storage-level enforcement of spec
  7.6 inside one `BEGIN IMMEDIATE`: lazy expiry of the pair's due approvals and
  permits first (each transitioned row audited in the same transaction), then a
  consistent read of the pending/active state, then the domain `admission_for`
  as the sole decision authority. It returns `RETURN_PENDING_APPROVAL` (with the
  `approval_request_deduplicated` audit), `REDEEM_ISSUED_PERMIT`,
  `OPERATION_IN_PROGRESS` (with the `permit_unavailable` audit) or
  `CREATE_APPROVAL` as a bare license — **no approval row is ever created**,
  because creation is M4.3. A pending approval coexisting with an active permit
  fails closed as `state_invariant_violated`.
- **Sweep**: `sweep_expired` expires every due approval/permit in one
  transaction, each transition audited; terminal rows are untouched.

The expiry boundary is inclusive everywhere: `now_ms >= expires_at` means
expired; reservation requires `expires_at > now`.

## 6. Audit chain

Construction (spec section 12): `store_meta.audit_genesis` is
`audit_genesis_digest(store_id)` for the random per-store UUID. Each event binds
`seq`, `event_id`, `at`, `boot_id`, `event_type`, `actor_kind`, optional
`actor_id`/`approval_id`/`permit_id`/`request_id` and the canonical MJ1 payload
into one document; the event hash is `audit_event_digest(prev_hash, document)`
over the raw previous-hash bytes and canonical event bytes. Payloads are closed
strict models per event type — no free text, no secrets. Sequence numbers are
contiguous from 1, enforced by trigger.

`verify_chain` re-reads everything and checks: genesis matches the store id,
sequences are contiguous, each `prev_hash` links to the predecessor, every
payload validates against its closed model **and** reproduces its stored
canonical bytes exactly (enum fields validate by value; any type drift fails
closed as `payload_invalid` — ADR-040), and every event hash recomputes.
Verification never writes: it runs on a read-only connection.

Truncation caveat (ADR-040): a truncated tail still verifies as a valid prefix —
the chain is only as strong as the independent knowledge of its head. Startup
therefore surfaces the verified head hash through `ChainVerification` for the
reconciliation logic (M4.5) that will compare it against the state the chain
must cover.

## 7. Startup verification and corruption behavior

`open_store` order: location validation (absolute, no `..`, no UNC) → private
directory creation if missing → NTFS/local validation → owner-only DACL check →
single-instance exclusive file lock → then, for an existing database,
read-only quick-check, migration verification, foreign-key check and full
chain verification **before
any write connection is opened**; trigger/edge verification follows (also
read-only). Finally the database file's own DACL is verified.

If any integrity check fails: the original files are preserved byte-identically
(tests assert this), nothing is repaired or rewritten, no `audit_verify_failed`
event is appended to a corrupted chain, and the failure is reported only through
the diagnostics channel (`store_integrity_failure` with the closed failure code
and failing sequence — never native messages or paths). Because M4.1 does not
wire the store into application startup, "no listeners start" is structural:
`open_store` raising is the only way the store can be obtained.

## 8. Windows platform behavior

Verified empirically on Windows (see `tests/storage/test_database.py`):

- **Path validation**: relative paths, `..` segments and UNC paths are rejected
  before any filesystem access.
- **NTFS/local restriction**: `GetVolumeInformationW` must report NTFS on a
  fixed local drive; anything else fails `unsafe_state_location`.
- **Ownership and DACL**: the object owner must be the current user (or the
  `OWNER RIGHTS` pseudo-SID pattern with verified ownership); every DACL entry
  must be an allow for the user, SYSTEM or Administrators — any other trustee,
  any deny entry, a missing DACL or any query failure fails closed. The check
  correctly distinguishes a private user temp directory (accepted) from
  `C:\Windows\System32` (rejected).
- **Single instance**: an exclusive Windows file lock on `miku.lock` in the
  state directory, acquired with `CreateFileW` using share mode 0 and held for
  the lifetime of the process; a second `open_store` fails `store_locked`
  deterministically, including across processes; release re-acquires cleanly.
  The operating system closes the handle when the owning process terminates —
  including on a crash or kill — so no abandoned-lock recovery is needed.
- **DPAPI primitive** (`protection.py`): user-scope `CryptProtectData` with
  caller-supplied entropy (minimum 32 bytes, enforced as key material); the
  blob never contains plaintext; unprotect with wrong entropy fails closed.
  This is the D-6 primitive only — pending-content column integration is M4.3.

## 9. Scope reconciliation (what M4.1 is not)

| Function | Classification |
|---|---|
| `register_boot` | Storage primitive (row + audit). Deriving trusted identity values and reconciliation is M4.2/M4.5 |
| `expire_approval` / `cancel_approval` | A4/A5 transition primitives — required M4.1 repositories |
| `reserve_permit` / `commit_gate` / `finalize_attempt` | P1/P5/P6–P8 transition primitives without executor wiring — required M4.1 repositories |
| `expire_permit` / `revoke_permit` | P2/P3/P4 primitives — required M4.1 repositories |
| `decide_admission` | Storage-level transactional enforcement of spec 7.6 — explicitly required by the M4.1 instructions; returns decisions only and never creates rows |
| `sweep_expired` | Lazy-expiry mechanic — explicitly required by the M4.1 instructions |

Deferred and absent: A1/A1′ approval creation, the 8-per-session and 64-global
pending caps, pending-content DPAPI encrypt-on-write/decrypt-on-read, permit
issuance, redemption through MCP, `ToolExecutor` integration, the filesystem
commit gate, the operator API, automatic approval and boot reconciliation.

## 10. Platform limitations (unchanged, documented)

- DPAPI user scope does not protect pending content from the same Windows user
  (D-6); it protects against other users and offline disk access.
- Owner-only ACL verification trusts the Windows object-owner and DACL query
  APIs; a same-user process with sufficient privileges can rewrite DACLs. This
  is the documented D-6 boundary, not a new limitation.
- The single-instance file lock excludes only processes that open the same
  canonical state-directory path through `open_store`; it does not replace
  the transactional defenses, which is why conditional updates and partial
  unique indexes are tested cross-process independently.

## 11. Verification summary

Final quality gates (all on Windows, Python 3.14 venv):

| Gate | Result |
|---|---|
| Full pytest | **1081 collected: 1075 passed, 0 failed, 6 skipped** |
| Storage tests | 81 passed |
| Audit-chain/atomicity tests | 21 passed |
| Production-composition tests | 6 passed |
| `mypy --strict src` | Success, no issues in 34 files |
| `ruff format --check .` | 93 files already formatted — clean |
| `ruff check .` | All checks passed |
| `uv lock --check` | Passed (isolated uv 0.x; lockfile unmodified) |

The 6 skips are the pre-existing Windows symlink tests in
`tests/security/test_workspace.py` (symlink privilege/Developer Mode
unavailable) — unchanged since M3.3.
