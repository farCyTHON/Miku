# Milestone 4.6.3 — Empirical Security Validation Report

**Date:** 2026-12-20. **Verdict: COMPLETE** — with the limitations of §11. All evidence below exercises the real production composition shape: genuine `CedarPolicyEngine` (not a test-double policy), the `DeferredPermitGate` initialized exactly once with a real `PermitService`, real `RestrictedWorkspace` on NTFS, and a real SQLite store with the genuine audit chain.

## 1. What was inspected

Before writing any test, the actual execution paths were traced at source level:

- `ToolExecutor.execute` read/write paths, including the exact position of `authorize()` inside `RestrictedWorkspace._execute` (the pre-I/O re-evaluation callback the workspace invokes immediately before touching file data).
- `repositories._append_executor_events` — the single durable boundary for executor-path audit: its return means the `BEGIN IMMEDIATE` write transaction **committed** (the `store.write_tx` context manager commits at exit).
- `PermitService.approve` — the genuine operator approval transition, callable in-process with correct echo digests exactly as the control plane's `post_approve` handler does.
- Approval/permit TTL constants (`domain/permits.py:53-56`: 240 s / 120 s — verified, not assumed).
- The documented duplicate-call semantics in `EXECUTION_PERMITS.md` — needed to distinguish correct behavior from defects during concurrency testing.
- The recovery cancellation semantics and their existing executor-level coverage.
- `docs/EXECUTION_PERMITS.md` invariant list, spec sections 12.x/13.x.

A stale docstring defect was found during inspection: `service.py` still carried the retired I12 sentence ("Production composition never injects a gate") — corrected; see §8.

## 2. What was tested — the composition under test

`tests/cedar_runtime_support.py` builds the production composition shape exactly as `server_cli` does: real engine first (its validated revision), boot verification recording exactly that revision, `PermitService` against the verified `BootState`, executor wired through the `DeferredPermitGate`. The only test-quality differences from production are the fixture policy text and in-process construction. No production bypass, no test seam, no direct permit-row insertion anywhere.

## 3. Failure-injection methodology and results (Section 1)

`tests/security/test_cedar_audit_ordering.py` — 15 tests, all passing.

**Ordering proof methodology.** Two independent real boundaries were instrumented by pass-through proxies (every call still executes for real): `repositories._append_executor_events` (return ⇒ audit transaction committed) and `RestrictedWorkspace._list_files`/`_read_file` (entry ⇒ filesystem data about to be touched). Results:

- Authorized `read_file`: ≥3 audit commits (request_received, initial policy_decided, pre_io policy_decided) are durable before the first filesystem read starts; the event immediately preceding the read is always a completed audit commit.
- Authorized `list_files`: same ordering proven.
- Denied reads/listings (including the explicit-forbid secret file overriding a directory permit): zero filesystem operations occur — verified at the `_read_file`/`_list_files` boundary, not by mocking.

**Failure injection** — real `StoreError`s raised at the genuine persistence boundary, phase-selective so the targeted step is genuinely reached:

| Injected failure | Result |
|---|---|
| initial policy_decided audit fails | `audit_unavailable`/`store_unavailable`; no fs op; no content |
| pre_io audit fails (read) | `audit_unavailable`; no fs op; no content |
| pre_io audit fails (listing) | `audit_unavailable`; no fs op; no entries |
| request_received audit fails | request dies before policy evaluation |
| write_tx cannot begin (commit-layer failure) | fails closed |
| denial-path audit itself fails | surfaces `audit_unavailable` — never converts to execution or misleading success |

No defect found in this area: every failure mode already fails closed.

## 4. Concurrent execution results (Section 2)

`tests/security/test_cedar_concurrency.py` — 8 tests, all passing, verified stable across 3 consecutive full runs. 8 barrier-synchronized threads per scenario; all correctness assertions on durable state and exact outcomes, none on timing.

- **Concurrent authorized reads/listings**: all succeed; `request_received` count exactly equals the request count (no lost audit); chain valid.
- **Concurrent denied reads**: all deny with `policy_denied`; denial audit complete; chain valid.
- **Concurrent identical write requests**: exactly one pending approval (dedup admission rule); all racers receive the same approval id; nothing written.
- **Concurrent redemption race** (one issued permit, 8 simultaneous redemptions): exactly one `WriteReceipt`; file contains exactly the winner's content; permit terminal state exactly `COMMITTED`; losers surface only non-executing outcomes — `permit_unavailable`/`operation_in_progress` during the race, or `approval_required` (a *new* approval) after the permit turns terminal. This matches the documented semantics in `EXECUTION_PERMITS.md` "Duplicate calls" exactly, verified against the document before acceptance.
- **Concurrent distinct writes**: independent approvals bounded by the per-session cap (8); excess refuses with `approval_queue_full`; nothing executes.
- **Mixed allow/deny concurrency**: neither starves nor leaks; chain valid.
- **Sustained load** (3 rounds × 8 concurrent reads): exact event counts; chain verifies.

**Empirical findings during development** (both test artifacts, not implementation defects — documented honestly):
1. Post-consumption identical repeats produce `ApprovalRequiredError` for a **new** approval. Initial probe suggested a re-execution defect; careful reading of `EXECUTION_PERMITS.md` lines 73-80 proved this is the documented, correct behavior ("after a terminal permit … an identical call creates a new approval that a human must decide"). A corrected sequential probe confirmed: no re-execution occurs, and the new approval id differs from the consumed one.
2. Terminal permit state is `COMMITTED` (not the informal "consumed"); assertion tightened to the exact documented state machine value.

## 5. Approval lifecycle results (Section 3)

`tests/security/test_cedar_approval_lifecycle.py` — 10 tests, all passing. The harness invokes the genuine `PermitService.approve` with echo digests read from the approval row — the same logic the control plane invokes. No listener, no bypass, no direct permit insertion.

1. Full lifecycle: write requires approval → nothing written → genuine approval → identical repeat redeems → write executes → permit `COMMITTED` → chain valid. ✓
2. Replay after consumption: new approval required, never re-executes (verified by external tamper detection — file keeps tampered content). ✓
3. Modified content cannot redeem: independent new approval; nothing written. ✓
4. Modified path cannot redeem: refused; nothing written. ✓
5. Echo mismatch: genuine `ApprovalServiceError`; approval remains `PENDING_APPROVAL`; nothing written. ✓
6. Expired permit (wall-clock advance past 120 s at the redemption boundary): `permit_unavailable`, permit transitions `ISSUED`→`EXPIRED`, nothing written, chain valid. ✓
7. Expired approval (past 240 s): cannot be approved. ✓
8. Cedar-denied write: no approval row is ever created. ✓
9. Pending approval is not execution authority: no file, not even staging residue in the target directory. ✓
10. TTL constants verified as the documented fixed values 240/120. ✓

Restart cancellation/revocation: see §6.

## 6. Cedar-configured restart/recovery results (Section 4)

`tests/integration/test_cedar_restart.py` — 6 tests, all passing. Real `server_cli.main()` startup with a valid Cedar bundle; `uvicorn.run` stubbed to return (no listener) so each invocation is one complete boot.

- **Two sequential boots**: distinct boot identities, both recording exactly the validated engine revision; recovery-before-listener ordering proven in *both* boots (probe events exactly `["recovery", "uvicorn"]`).
- **Changed policy**: editing the bundle between restarts produces the expected different revision in the second boot row.
- **Recovery failure injection** in Cedar mode: startup returns 2, the listener never starts.
- **End-to-end interrupted-boot test**: genuine pending approval + genuine issued permit created by the real admission/approval transactions, then closed without `close_boot` (the crash state). The Cedar-configured production startup recovery cancelled the approval (`CANCELLED`/`boot_changed`), revoked the permit (`REVOKED`), emitted `approval_cancelled`/`permit_revoked` audit events, and the chain verifies with exact event counts.
- **Post-restart redemption impossible**: the pre-restart permit is `REVOKED`; the file was never written.
- **Corrupted database file** (first 100 bytes zeroed): startup refuses closed with rc 2 before even recovery runs.

## 7. Denial-path audit results (Section 5)

Covered in `test_cedar_audit_ordering.py` (6 of its 15 tests). Event semantics per the existing audit model — no new event types invented: a denied read/listing produces durable `request_received` + `policy_decided` (effect `deny`, phase `initial`) records; no `pre_io` phase is reached because evaluation precedes admission. Verified: operation denied, zero filesystem operations at the data boundary, denial payload present in the durable record, chain valid, and failure of even the denial record itself fails closed as `audit_unavailable`.

## 8. Bugs discovered and fixes made

**One documentation defect in a security-reviewed file:** `src/miku/authorization/service.py` still carried the retired I12 sentence in the `ToolExecutor` docstring ("Production composition never injects a gate") — missed in M4.6.2 when the `PermitGate` protocol docstring was corrected. Fixed to reference ADR-055. Documentation-only change: no executable behavior altered, `implementation.version` stays 2, manifest untouched. The tripwire was re-baselined for `service.py` with the reason documented in the tripwire comment block (the reviewed set was already correctly expanded in M4.6.2; no further expansion was needed).

**No implementation defects were discovered.** Every unexpected test result during development was traced to a test artifact (stale monkeypatch chaining, incorrect state-value strings in new test code, a flawed manual probe) and corrected in the tests — never by weakening expectations.

## 9. Changed-file list

**Production source (documentation-only):**
- `src/miku/authorization/service.py` — stale I12 docstring sentence corrected.

**Test infrastructure (new):**
- `tests/cedar_runtime_support.py` — real-Cedar production-shape composition builder.
- `tests/security/test_cedar_audit_ordering.py` — 15 tests (Sections 1+5).
- `tests/security/test_cedar_concurrency.py` — 8 tests (Section 2).
- `tests/security/test_cedar_approval_lifecycle.py` — 10 tests (Section 3).
- `tests/integration/test_cedar_restart.py` — 6 tests (Section 4).

**Test infrastructure (modified):**
- `tests/integrity/test_tripwire.py` — service.py re-baseline with documented justification.

**Docs:** this report. Nothing else; no production logic changed; nothing committed or pushed.

## 10. Full quality-gate results

Windows 11, Python 3.14, symlink privilege available (consistent with the M4.5/M4.6.2 environment):

- **Full pytest suite: 1,542 passed, 0 failed, 0 skipped** — exact reconciliation against the M4.6.2 baseline of 1,503: +15 (ordering/denial) +8 (concurrency) +10 (lifecycle) +6 (restart) = 1,542. No other count changes; zero skips expected in this privilege-enabled environment (privilege-less machines should expect the 6 documented platform skips).
- `ruff format --check`: 159 files clean.
- `ruff check`: clean.
- `mypy --strict src/miku/`: 48 source files clean.
- `uv lock --check`: consistent; no dependency changes.
- `git diff --check`: clean.
- Concurrency suite additionally run 3× consecutively for flake resistance: 8/8 each time.

## 11. Remaining limitations and risks

1. **Operator approval surface still absent.** The lifecycle proof invokes `PermitService.approve` in-process — the genuine transition logic — but no control-plane listener exists in production, so writes remain practically impossible in deployment. This is a feature gap, not a security gap (fail-closed direction).
2. **Instrumentation boundaries are honest but not atomic.** The ordering proof records at the persistence-boundary return and the data-touch entry; it cannot observe inside the native syscall itself. This is inherent to black-box empirical testing and is documented in the test module header.
3. **Concurrency scale.** Tests use 8 threads; the composition is single-process SQLite, so `BEGIN IMMEDIATE` serialization is the core mechanism. Cross-process concurrency is out of scope by design (single-instance store lock).
4. **MCP-transport-level end-to-end** (HTTP request → tool result) with a Cedar composition is exercised in the pre-existing `test_cedar_authorization.py` gateway tests; this milestone adds the missing runtime-failure/concurrency/restart dimensions at the composition level rather than re-testing transport.
5. **Crash-during-write windows** (INDETERMINATE classification, staging reconciliation) are covered by the M4.5 recovery suite, which remains green; this milestone verified the Cedar-configured restart path specifically.

## Verdict

**COMPLETE.** Every required property — audit-before-side-effect ordering, failure-injection fail-closed behavior, concurrent integrity, the full approval lifecycle, Cedar-configured restart/recovery, and denial-path audit completeness — now has convincing empirical evidence against the real production composition shape. M4.6 (production Cedar authorization) is empirically validated; the remaining milestone-series work is the operator approval surface, which is outside M4.6 scope.
