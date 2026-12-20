# Milestone 4.4 — Permit gate, single-use redemption and filesystem commit protocol

Status: implementation complete; **not yet independently audited**. This document
describes what was built, the verified evidence, and the honest limitations.
M4.5 (startup reconciliation, crash recovery, orphan scans) is explicitly
unimplemented and unstarted.

## 1. What M4.4 adds

M4.3 delivered durable approvals, permit issuance and the operator control
plane — but nothing could execute. M4.4 closes the execution authorization
boundary: the point where an approved write may actually reach NTFS. The
shape is spec 9.1 option C, implemented exactly:

1. **PermitGate protocol** (`src/miku/authorization/permits.py`). The executor
   depends on the protocol, never on storage internals. `PermitService` is the
   only implementation; there is no auto-approving class under `src/`, and
   production injects nothing (I12).
2. **Exact live-intent matching.** Admission is by `(session_id, intent_hash)`
   against the live request rebuilt through `build_intent` — trusted boot
   identities, exact content digest, exact resource spelling and path key,
   workspace instance, policy revision, per-tool and aggregate fingerprints.
   Any mutation produces a different intent, hence a *new* approval — never a
   redemption of the original permit (BIND evidence below).
3. **Secret verification.** The process-local registry entry is popped before
   any store work; monotonic expiry, binding digest and the domain-separated
   secret hash are recomputed and compared; the plaintext is deleted in a
   `finally` whether verification passes or not. A failure after the pop is
   permanent: the secret is never restored and the reservation never retried
   (spec 5.3).
4. **P1 atomic reservation.** One `BEGIN IMMEDIATE` transaction: conditional
   `ISSUED → REDEEMING` update asserted at exactly one row, one
   `ExecutionAttempt` inserted at phase `RESERVED` with the pre-recorded
   staging name `.miku-stage-<64 hex>.tmp`, the `permit_reserved` audit event
   and the transition row. Any failure — including an injected audit failure —
   rolls back everything. No filesystem I/O exists before this commit.
5. **Permit-bound staging.** `RestrictedWorkspace._execute`/`_write_file`
   accept the reservation's staging name and a commit-gate callback. The
   workspace never generates its own staging name when one is supplied;
   clients cannot address staging paths because `validate_path` rejects
   `.miku-` prefixes.
6. **P5 commit gate.** After staging creation, exact byte writing, flush and
   final inspection — and before the old target handle is closed or
   `rename_created` is invoked — the callback runs one `BEGIN IMMEDIATE`
   transaction: permit `REDEEMING`, attempt `RESERVED`, boot-bound, deadline
   checked inside the transaction, staging file identity recorded, phase to
   `COMMIT_ISSUED`, `commit_issued` audited. The transaction fully commits
   before the NTFS rename is issued. A refusal discards staging by handle.
7. **Post-rename verification.** The renamed handle is inspected with
   `expected_name`; identity must equal the identity recorded at P5.
8. **P6/P7 finalization.** Success: `REDEEMING → COMMITTED`, attempt
   `DONE/COMMITTED/live`, audit, transition row, terminal pending-content
   deletion — one transaction. Proven failure: the same shape to `FAILED` with
   a closed error code, unless P4 already moved the permit to `REVOKED`. If
   the final transaction fails *after* the rename, the client receives
   `execution_outcome_unknown` and durable state is left for M4.5 — never
   retried, never claimed as success.
9. **P4 revocation serialization.** Revoking at `RESERVED` wins: attempt ends
   `DONE/FAILED/revoked`, content deleted in the same transaction, the commit
   gate subsequently refuses and staging is discarded. Revoking after
   `COMMIT_ISSUED` is refused with audited `revoke_too_late` and nothing
   changes. Both sides serialize on `BEGIN IMMEDIATE`.
10. **Gateway semantics.** `approval_required` maps to a structured error
    carrying the approval UUID — not a secret, not authority. Write workers
    are never abandoned while their outcome may still commit; reads keep
    their existing timeout behavior.

## 2. The execution sequence (as implemented)

```
client call 1: validate → Cedar#1 → intent → gate
  → no live permit: A1/A1′ approval created (or deduplicated)
  → structured approval_required(approval_id) — no filesystem contact
operator:    A2 echo-verified approval → exactly one permit + registry entry
client call 2 (identical): validate → Cedar#1 → intent → gate
  → pop secret → verify expiry/binding/hash/intent/revision/boot
  → P1 reservation commits
  → workspace: handles → authorize() [Cedar, revision equality] →
    stage(pre-recorded name) → write → flush → inspect
  → commit gate P5 commits  ← revocation races here, serialized
  → rename_created → post-rename identity verification
  → P6 finalization commits (content deleted transactionally)
```

## 3. Two defects found during bring-up

**M4.3 latent secret-minting defect.** `approve()` minted one secret for the
durable hash; `registry.issue()` minted a second, different secret — every
permit was unredeemable, invisible in M4.3 because redemption did not exist.
Found by the first real-flow smoke probe; fixed so exactly one secret exists
permit-wide (ADR-047). Regression test recomputes the durable hash from the
live registry bytes.

**Revision-binding composition defect.** Boot state hardcoded deny-all,
inconsistent with permitting test compositions. `verify_startup_integrity`
now binds the composition's actual fixed policy revision (keyword-only,
default unchanged); the executor maps revision inconsistency to `policy_error`
(ADR-048). Production composition is unchanged.

## 4. Fixture migration

`tests/permit_support.py` composes the genuine path — real SQLite store,
verified boot, live registry, real operator A2 with echo digests, identical
second call. `workspace_case` and `gateway_case` are built on it: every write
in the suite — including fixture seeds — flows through real approval and
redemption. Race-test adversarial triggers moved from evaluation #2 to #3,
the pre-I/O authorization point under the new flow. The demo client scenario
honestly emits `approval_required`, then retries the identical call within a
bounded window while a *separate operator principal* approves through the
durable queue — no self-approval, no client-side permit handling.

## 5. Adversarial evidence (all real SQLite + real NTFS workspaces)

| Group | Coverage | Result |
|---|---|---|
| GATE | permitting+no gate → `permit_unavailable`, zero I/O, zero approvals; DenyAll+gate → Cedar deny; no-write-ever composition | 3 tests pass |
| BIND | content+1 byte, path, path-case, session, agent, workspace, tool, revision — each a distinct approval or closed rejection, original permit untouched | 8 tests pass |
| REPLAY | double redemption fails; SQL state forgery (trigger dropped) still fails — secret consumed; restart sweep revokes | 3+1 tests pass |
| REV | flipped evaluation revision → `policy_error`, FAILED permit, no file; boot-changed permits unredeemable | 2 tests pass |
| FP | approval row binds exact per-tool/aggregate fingerprints, workspace instance, revision, boot | 2 tests pass |
| CONC | 8-thread service race → exactly 1 reservation/attempt; 6-thread executor race → exactly 1 write/1 winner | 2 tests pass |
| REVOKE | revoke@RESERVED blocks rename; revoke@COMMIT_ISSUED → `revoke_too_late`; **barrier race: 200 iterations in the repository test, both orderings, always linearizable, audit contiguous** | 3 tests pass |
| TIMEOUT | expired deadline refuses gate pre-transaction; pre-reservation timeout; no rename after refusal; dispatcher never answers a write with ordinary timeout (timing-verified); post-rename finalization failure → `execution_outcome_unknown` with target present in COMMIT_ISSUED | 5 tests pass |
| AUDIT | injected audit failure at reservation/commit/finalization/revocation — every transaction rolls back completely | 4 tests pass |
| CANARY | write content absent from audit/rows/DB files; approval ids are plain UUIDs | 2 tests pass |
| PENDING | content present in ISSUED and REDEEMING; deleted transactionally at COMMITTED/FAILED; unreadable after terminal | 3 tests pass |

The spec target is 1,000 race iterations. The in-repository test
(`test_revoke_commit_gate_race_is_linearizable_repeatedly`) runs **200**,
alternating thread-start order, to keep CI time bounded. It does not run
1,000. Separately, the M4.4 independent audit ran a **supplemental,
out-of-repository** driver that called the same test module's `_race_once`
helper for 1,000 iterations on real SQLite. Result: 0 errors, revocation won
529 times and the commit gate 471, with every per-iteration linearizability
assertion passing. That run is audit evidence, not part of the test suite.

## 6. Production boundary — unchanged

`src/miku/app.py` and `src/miku/server_cli.py` are byte-untouched in M4.4.
Production composition: `DenyAllPolicyEngine`, no `PermitGate`, no write-enabling
flag, environment variable or configuration path — verified by
`tests/security/test_production_composition.py` and by direct diff. There is no
`PermitGate` import in either file. M4.4 does not authorize production writes.

## 7. What is deliberately absent (M4.5 boundary)

No `authorization/recovery.py`; no startup reconciliation of `REDEEMING`
attempts; no staging-orphan scans; no `os._exit` crash-recovery tests; no
file-ID-preservation claims; no power-loss reconciliation. A durable
`REDEEMING/COMMIT_ISSUED` state with unprovable outcome is left exactly as
spec 9.3 prescribes — the client hears `execution_outcome_unknown` once and
nothing is ever retried automatically.

## 8. Honest limitations

- At-most-once is guaranteed; **exactly-once is impossible** (spec 9.4) — the
  DB commit and the NTFS rename cannot be coordinated atomically.
- The repository race test runs 200 iterations, not the spec's 1,000. The
  1,000-iteration evidence is the independent audit's supplemental run (§5).
- The rename-in-progress syscall residual is unchanged and documented.
- Accepted residual (ADR-050): an asynchronous exception in the few bytecodes
  after a successful native rename could run `discard_created` on the committed
  target. Not reachable from gateway worker threads by `KeyboardInterrupt`;
  not claimed impossible.
- Spec 13.4 deviation (ADR-049): `permit_mismatch`, `revision_mismatch`,
  `tool_fingerprint_mismatch` and `workspace_instance_mismatch` are not public
  `FailureCode` literals; refused redemptions collapse to `permit_unavailable`.
- Remediated after the independent audit (ADR-049, §9): every redemption
  refused after the registry pop is now durably audited with its verified
  closed reason. The gate-entry revision check and `build_intent` failures
  are now audited as well (ADR-051, §10).
- Executor-path events exist only in permit-capable compositions. Production
  (deny-all, no gate) emits none. Requests rejected while
  `GatewayDispatcher` builds the `ToolRequest` never reach the executor and
  are not audited (spec 12.8 lists transport-level auditing for M6).
- `LogPayload.reason_code` remains `str`-typed at the schema level (M4.3 audit
  informational observation; enforcement is at the closed-enum call sites).
- Six Windows symlink tests remain skipped on this unprivileged account; they
  are reported as skipped, never counted as passed.

## 9. Post-audit remediation: durable audit for refused redemptions

Found after the independent audit: verification failures in
`PermitService._redeem` raised `permit_unavailable` without any durable
event, and the P1 conditional-update miss always recorded `no_active_permit`.

Now every refusal after the registry pop commits one `permit_unavailable`
event with its verified closed reason. The reasons are `secret_unavailable`,
`expired`, `no_active_permit`, `boot_mismatch`, `binding_mismatch`,
`secret_mismatch`, `intent_mismatch`, `revision_mismatch`,
`fingerprint_mismatch` and `workspace_instance_mismatch`; the event goes
through `repositories.refuse_redemption` in one `BEGIN IMMEDIATE`
transaction. P1 misses are classified inside the P1 transaction. A due permit
is expired through the real P2 in the same commit. An audit failure denies
with `audit_unavailable` and rolls back the whole refusal, including any P2.
The public code is unchanged (`permit_unavailable`), and a consumed secret is
never restored. Full details: ADR-049.

Tests: `tests/security/test_permit_refusal_audit.py`, 21 tests, all passing.
Each refusal test checks the exact reason, the generic public code, that no
workspace operation started and no file or staging entry exists, that the
registry secret is consumed, a valid audit chain, and an absent
secret/secret hash/content in audit (secret and content also absent from the
database and WAL files). Also covered: audit-failure injection (no partial
event, state or content deletion; secret not restored; the next call is
refused truthfully as `secret_unavailable`), repeated refusals (first the
verified cause, then `secret_unavailable`, one event per request) and a
six-thread race (one write; exactly one event per refused loser, no
duplicates). Mutation evidence: removing the refusal audit fails 17 of the 21
tests; collapsing all reasons to `no_active_permit` fails 15.

## 10. Executor-path audit coverage

The four remaining spec 12.2 events on existing executor paths are implemented
(ADR-051).

- **`request_received`:** once the request revalidates. Payload: tool and
  the trusted gateway, agent, session and workspace ids.
- **`request_rejected`:** when validation stops the request. Stage
  `request` (no trusted id; no receipt), `validation` (after receipt; Cedar
  never ran) or `intent` (after the entry decision). The code is
  closed.
- **`policy_decided`:** for every evaluation that returns a decision.
  `initial` and `pre_io` are written by the executor. The write-entry Allow is
  written by the gate in the admission transaction, as `redeem` exactly when
  that transaction decides to redeem. A decision without a revision records
  the closed marker `absent`. An engine failure records nothing.
- **`policy_revision_mismatch`:** for an observed comparison failure.
  `boot_revision_mismatch` at gate entry is written in one transaction with
  its decision; `evaluation_revision_drift` at pre-I/O carries the permit id
  for reserved writes.

No raw arguments, unvalidated paths, content, listing results, tokens,
credentials, secrets or native messages are recorded. Validated read/list
targets are recorded as described in section 11. Public codes are unchanged.
Every audit failure denies before
the next step, with `audit_unavailable` (or `store_unavailable`). A failure of
the redeem-phase decision rolls back admission before the registry pop, so
the secret is never consumed.

Original coverage: `tests/security/test_executor_audit.py`, 24 tests. Source
mutations that remove or mislabel each path fail between 2 and 15 of them;
ADR-051 gives the per-mutation counts. Three existing audit-failure tests were
retargeted to inject at their own event, and all 60 permit adversarial tests
still pass.

## 11. Audit condition fixes (pending independent review)

**F1.** Pre-I/O Deny and revision drift are classified before the decision
append. Ordinarily callers see `policy_denied` and `policy_error` respectively.
If the decision or mismatch append fails, its transaction rolls back and the
caller sees `audit_unavailable`. A separate P7 transaction records `policy_error`
on the failed attempt and `execution_failed` event, not an infrastructure
failure. An audited Allow with no policy fault whose append fails still maps
internally to `store_unavailable`. If terminal persistence also fails, the
reservation remains unresolved (`REDEEMING` / `RESERVED` absent revocation),
without a fabricated event or error. No staging, rename or secret restoration.

**F2.** In permit-capable compositions, `request_received` precedes
`policy_decided(initial, effect, reason, policy_revision, intent_hash, resource)`, then
`policy_decided(pre_io)` if reached. The shared request ID is not hashed.
`build_intent` and `.digest` bind the spec 6.4 document with verified boot
identity, fingerprints and policy revision. File and directory paths include
`path_key`; root uses `.` and `kind=workspace`. The initial decision (Allow
or Deny) takes both the digest and the strict, frozen `IntentResource`
directly from the same canonical intent. Examples of the `resource` field:

- `read_file("Docs/A.txt")`: `{"kind":"file","path":"Docs/A.txt","path_key":"docs/a.txt"}`
- `list_files(".")`: `{"kind":"workspace"}`
- `list_files("Docs")`: `{"kind":"directory","path":"Docs","path_key":"docs"}`

This identifies the requested target, not returned names or contents.
Neither the full intent nor raw arguments are copied into the event.
Legacy decisions with or without a digest omit the absent resource, preserving
their exact MJ1 bytes and chain verification. Write events are unchanged.
Construction failure pairs the actual decision (both fields omitted) with an intent
rejection; a mismatched Allow pairs it with a revision mismatch. Both stop
before workspace entry. Reads/listings neither request approval nor redeem.

The executor audit suite now has 47 cases, including mixed legacy/new chains
and validated resource accountability. The eight-file review tripwire adds
`audit/chain.py` for the event schema, redaction, serialization and verifier.
ADR-051 details transaction boundaries and redaction. The separate supplemental
race rerun had 483 revocation wins, 517 commit wins and zero errors in 1,000
iterations; the repository test remains at 200.
