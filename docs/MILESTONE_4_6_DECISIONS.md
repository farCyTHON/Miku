# Milestone 4.6 — Architecture Decision Resolution

**Status:** DESIGN DOCUMENT — nothing here is implemented. Production remains deny-all.
**Date:** 2026-12-19. Every claim below was verified against the source tree at HEAD `1e99551` + the M4.5 working tree, not inherited from the plan.
**Companion to:** `docs/MILESTONE_4_6_PLAN.md`.

---

## Part 1 — Decisions D1–D7

### D1 — Absent policy configuration preserves deny-all exactly

**Chosen:** (a) When no policy bundle is configured, production composes `DenyAllPolicyEngine` with no permit gate — byte-for-byte the current behavior, including the current absence of read-path audit in that mode.

**Alternatives rejected:**
- (b) Refuse startup without a policy file. Rejected: breaks every existing configuration and conflates "no policy authored" with "invalid posture." The boot row's `policy_revision` always records which posture is running — the deny-all sentinel (`src/miku/policy/deny.py` `DENY_ALL_POLICY_REVISION`, a domain-separated digest of a fixed descriptor) or a Cedar revision — so posture is never ambiguous in the durable record.
- (c) Compose the audit gate even in deny-all mode so denials are audited. Rejected *for scope reasons, not merit* — see unresolved question U1. It is a behavior change to the existing deny-all posture and must not ride along silently.

**Evidence:** `src/miku/server_cli.py` line — `executor = ToolExecutor(workspace)`; `ToolExecutor.__init__` defaults (`service.py`): `policy_engine or DenyAllPolicyEngine()`, `permits=None`. `Settings` (`config.py`) has no policy fields today, so all existing configurations are in the deny-all branch by construction.

**Security implications:** enablement is always an explicit, reviewed configuration act. A missing/unreadable/invalid policy file can never silently weaken posture — it either fails startup closed (file configured but broken) or was never configured (deny-all).

**Required tests:** unconfigured startup composes exactly the current deny-all behavior (existing ADR-022 successor tests); configured-but-broken startup refuses with closed codes.

**Additional implementation work:** none beyond the config surface itself.

### D2 — Read-path audit via the full PermitGate

**Chosen:** Option A from the plan — compose the real `PermitService` (the production `PermitGate` implementation) in the Cedar-enabled composition. No audit-only shim is built.

**Alternatives rejected:**
- Audit-only sink for non-write operations: duplicates the gate's audit ordering rules in a second security-critical component forever. Rejected as redundant — the gate already is that component.
- Reads without audit: violates threat-model invariant 8 and ADR-022's enablement bar. Rejected unconditionally.

**Evidence:** executor audit is entirely gate-mediated (`service.py`: `audit = self._permits; if audit is not None: audit.audit_request_received(request)`; same pattern for `policy_decided` initial/pre-IO and revision drift). The gate's audit methods are durable transactional appends — `permits.py` `_executor_audit` runs the append and maps any `StoreError` to `WorkspaceError("audit_unavailable" | "store_unavailable")`, which denies the request. `repositories.audit_request_received` (repositories.py:2646) appends inside a store write transaction. Verified ordering chain: `request_received` after revalidation/before policy evaluation; initial `policy_decided` before admission; pre-IO `policy_decided` inside `authorize()`, which the workspace invokes immediately before the protected syscall — so audit durability precedes every side effect, and audit failure prevents execution.

**Security implications:** every request in Cedar mode — read, list, write, including denials — produces durable hash-chained evidence before any filesystem effect. The audit path is the same machinery already adversarially tested in M4.3–M4.5, not new code.

**Required tests:** audit-completeness integration assertions (event presence and order per scenario); audit-failure injection proving execution never happens when the append fails — for reads specifically, since prior suites focused on writes.

**Additional implementation work:** gate composition wiring only; zero new components. **However** — it is exactly what forces the circular-dependency resolution in Part 2.

### D3 — Writes require approval; pending accumulation is hard-bounded, not merely TTL-bounded

**Chosen:** (a) gate composed; writes yield honest `approval_required`. The accumulation concern is **already bounded by hard transactional caps**, independent of TTL.

**Evidence — the plan's open question is answered by source:**
- `src/miku/storage/repositories.py:2045-2046`: `PENDING_PER_SESSION_LIMIT = 8`, `PENDING_GLOBAL_LIMIT = 64`.
- `create_approval` (repositories.py:2119): both caps enforced **inside the same BEGIN IMMEDIATE transaction** as the insert — never a non-transactional count — with global lazy expiry of overdue rows first (`_expire_overdue_approvals_tx`), so stale rows cannot permanently saturate the cap. Cap refusal is itself audited (`approval_queue_full` event).
- Layered bounds: hard caps (8/64) → TTL 240s expiry (`APPROVAL_TTL_SECONDS = 240`, `domain/permits.py:53`) with lazy expiry on every admission → restart cancellation of all pending rows (A5 sweep in recovery).
- Content storage bound: pending write content is stored protected in the state database; worst case 64 approvals × 1 MiB max file (`WorkspaceLimits.max_file_bytes` default 1,048,576) ≈ **64 MiB** worst-case durable accumulation — bounded, but worth operator documentation.

**Security implications:** an unapprovable-write workload cannot grow state unboundedly; queue-full is a closed, audited refusal, not a crash or silent drop. No additional admission limiter is needed — the requested investigation concludes that TTL is *not* the only bound and no new mechanism is required.

**Required tests:** cap enforcement at 8/session and 64/global through the production-shaped composition (existing control tests cover the service layer; the integration shape must be re-proven); lazy-expiry-frees-cap behavior; queue-full audit presence.

**Additional implementation work:** none. Document the 64 MiB worst case in operator docs.

### D4 — Single-agent model preserved

**Chosen:** one configured agent identity for M4.6, exactly as today.

**Evidence:** `Settings.agent_id` is singular; `LocalBearerTokenVerifier` binds one token to one agent (`token.client_id != settings.agent_id` → reject, `gateway/server.py` `trusted_context`). Cedar policies may name other `Agent::` principals — they simply never match, which is fail-safe.

**Security implications:** none new — multi-agent authentication is a separate milestone with its own threat surface (token storage, per-agent identity proofing). Cedar's principal model does not constrain the future expansion.

**Required tests:** policy naming a different agent never authorizes (negative test through the full stack).

**Additional implementation work:** none.

### D5 — Policy bundle files receive ACL validation mirroring state-file practice

**Chosen:** yes — policy files are security-critical configuration and must be validated with the same rigor as the database file: read-only-or-owner-only ACL verification at startup, fail closed on violation.

**Evidence:** precedent exists in `src/miku/storage/database.py` — the startup sequence performs ACL validation on the state directory and revalidates the database file ACL after checkpoint finalization (spec §14.1 ordering). The policy file is at least as sensitive: a policy writable by non-owner principals is a direct privilege-escalation vector — an attacker who can edit it can grant themselves `write_file` on the workspace, subject only to the approval gate. **The approval gate is the mitigating control** even in the worst case (writes still need human approval), but reads/lists would be fully exposed.

**Alternatives rejected:** treating the policy file as ordinary configuration (like the TOML) — rejected because the TOML selects posture but cannot itself grant access; the policy file *is* the access-granting artifact.

**Security implications:** new startup verification step; ordering constraint — ACL validation must happen before engine construction, and ideally the file should be re-read-verified or the validation window documented (see U2).

**Required tests:** ACL violation cases mirrored from the database-file test suite; policy file replaced between validation and load (TOCTOU assessment — see U2).

**Additional implementation work:** YES — new validation code (small, but security-critical), plus its adversarial tests.

### D6 — Status command reports actual posture

**Chosen:** `miku` reports the truth: `deny_all` when unconfigured, or a posture object naming `cedar` with the revision digest when configured. No policy text, no file contents, no paths beyond what configuration already discloses.

**Evidence:** current output is a hardcoded lie-in-waiting — `app.py` prints `{"status":"foundation_only","policy":"deny_all","execution_enabled":false}` unconditionally. Once enablement exists, that output would be actively false. The wheel smoke test pins the exact current string, so the contract change must be deliberate: version the output shape (e.g. add `policy_revision` field only in Cedar mode) and update the smoke expectation in the same reviewed diff.

**Alternatives rejected:** keeping fixed output (false evidence — unacceptable in a security tool); printing the policy file path or hash of contents beyond the revision (the revision *is* the content hash — sufficient, and it's already the durable identity recorded in boot rows).

**Required tests:** smoke contract for both postures; absence-of-disclosure assertions (no token material, no workspace paths in output).

**Additional implementation work:** small.

### D7 — Control API listener stays out of scope

**Chosen:** confirmed — no control listener is composed in M4.6.

**Evidence:** `src/miku/control_api/` (887 lines) exists but nothing in `server_cli.py` references it. Composing it means a second listener surface, operator credential flow, and session management — each a distinct attack surface requiring its own verification milestones. Writes in M4.6 therefore remain unapprovable in practice: `approval_required` is the honest terminal response, pending rows expire or are cancelled at restart, and caps bound accumulation (D3).

**Security implications:** positive — the smallest possible exposed surface for the enablement milestone. The write path is exercised end-to-end up to the approval boundary, so M5 becomes purely additive.

**Required tests:** assert no control listener is composed (successor to the existing composition-pinning tests).

**Additional implementation work:** none — this decision removes work.

---

## Part 2 — The BootState / PermitGate circular dependency

### 2.1 The exact cycle, verified at source

Current `server_cli.py` startup order:

```
ToolExecutor(workspace)                      ← executor built FIRST
  → create_mcp_server(executor, settings)    ← server captures executor in dispatcher
  → verify_startup_integrity(store, workspace, server, settings)
       └─ needs server.list_tools() — spec: "no other source of tool
          definitions is ever accepted" (boot.py docstring)
  → recover_interrupted_boot(store, workspace, boot)
  → uvicorn.run(app)
```

Target composition adds: `PermitService(store, registry=…, boot=…)` (`permits.py:537`) — requires the **finished** `BootState` — and the executor must receive the gate **at construction** (immutable thereafter; plain attribute `self._permits`, never mutated anywhere in the codebase). Hence:

```
executor ─needs→ gate ─needs→ BootState ─needs→ server ─needs→ executor
```

Runtime usage confirms boot is never needed before the first request: all ~15 uses of `self._boot` in `permits.py` are inside per-request methods (revision comparison, audit boot_id, intent building) — none in construction beyond storage.

### 2.2 Evaluation of the three approaches

| Criterion | A — probe server + serving server | B — set-once deferred gate | C — split boot verification |
|---|---|---|---|
| 1. Serving instance fingerprinted | **NO** — the probe instance is fingerprinted; equality with the serving instance is by-construction only | **YES** — exactly as today; the one server is both fingerprinted and serving | Not standalone — verification inherently needs a server instance; does not break the cycle alone |
| 2. Executor immutability | Preserved | **Fully preserved** — executor constructed once with a final gate object; no mutation of the executor ever | — |
| 3. Partially initialized composition can serve | No — listener is last either way | No — uninitialized adapter fails closed; listener is last | — |
| 4. Startup fails closed | Yes | Yes — adapter methods raise before `initialize()`; any startup failure means no listener | — |
| 5. Permit/boot binding correct | Yes | Yes — `PermitService` still constructed with the verified `BootState`; binding unchanged | — |
| 6. Boot-integrity guarantees preserved | **Weakened** — the spec's guarantee is reinterpreted from "the serving server's live definitions" to "an identical instance's definitions"; silent divergence becomes possible if tool definitions ever depend on executor/identity state | **Preserved exactly** — no reinterpretation of any spec language | — |
| 7. Regression-test story | Instance-equality pinning test — but it tests two test-built instances, not the production serving path; runtime divergence undetectable | Adapter fail-closed tests, set-once conflict tests, delegation completeness tests — all directly testable through the real composition | — |

**The decisive evidence against A:** the fingerprint guarantee exists to prove that *what is served* matches the packaged manifest. Under A, the object whose definitions are verified is destroyed and a different object serves. Equality holds today only because `create_mcp_server`'s tool definitions are static — an incidental property, not a contract. The regression test would compare two *test* instances while production compares none. This is exactly the class of proof-by-coincidence Miku's design elsewhere refuses.

**The decisive evidence for B:** the codebase already contains the pattern. `VerifiedIntegrityHolder` (`integrity/boot.py:190`) is a thread-safe, set-once, type-exact, fail-closed holder built *for this problem shape* — "later execution/intent integration reads fingerprints only through this holder." A deferred gate adapter is the same pattern one level up: additive-only, zero changes to `PermitService`, `ToolExecutor`, `verify_startup_integrity`, or `create_mcp_server`.

### 2.3 Recommended resolution — Approach B: `DeferredPermitGate` adapter

A small new class implementing the existing `PermitGate` **Protocol** (`permits.py:466`):

```
class DeferredPermitGate:
    __init__()                        # empty; threading.Lock; no state
    initialize(service: PermitService)  # set-once; type-exact; conflicting second call
                                        # raises closed; identical re-init is a no-op
                                        # (mirrors VerifiedIntegrityHolder semantics)
    # every PermitGate protocol method:
    #   with lock: if inner is None → raise WorkspaceError fail-closed
    #   else delegate exactly
```

Properties established by construction:

1. **Serving instance fingerprinted:** yes — one server, one executor, exactly the current boot-verification semantics.
2. **Executor immutable:** yes — the gate object identity never changes; the mutation is contained inside the adapter.
3. **No partial service:** listener starts only after `initialize()`; before that every gate method fails closed — and even a hypothetical early request cannot execute because the executor's gate calls would raise.
4. **Fail-closed startup:** any failure before `uvicorn.run` means no listener, exactly as today.
5. **Binding:** unchanged — the inner `PermitService` is constructed with the verified `BootState` after `verify_startup_integrity`.
6. **Boot-integrity guarantees:** preserved verbatim — zero spec reinterpretation.
7. **Regression tests:** uninitialized-method refusal for every protocol method; double-initialize conflict; idempotent identical re-init; delegation completeness (every Protocol member implemented — enforced by a runtime protocol-conformance test); end-to-end: approval flow through the deferred composition equals the direct composition.

**Cost honesty:** ~8 delegating methods of new security-adjacent surface. Mitigations: the class is tiny, type-checked strict, protocol-conformance-pinned, and behaviorally identical-by-delegation — verifiable by a test matrix that runs the existing gate adversarial suite *through* the adapter.

**Alternatives considered and rejected:**
- Mutating `executor._permits` post-construction: breaks executor immutability directly; no set-once discipline exists on that path; rejected.
- Passing `boot` per-call into gate methods: moves the same problem into the executor (which would need boot access) — circular again; rejected.
- Approach C alone: does not break the cycle; rejected as incomplete (it may still be a worthwhile *orthogonal* cleanup, but it is not the solution).

---

## Part 3 — Exact proposed startup sequence

Numbered from process start to listener. New M4.6 steps marked **[NEW]**; positions of existing steps unchanged unless noted.

1. Parse `--config`; `load_settings` validates TOML (existing). **[NEW]** policy-path fields validated here: syntax, absoluteness/relative-resolution against config parent, disjointness rules mirroring workspace/state.
2. **[NEW]** Policy bundle pre-validation — *only if configured*: files exist, are regular files, within `MAX_BUNDLE_TEXT_BYTES` (256 KiB, `cedar.py`), readable.
3. **[NEW]** Policy file ACL validation (D5) — owner-only/write-scope verification mirroring the database-file ACL checks. Failure → closed startup refusal, before any other subsystem initializes.
4. Logging configured (existing).
5. Workspace root mkdir (configuration-controlled, existing).
6. `open_store` — instance lock, read-only verification incl. FK, migrations, post-migration verification, schema objects, checkpoint finalization, db-file ACL revalidation (existing §14.1 ordering, unchanged).
7. **[NEW]** `CedarPolicyEngine` construction: strict UTF-8 decode + LF canonicalization, schema parse, binding probes, strict validation, case-normalization checks, SBOM engine verification; `revision()` computed. Any `PolicyLoadError` → startup refuses, no listener. *(If unconfigured: `DenyAllPolicyEngine` and the sentinel revision — D1.)* Position rationale: after the store opens so a load failure leaves no partial state of any kind (the engine construction writes nothing, so ordering vs. store is actually free — but placing it here keeps all fail-fast validation before any integrity registration).
8. `RestrictedWorkspace` opened/pinned (existing).
9. **[NEW]** `SecretRegistry()` constructed; `DeferredPermitGate()` constructed uninitialized *(Cedar mode only; deny-all mode composes neither — exact current behavior)*.
10. `ToolExecutor(workspace, policy_engine=engine, permits=deferred_gate)` — single immutable construction. *(Deny-all mode: `ToolExecutor(workspace)` exactly as today.)*
11. `create_mcp_server(executor, settings)` — **the one and only serving server instance**.
12. `verify_startup_integrity(store, workspace, server, settings, policy_revision=revision)` — workspace-instance verification, tool-contract fingerprinting **of the serving instance**, atomic boot registration recording the real revision.
13. **[NEW]** `PermitService(store, registry=registry, boot=boot)` constructed; `deferred_gate.initialize(service)`. From this instant the composition is complete — but no listener exists yet.
14. `recover_interrupted_boot(store, workspace, boot, registry=…)` — A5 sweep revokes prior permits/cancels approvals, recovery reconciliation, orphan audit (existing).
15. `create_starlette_app` + `uvicorn.run` — listener starts; first possible request. Every subsystem it touches is fully initialized.

**Dependency-constraint verification of this sequence:** executor(10) needs gate(9)✓; server(11) needs executor(10)✓; boot(12) needs server(11)✓; gate initialization(13) needs boot(12)✓; nothing requests anything before its dependencies exist; no cycle remains because initialization order is linear and the deferred gate's empty state is a valid construction state. No step can serve requests before step 15.

---

## Part 4 — Audit ordering and resource-bound findings

Verified at source; all claims traced rather than assumed:

| Question | Answer | Evidence |
|---|---|---|
| `request_received` durable before execution? | **Yes.** Appended via `_append_executor_events` in a store write transaction before policy evaluation; append failure raises `audit_unavailable`/`store_unavailable` through `_executor_audit` and the request dies before evaluation | `repositories.py:2646`; `permits.py` `_executor_audit` |
| `policy_decided` durable before filesystem side effects? | **Yes, at both evaluation points.** Initial: audited before admission. Pre-IO: audited inside `authorize()`, which the workspace invokes immediately before the protected syscall — the audit ordering is *synchronous within the same call stack* as the side effect gate | `service.py` `authorize()` |
| Audit failure prevents execution? | **Yes.** Store/audit errors map to closed `WorkspaceError`s that abort the request; the pre-IO path additionally distinguishes `_PolicyAuditFailure` to finalize attempts honestly | `service.py`, `permits.py` `_executor_audit` |
| Pending approvals bounded? | **Yes — hard transactional caps, not merely TTL:** 8/session, 64/global inside the insert transaction; lazy global expiry first; cap refusal audited; restart cancels all pending. TTL 240s is the *time* bound layered under the *count* bound. Worst-case content storage ≈ 64 MiB | `repositories.py:2045-2046, 2119`; `domain/permits.py:53` |
| Expiry/lazy cleanup/restart recovery correct? | Yes as designed — verified in M4.3–M4.5 audit rounds; monotonic redemption TTL independent of wall clock | prior audit evidence + `permits.py` redemption path |

**Empirical tests still required** (design verification is not runtime proof):
1. End-to-end ordering assertion in the Cedar production-shaped composition: capture filesystem-write witnesses and audit commit order for reads specifically (prior suites focused on writes).
2. Cap-boundary tests at exactly 7/8 and 63/64 through the integrated stack.
3. Audit-failure injection at the pre-IO point for a `read_file` — prove zero bytes are read.
4. DeferredPermitGate matrix (Part 2.3 item 7).
5. Policy ACL negative matrix (D5).
6. A restart test proving: policy edited → new revision in new boot row → prior permits dead → pending approvals cancelled.

---

## Part 5 — Unresolved questions

| # | Question | Why unresolved |
|---|---|---|
| U1 | Should deny-all mode also gain audit composition (denial visibility)? | **RESOLVED in M4.6.1: no change.** Deny-all mode keeps its exact current behavior — no gate, no read-path audit. Audit composition arrives exclusively with the Cedar-enabled composition in M4.6.3. Denial-visibility auditing for deny-all mode may be proposed as a separate, independently reviewed change if ever wanted |
| U2 | Policy-file TOCTOU | **RESOLVED in M4.6.1 by structural elimination** (`src/miku/policy/bundle_files.py`): validation returns the canonical text itself and M4.6.2 must build `CedarPolicyBundle` from that text — the engine never re-opens the path, so no post-validation content-substitution window exists at all. Within validation, pre-check/open/post-read identities (volume + file index) must agree. **Accepted residual, honestly bounded:** (a) the ACL fact is path-based and point-in-time — a swap-and-revert inside the microsecond window between the ACL query and the open is undetectable, but requires same-user host write access already inside the documented trust boundary; (b) provenance of the file *before* validation is inherently outside any point-in-time check — operator file hygiene is assumed, exactly as for the TOML configuration itself. No re-verification loop is warranted; handle-based ACL querying was considered and rejected as disproportionate for a boundary-internal residual |
| U3 | Does policy-file modification *while running* need detection (mtime/hash watch)? | Currently answered by design: revision is boot-fixed, restart required — running detection is meaningless because activation is impossible. Document explicitly rather than implement |
| U4 | The `PermitGate` protocol docstring says "production never injects anything (I12)" — I12 must be formally retired/amended in the spec when M4.6 lands | Documentation debt recorded here so it cannot be forgotten |

---

## Verdict

**READY FOR IMPLEMENTATION** — with two conditions treated as part of the work, not as blockers:

1. The circular dependency is resolved in favor of Approach B (`DeferredPermitGate`), and its regression-test matrix (Part 2.3 item 7) is mandatory, not optional.
2. U1 and U2 must be explicitly answered in the M4.6.1 implementation session's opening — they are small judgment calls, not architectural unknowns.

All seven decisions are evidence-backed; no architectural unknowns remain. Nothing in this document is implemented; production remains deny-all.
