# Milestone 4.6 — Production Authorization Engine: Implementation Plan

**Status:** PLANNING DOCUMENT — nothing in this file is implemented.
**Date:** 2026-12-19. Based on the repository at HEAD `1e99551` plus the uncommitted M4.5 remediation working tree.
**Scope discipline:** this document plans authorization enablement only. It does not implement anything, does not enable unrestricted execution, and does not weaken the write-approval requirement. Production remains deny-all until the reviewed code changes described here land.

---

## 1. What already exists — the surprise this inspection surfaced

M4.6 is **not** "build a Cedar authorization engine." That engine already exists, is hardened, and is tested. The real M4.6 gap is far narrower and more dangerous: **composition, configuration, and audit coverage** — the wiring that decides whether a correct engine is actually the thing production runs, with the evidence trail the threat model requires.

### 1.1 Existing, implemented, and tested

| Component | Location | State |
|---|---|---|
| `PolicyEngine` protocol | `src/miku/policy/interface.py` | Complete. One method: `evaluate(request, resource) -> AuthorizationDecision` |
| `DenyAllPolicyEngine` | `src/miku/policy/deny.py` | Complete. Returns `AuthorizationDecision()` (effect deny, no revision) unconditionally |
| `CedarPolicyEngine` | `src/miku/policy/cedar.py` (890 lines) | **Complete and hardened** across M3.1–M3.3: strict schema validation, case-normalization enforcement (`policy_not_case_normalized`), flat-action verification, template rejection, workspace-literal validation, load-time validator + evaluation probes, engine-version verification via wheel SBOM (`engine_unverified`), revision digest covering schema+policies+binding+cedarpy+Cedar versions with LF canonicalization |
| Packaged Cedar schema | `src/miku/policy/miku.cedarschema` (58 lines) | Complete. `Agent`, `Workspace`, `Directory in [Workspace, Directory]`, `File in [Workspace, Directory]`; actions `list_files`/`read_file`/`write_file`; required context `{gatewayId, sessionId, workspaceId}` |
| Executor authorization flow | `src/miku/authorization/service.py` (`ToolExecutor`) | **Complete.** Initial evaluation → permit-gate admission for writes → pre-I/O re-evaluation with revision-drift detection (`authorize()` closure) immediately before the side effect. Engine exceptions become `policy_error`; non-`AuthorizationDecision` returns are rejected; revision-less Allows are `policy_error` |
| Permit/approval machinery | `src/miku/authorization/permits.py` (`PermitGate`, `ApprovalService`, `SecretRegistry`) | Complete and recovery-tested (M4.3–M4.5). 240s approval TTL, 120s permit TTL, single-use, monotonic redemption expiry, restart revocation |
| Control API package | `src/miku/control_api/` (887 lines: `app.py`, `auth.py`) | Implemented with operator auth and approval endpoints; **not composed in production** |
| Boot-time policy revision recording | `src/miku/integrity/boot.py` (`verify_startup_integrity`) | Already parameterized: accepts `policy_revision`, defaults to `DENY_ALL_POLICY_REVISION`, records it in the boot row and the immutable `BootState` |
| Executor-path audit events | `src/miku/storage/repositories.py` + `src/miku/audit/chain.py` | Complete event vocabulary: `request_received`, `request_rejected`, `policy_decided` (initial/pre-IO), `policy_revision_mismatch`, revision drift |
| Cedar test suite | `tests/security/test_cedar_authorization.py`, `test_cedar_policy_authoring.py`, `test_case_insensitive_policy.py`, `tests/unit/test_cedar_hardening.py` | 174 tests passing |
| Control API tests | `tests/control/` (8 modules) | Passing |

### 1.2 What production actually composes today

`src/miku/server_cli.py`, the entire policy composition:

```python
executor = ToolExecutor(workspace)  # no policy_engine, no permits gate
```

`ToolExecutor.__init__` defaults: `policy_engine = DenyAllPolicyEngine()`, `permits = None`. That single line **is** the production deny-all posture. Every request — read, list, write — receives a content-free deny. Writes additionally fail at `_admit_write` with `permit_unavailable` even if a policy allowed them (invariant I2: a policy Allow is never execution authority on its own).

`src/miku/app.py` (`miku` status command) likewise hardwires `create_policy_engine() -> DenyAllPolicyEngine`.

### 1.3 The deliberate lock: ADR-022

`docs/DECISIONS.md` ADR-022 records that production stays deny-all after M3, with **enforcement tests** that assert:

- the deny-all type in app/executor/`server_cli` composition,
- the **absence of policy fields in `Settings`**,
- that production entry points **do not import `cedarpy`**.

ADR-022 also states the enablement bar: *"A Cedar Allow is necessary but not sufficient. Successful protected reads also need durable audit written before the side effect, plus tool-fingerprint verification. Writes additionally need a consumed, intent-bound, one-time permit. Enablement will be a reviewed code change in a later milestone."*

Tool-fingerprint verification now exists (M4.x boot verification). **Durable read-path audit does not** — see §2.3, the central finding of this inspection.

---

## 2. The authorization gap, precisely

### 2.1 How a tool request currently reaches the policy engine

```
MCP client → POST /mcp (127.0.0.1 only, DNS-rebinding protection)
  → Bearer auth (LocalBearerTokenVerifier: client_id + subject == settings.agent_id, scope miku)
  → strict_tool_call_parameters middleware (exact argument keys/types)
  → GatewayDispatcher.execute (src/miku/gateway/server.py:206)
      · trusted_context(): identity ONLY from server-controlled token + SDK transport session id
        (sdk_transport_session_id reads SDK-private state, canary-pinned; failure → policy_error)
      · ToolRequest.model_validate (request_id server-generated uuid4)
  → anyio.to_thread.run_sync(ToolExecutor.execute)   [threadpool; writes never abandoned on timeout]
  → ToolExecutor.execute (src/miku/authorization/service.py:150)
      1. revalidate ToolRequest; audit request_received (only if gate composed)
      2. workspace_id must equal pinned workspace (workspace_mismatch)
      3. validate_path grammar; content size/encoding checks
      4. resource_for() builds typed Workspace/Directory/File resource from server state only
      5. self._evaluate(request, resource)        ← THE POLICY ENGINE CALL
      6. writes: _admit_write → PermitGate.lookup_and_reserve (approval flow)
      7. workspace._execute(..., authorize) — authorize() RE-EVALUATES the policy
         immediately before the filesystem syscall and compares revisions (drift → deny)
```

### 2.2 What the policy engine receives

Exactly two arguments: the revalidated `ToolRequest` (request_id, context `{gateway_id, agent_id, session_id, workspace_id}`, call `{tool, arguments}`) and the server-constructed `Resource` (typed Workspace/Directory/File with canonical path). Identity never comes from tool arguments. The Cedar adapter additionally derives entities, hierarchy edges, and context exclusively from these validated inputs.

### 2.3 Why production denies everything — and the three-part gap

1. **Composition:** `DenyAllPolicyEngine` evaluates nothing and denies everything (§1.2).
2. **Configuration:** `Settings` has no policy-bundle fields at all — by deliberate ADR-022 enforcement test. There is no way to even *name* a policy file.
3. **Read-path audit — the subtle one:** every executor-path audit event (`request_received`, `policy_decided`, drift) is emitted **through the injected `PermitGate`** (`audit = self._permits; if audit is not None: ...`). The gate-less production composition produces **zero durable audit for reads and lists**. ADR-022's own enablement bar — "durable audit written before the side effect" — is therefore unmet for reads even if Cedar were composed naively. **This is the most important architectural finding of this inspection: M4.6 cannot be solved by configuration wiring alone; the audit path for non-write operations must be designed.**

### 2.4 What must change to support explicit permissions safely

In dependency order: (a) configuration surface for a policy bundle; (b) production composition that loads and validates `CedarPolicyEngine` at startup, failing closed on any `PolicyLoadError`; (c) boot row records the real Cedar revision instead of the deny-all sentinel; (d) durable audit for every evaluation including reads, written before the side effect; (e) ADR-022 deliberately superseded by a new ADR with its enforcement tests rewritten to assert the *new* invariants rather than the absence of capability; (f) write path unchanged in structure — policy Allow → approval → permit — with the gate composed so that writes produce honest `approval_required` rather than `permit_unavailable`.

---

## 3. Cedar evaluation — suitability assessment

Cedar integration is **present, hardened, and tested** — not absent, not partial. Assessment against the required criteria:

| Criterion | Assessment | Evidence |
|---|---|---|
| Principal modelling | `Agent::"<agent_id>"` from authenticated token only — adequate for the single-agent MVP; multi-agent is a scope decision (§7) | schema line 26; `trusted_context` |
| Resource modelling | Canonical, hierarchy-correct: Workspace/Directory/File with `in` edges; case-insensitive `pathKey` matching NTFS semantics exactly for the admitted grammar | POLICY_MODEL.md; ADR-023/026 |
| Action modelling | Three independent flat actions, no inheritance — verified by load-time probe (`schema_action_hierarchy`, `_probe_action_independence`) | cedar.py:361, 748 |
| Context attributes | `{gatewayId, sessionId, workspaceId}` required, String-typed, schema-enforced, server-derived | cedarschema MikuContext |
| Evaluation correctness | Allow requires genuine `Decision.Allow`, zero diagnostic errors, ≥1 determining policy; NoDecision/errors/everything-else → deny or `policy_error` | cedar.py `_interpret`; ADR-021 |
| Default-deny | Cedar is default-deny natively; absence of a permitting policy yields no Allow | Cedar semantics + `_interpret` |
| Invalid/unavailable policy | Engine cannot exist unvalidated — construction fails closed with closed `PolicyLoadError` codes; `evaluate` never raises | cedar.py `__init__`; ADR-021 |
| Versioning/validation | Revision digest covers schema+policies+binding+text-canonicalization+cedarpy+Cedar versions; SBOM-verified engine at every construction | cedar.py:205, 240; ADR-024/031 |
| Dependency risk | `cedarpy` is community-maintained, not official. Mitigated by pin, SBOM re-verification, and fail-closed `engine_unverified`. Residual: upstream abandonment — acceptable, documented in POLICY_MODEL.md ("stop and report; do not substitute Python booleans") | ADR-021/024 |

**Verdict on Cedar: suitable, and already built.** The M4.6 work is not engine work; it is integration work. Any proposal to replace Cedar with Python rules should be rejected per the AGENTS.md invariant.

---

## 4. Proposed authorization model

### 4.1 Decision taxonomy — how Miku must distinguish outcomes

The public wire vocabulary already exists (executor/gateway closed codes). M4.6 must preserve it exactly — callers must not be able to distinguish internal detail beyond these codes:

| Situation | Internal cause | Wire code | Executes? |
|---|---|---|---|
| Authorized read/list | Cedar Allow, revision present, pre-IO re-evaluation agrees | (success) | yes |
| Authorized write, first request | Cedar Allow → no permit yet | `approval_required` (+ approval_id) | no — pending human decision |
| Authorized write, redemption | Cedar Allow + valid permit pop + reservation | (success) | yes, via two-phase commit |
| Unauthorized (policy forbid or no permit policy) | Cedar Deny/NoDecision | `policy_denied` | **never** |
| Unknown agent | Bearer auth failure — rejected before dispatch | HTTP 401 | **never reaches policy** |
| Unknown/mismatched workspace | workspace_id ≠ pinned | `workspace_mismatch` | never |
| Invalid policy bundle | `PolicyLoadError` at startup | — startup refuses, no listener | n/a |
| Missing policy context | token/session validation failure | `policy_error` | never |
| Engine failure/exception/malformed result | `_evaluate` catch-all | `policy_error` | never |
| Revision drift between evaluations | observed ≠ initial revision | `policy_error` | never |
| Audit write failure | store/chain error | `audit_unavailable` | never — denial outranks execution |
| Store failure | SQLite error | `store_unavailable` | never |

**Invariant preserved throughout: an evaluation failure, audit failure, or ambiguity never becomes permission.** Approval remains a separate requirement layered *after* a Cedar Allow for writes — policy authorization can never bypass the permit design because `_admit_write` runs only after, and independently of, the initial Allow.

### 4.2 The read-audit design decision (the central M4.6 problem)

Today audit flows through the gate. Three options:

**Option A — compose the full `PermitGate` in production.** The gate already audits every request including non-writes, and writes then flow into the approval machinery honestly (`approval_required`). Approvals cannot be approved without a control surface, so writes remain impossible in practice — but they are *correctly* impossible (pending, expiring, audited), not error-denied. Cost: the gate requires boot state, store, registry wiring — all exist. Risk: pending approvals accumulate (bounded: 240s TTL, lazy expiry, restart cancellation); the A5 sweep handles restart. **This is the recommended option** — least new code, reuses the most-audited path, and makes M5 (operator approval surface) purely additive.

**Option B — build a lighter audit-only sink for non-write operations.** New component implementing the gate's audit surface without admission logic. Cost: new security-critical code duplicating audit ordering rules; two audit paths to keep consistent forever. Rejected as redundant — the gate already is that component, plus correct write semantics.

**Option C — reads without audit.** Violates ADR-022's enablement bar and threat-model invariant 8. Rejected unconditionally.

### 4.3 Policy-change model

Keep the existing boot-fixed model: policy bundle loads once at startup; revision is recorded in the boot row; permits bind to it; restart revokes all permits and cancels pending approvals. **Policy change = edit file + restart service.** No hot reload (POLICY_MODEL.md forbids it until validation/atomic-activation/rollback/audit exist — out of M4.6 scope). Revision drift between the two evaluations within one request is already detected and denied.

### 4.4 Diagrams

#### Current production authorization architecture

```mermaid
flowchart LR
    subgraph client["MCP Client"]
        C[tool call + bearer token]
    end
    subgraph gw["Gateway 127.0.0.1/mcp"]
        AUTH[Bearer auth<br/>single configured agent]
        MW[strict params middleware]
        DISP[GatewayDispatcher<br/>server-side identity only]
    end
    subgraph exec["ToolExecutor — service.py"]
        VAL[revalidate + workspace pin<br/>+ path grammar]
        RSRC[resource_for:<br/>Workspace/Directory/File]
        E1["evaluate() #1"]
        ADMIT{"write_file?"}
        GATE["no gate composed →<br/>permit_unavailable"]
        AUTHZ["authorize(): re-evaluate<br/>immediately before I/O"]
        FS[RestrictedWorkspace<br/>handle-based I/O]
    end
    DENYALL["DenyAllPolicyEngine<br/>denies everything, no revision"]
    AUDIT[(audit chain<br/>NO read-path events —<br/>gate absent)]

    C --> AUTH --> MW --> DISP --> VAL --> RSRC --> E1
    E1 -.-> DENYALL
    DENYALL -.->|always deny| VAL
    E1 --> ADMIT
    ADMIT -->|yes| GATE
    ADMIT -->|no, but never reached:<br/>deny happens first| AUTHZ
    AUTHZ --> FS
    E1 -.->|audit only if gate composed:<br/>it is not| AUDIT

    style DENYALL fill:#8b0000,color:#fff
    style AUDIT fill:#555,color:#fff
```

#### Proposed M4.6 authorization architecture

```mermaid
flowchart LR
    subgraph startup["Startup composition — server_cli.py"]
        CFG["Settings + policy bundle paths<br/>NEW config surface"]
        LOAD["CedarPolicyEngine.from_files<br/>validate schema+policies+SBOM<br/>fail closed on PolicyLoadError"]
        BOOT["verify_startup_integrity<br/>boot row policy_revision =<br/>real Cedar revision"]
        CFG --> LOAD --> BOOT
    end
    subgraph req["Per-request path"]
        DISP[GatewayDispatcher]
        E1["Cedar evaluate #1 initial"]
        DEC{"effect?"}
        AUDW["durable audit: request_received,<br/>policy_decided BEFORE side effect"]
        GATEW["PermitGate composed:<br/>writes → approval_required /<br/>permit redemption"]
        E2["evaluate #2 pre-IO<br/>+ revision drift check"]
        FS[RestrictedWorkspace I/O]
    end
    CEDAR["CedarPolicyEngine<br/>schema-validated, case-normalized,<br/>revision-pinned"]
    AUDIT[(audit chain<br/>every decision recorded)]
    POLICIES[("policies.cedar<br/>operator-authored bundle")]

    POLICIES --> LOAD
    startup -.->|composed engine + gate| req
    DISP --> E1
    E1 --> CEDAR
    CEDAR --> DEC
    DEC -->|deny/error/drift| AUDW
    DEC -->|allow read/list| AUDW --> E2
    DEC -->|allow write| GATEW --> E2
    E2 --> CEDAR
    E2 -->|revision match + allow| FS
    AUDW --> AUDIT

    style CEDAR fill:#1a5c1a,color:#fff
    style AUDIT fill:#1a3c5c,color:#fff
```

---

## 5. Source-file and function inventory

### Files M4.6 must change

| File | Change | Size of change |
|---|---|---|
| `src/miku/config.py` | Add `policy_schema_path` (optional, default packaged) + `policy_policies_path` (required for enablement) to `Settings`; validation: readable, within size bound, disjoint from state/workspace as applicable | Small, security-critical |
| `src/miku/server_cli.py` | Composition: load bundle → construct `CedarPolicyEngine` → pass revision to `verify_startup_integrity` → construct `PermitGate` → inject both into `ToolExecutor`. Startup refusal on any `PolicyLoadError`/store error | Medium, security-critical — *the* production enablement diff |
| `src/miku/app.py` | Status command: report honest engine selection. Deny-all remains the no-policy-file outcome — see decision D1 | Small |
| `src/miku/authorization/service.py` | Possibly none — the executor already implements the target flow. Changes only if audit-surface gaps appear in integration testing | Hopefully zero — verify, don't assume |
| `src/miku/integrity/boot.py` | None expected — already parameterized for `policy_revision` | Zero |
| `docs/DECISIONS.md` | New ADR superseding ADR-022 for production Cedar enablement; record the read-audit design decision (Option A) and the write-approval posture | Documentation |
| `docs/POLICY_MODEL.md` | Update "Production composes DenyAllPolicyEngine" claims; document operator authoring rules for production bundles | Documentation |
| `docs/MILESTONE_4_SPEC.md` or new M4.6 spec section | Canonical spec update for the new startup ordering step (policy load position) | Documentation |

### Test files requiring deliberate modification (ADR-022 enforcement)

These tests currently assert the *absence* of capability and will fail by design — each must be rewritten to assert the new invariant, never deleted:

- tests asserting `DenyAllPolicyEngine` in app/executor/server_cli composition (locate: `grep -rln DenyAll tests/`)
- tests asserting absence of policy fields in `Settings`
- tests asserting production entry points don't import `cedarpy`

### Files that must NOT change

`src/miku/policy/cedar.py` (unless integration reveals a genuine defect — then stop and re-plan), `src/miku/policy/miku.cedarschema`, workspace layer, storage/migrations (no schema change needed — boot rows already carry `policy_revision` as free text), permit machinery.

---

## 6. Dependency and migration impact

| Area | Impact |
|---|---|
| Dependencies | **None.** `cedarpy==4.12.2` is already a runtime dependency, pinned and SBOM-verified |
| Database schema | **None.** `policy_revision` is already a boot-row column populated with the deny-all sentinel; Cedar revisions flow through the same column. The deny-all sentinel (`sha256` of a fixed descriptor) is domain-separated from Cedar revisions by construction |
| Migration/back-compat | Existing state directories upgrade transparently: old boots recorded the sentinel revision, new boots record Cedar revisions. Permits never survive restart, so no cross-revision permit validity question exists |
| API/wire | **None** — closed error vocabulary unchanged; `approval_required` becomes reachable, which is already part of the spec'd wire contract (spec 13.2) |
| Config | Additive fields only; existing configs without policy paths must keep behaving exactly as today (deny-all) — see decision D1 |
| Operational | New operational requirement: operator authors and maintains a `.cedar` policy bundle; the demo/runbook need updating |

---

## 7. Unresolved design decisions (must be resolved before implementation starts)

**UPDATE 2026-12-19: D1–D7 are now resolved in `docs/MILESTONE_4_6_DECISIONS.md`, which supersedes this table. The table below is the historical record of the open questions.**

| # | Decision | Options | Recommendation |
|---|---|---|---|
| D1 | What happens when no policy file is configured? | (a) deny-all exactly as today — safest, preserves existing behavior for existing configs; (b) refuse startup — forces explicit posture but breaks config back-compat | **(a)** — absence of policy config = deny-all; presence = validated Cedar. The posture is always explicit in the boot row's revision |
| D2 | Audit path for reads | Options A/B/C in §4.2 | **A** — compose the full gate |
| D3 | Write path posture in M4.6 | (a) gate composed, writes yield honest `approval_required` though unapprovable without control surface; (b) no gate, writes yield `permit_unavailable` despite policy | **(a) — RESOLVED in MILESTONE_4_6_DECISIONS.md:** accumulation is hard-bounded transactionally (8/session, 64/global caps inside the insert transaction), not merely by TTL; no new admission limiter needed |
| D4 | Multi-agent | Config supports exactly one agent token. Cedar can express many agents, but only one can authenticate | **Defer.** M4.6 keeps single-agent; policies naming other agents simply never match. Multi-agent auth is a separate milestone |
| D5 | Policy file location/ownership hardening | ACL validation of the policy file like the database file? | **Yes, mirror the state-file ACL validation** — the policy file is security-critical configuration; a writable-by-others policy file is a privilege-escalation vector. Needs its own verification step in startup ordering |
| D6 | Should `miku` status command report policy state? | Currently prints fixed `deny_all` JSON | Update to report the composed truth (deny_all vs cedar revision hash prefix) — but this changes the smoke-test contract; pin carefully |
| D7 | Operator approval surface | Wire `control_api` listener in M4.6? | **No — out of scope.** M4.6 is authorization. The control surface is M5. Writes staying unapprovable-in-practice is acceptable and documented |

---

## 8. Security and testing requirements

Existing coverage (174 cedar tests + executor + gateway integration) already includes many required behaviors. M4.6 must add:

### Unit tests
1. Settings parsing of policy paths: valid, missing file, unreadable, oversized, directory-instead-of-file, relative resolution against config parent
2. Policy file ACL validation rejections (mirroring state-file tests)
3. Bundle loading through the production composition path — not just direct engine construction
4. Startup refusal matrix: every `PolicyLoadError` code prevents listener startup
5. Boot row records the exact Cedar revision (not sentinel) when Cedar composed; sentinel unchanged when deny-all

### Integration tests through the real MCP gateway
6. Explicit allow: configured policy permits `read_file` for a path → file contents returned through the full HTTP+MCP stack
7. Explicit deny: forbid rule → `policy_denied`, and **the file demonstrably never opened** (canary content unchanged / no staging created)
8. Default-deny regression: no matching permit policy → `policy_denied` for every tool
9. Write approval flow: policy allows write → first request yields `approval_required` with approval_id; no file created; redemption path still gated by permit machinery (approve through the service layer in-test)
10. Path/workspace restriction: case-variant escape attempts (`SECRET.txt` vs `secret.txt` forbid rules), traversal, absolute paths — existing adversarial suite re-run against the Cedar composition, not just DenyAll
11. Unknown identity: wrong token, missing scope, session confusion — rejected before policy
12. Invalid policy: malformed Cedar, non-case-normalized rules, templates, unknown workspaces — startup refuses with closed codes
13. Engine failure injection: engine raising / returning malformed results mid-run → `policy_error`, nothing executes
14. Revision drift: policy evaluation inconsistency between initial and pre-IO evaluation (test-double engine) → denied
15. Audit completeness: every integration case asserts the durable audit events exist in order — `request_received`, `policy_decided` initial, `policy_decided` pre-IO — proving the read-audit gap is closed
16. Concurrency: parallel identical reads (both execute, both audited); parallel read+write mixtures; parallel identical writes (exactly one redemption, losers fail closed) — extending the analysis in the adversarial self-review
17. Denied-never-executes meta-test: for every deny case above, assert zero filesystem effects via workspace diffing
18. Restart semantics: policy edit + restart → new revision in new boot row, old permits revoked (already true by A5 sweep — assert it in the Cedar composition)

### Regression guards
19. Rewritten ADR-022 successor tests: assert composition is *exactly one of* (deny-all, no policy config) or (Cedar, valid config) — never anything else; no env-var/CLI bypass exists
20. `uv lock --check`, ruff, strict mypy, full suite at every sub-milestone boundary

---

## 9. Sub-milestone breakdown

### M4.6.1 — Configuration surface for policy bundles
- **Objective:** `Settings` gains validated policy-bundle fields; no behavior change yet
- **Files:** `config.py`, config tests
- **Tests:** §8 items 1–2
- **Risks:** path confusion, relative-path resolution bugs, ACL validation gaps
- **Completion:** fields parse/validate correctly; composition still deny-all; full suite green

### M4.6.2 — Startup composition wiring (the enablement diff)

**BOUNDARY CLARIFICATION (2026-12-20, implemented):** M4.6.2 implements ATOMIC Cedar + DeferredPermitGate production composition — there is no Cedar-only intermediate production state, and none is permitted at any point. M4.6.3 performs the empirical audit-ordering, concurrency, approval and recovery validation. The M4.6.3 content below (gate composition/audit) was folded into M4.6.2's composition because audit coverage is inseparable from Cedar activation; what remains for M4.6.3 is the empirical proof, not the wiring.
- **Objective:** `server_cli.py` loads Cedar when configured; boot records real revision; fail-closed startup on any load error; ADR-022 successor ADR written; enforcement tests rewritten
- **Files:** `server_cli.py`, `app.py`, `DECISIONS.md`, enforcement tests
- **Tests:** §8 items 3–5, 12, 19
- **Risks:** THIS IS THE SECURITY-CRITICAL DIFF — a composition bug here *is* the milestone's risk. Ordering relative to the canonical §14.1 startup sequence must be specified exactly (policy load after config validation, before store opening — no store writes depend on it; revision passed to boot registration)
- **Completion:** startup matrix passes; deny-all posture unchanged when unconfigured

### M4.6.3 — Read-path audit (gate composition)
- **Objective:** compose `PermitGate` in production so every request is durably audited before side effects; writes yield honest `approval_required`
- **Files:** `server_cli.py` composition, possibly gate construction ergonomics
- **Tests:** §8 items 6–11, 13–18
- **Risks:** gate construction ordering vs boot state availability; pending-approval accumulation bounded behavior must be verified, not assumed
- **Circular construction dependency — verified during planning, the hardest technical problem in M4.6:** the current startup order is `ToolExecutor(workspace)` → `create_mcp_server(executor)` → `verify_startup_integrity(..., server, ...)` → boot state. But `PermitGate.__init__(store, registry=…, boot=…)` requires the **finished `BootState`** (`permits.py:537`), and the executor must receive the gate at construction (it is immutable thereafter). The cycle: executor needs gate → gate needs boot → boot verification needs the server (`list_tools()` — and the spec forbids accepting tool definitions from any source other than the actual composed server) → server needs executor. Candidate resolutions, to be decided at M4.6.3 start: (a) construct a throwaway server purely for fingerprinting, then build the real executor+server — acceptable only if the fingerprint contract is reinterpreted honestly and documented, since the fingerprinted instance is not literally the serving instance (same construction code, same definitions); (b) a set-once late-binding gate holder inside the executor — new mutablestate machinery in security-critical code, against the design grain; (c) split boot verification into a tool-contract phase that does not require the serving server instance. **This decision materially affects the executor's immutability guarantees and must be resolved in the open with an ADR, not discovered mid-implementation.**

**RESOLVED 2026-12-19 in `docs/MILESTONE_4_6_DECISIONS.md` Part 2: Approach B — a set-once `DeferredPermitGate` adapter implementing the existing `PermitGate` Protocol, additive-only, with the serving server instance fingerprinted exactly as today. The exact startup sequence is defined there in Part 3.**
- **Completion:** audit-completeness tests pass; adversarial suite green against Cedar composition

### M4.6.4 — Documentation, operator guidance, and final review
- **Objective:** POLICY_MODEL.md production claims updated; operator authoring guide for production bundles; runbook; threat-model diff review; full quality gates; independent review of the enablement diff
- **Completion:** the M4.6 enablement diff is small, reviewed, and evidence-backed. **Recommendation: given the audit history of M4.5, the composition diff (M4.6.2+M4.6.3) should receive genuine independent review before sign-off — it is the highest-leverage few lines in the project.**

---

## 10. Ordered implementation checklist

1. Resolve decisions D1–D7 (§7) and record them in DECISIONS.md as draft ADRs
2. Specify the exact startup-ordering position of policy loading in the canonical spec
3. M4.6.1 config surface + tests
4. M4.6.2 composition wiring + ADR-022 succession + rewritten enforcement tests
5. M4.6.3 gate composition + audit-completeness proof
6. Full adversarial suite against the Cedar production composition
7. M4.6.4 docs + independent review of the enablement diff
8. Explicitly out of scope, do not slip in: control API listener wiring, multi-agent auth, hot reload, TUI approval surface

---

## 11. End report — the four required answers

**What already exists:** the entire authorization engine (Cedar adapter, hardened and tested), the complete executor authorization flow including pre-IO re-evaluation and drift detection, the permit/approval machinery, boot-time revision recording, the audit event vocabulary, the control API package, and 174+ passing authorization tests.

**What is missing:** (1) any configuration surface to name a policy bundle; (2) production composition wiring — the five lines that matter most; (3) durable audit for read/list operations in a gate-less composition; (4) an ADR-022 succession decision with rewritten enforcement tests; (5) operator-authored production policy bundles and guidance.

**What must be implemented:** M4.6.1 config → M4.6.2 composition → M4.6.3 gate/audit → M4.6.4 docs+review. No new engine code. No schema migrations. No new dependencies.

**Which security assumptions need validation:** (a) that composing the existing gate in production is safe when approvals can never be approved (accumulation, expiry, restart behavior — verify empirically, don't assume); (b) that the audit-before-side-effect ordering holds for reads under the gate (prove with ordering assertions, not code reading alone); (c) that policy-file ACL validation on Windows actually prevents the tampering scenarios it claims; (d) that nothing in the `PermitGate` construction path assumes state only test compositions provide; (e) that the single-agent model is genuinely acceptable for the demonstration scenarios the FYP requires.

**Nothing in this document is implemented. Production remains deny-all.**
