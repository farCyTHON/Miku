# Milestone 4.7 — Operator Approval Control Plane: Implementation Plan

**Date:** 2026-12-20. **Status:** planning only — no production code changed. **Companion document:** `docs/MILESTONE_4_7_DECISIONS.md` (evidence-based decision resolution).

## 0. The central finding

**M4.7, like M4.6, is a composition milestone — not a construction milestone.** The operator control plane was built and tested in M4.3 and has been hardened through every audit round since. What does not exist is the production wiring: `server_cli.py` never creates the control application, never starts its listener, and — critically — never shares the permit secret registry with it. The gap is small in diff size and large in security leverage, exactly like the Cedar enablement was.

## 1. What already exists (verified at source, not assumed)

### 1.1 The complete control application — `src/miku/control_api/app.py` (649 lines)

- **12 endpoints** under `/control/v1`: session login/logout, status, approval list/detail/content, approve, reject, permit list/revoke, audit read/verify — matching spec 10.2's table except one row (§1.5).
- **Authentication**: `authenticate()`/`login()` in `auth.py` — bearer-session only, boot-bound sessions, 256-bit tokens stored as domain-separated digests, idle 15 min / absolute 8 h expiry, MCP tokens fail like any wrong token because only operator session digests exist in the lookup.
- **LoginRateLimiter**: 5 failures per rolling minute, process-local, thread-safe, itself audited.
- **HostOriginGuard**: exact `127.0.0.1:<port>` Host, absent-or-exact Origin, no CORS, no cookies (no CSRF surface).
- **`_json_body`**: streaming 64 KiB cap enforced incrementally (F4 remediation), strict JSON-object-only, content-type required.
- **Role enforcement**: bitmask roles with `_deny` auditing every wrong-role attempt as `operator_access_denied`; `admin` does not imply `approver`.
- **Content endpoint separation**: `GET /approvals/{id}` is viewer-level metadata + intent document; `GET /approvals/{id}/content` is approver-only and digest-verified at read time — pending content is not exposed more broadly than necessary (spec 10.2/10.3).
- **Echo binding**: approve and reject both require `intent_hash` + `content_sha256` echoes; mismatch changes nothing and returns 409 (ADR-043 stricter reading).
- **Audit integration**: control reads audited at summary level (ADR-044); login success/failure, decisions, revocations all durable.
- **`create_control_app` / `control_asgi_app` / `validate_loopback_binding`**: the servable factories already exist — including the loopback-only binding validator, currently unused because nothing composes it.

### 1.2 The genuine approval machinery it invokes

- `PermitService(ApprovalService)` — `ApprovalService` holds the control-plane transitions: `approve`, `reject`, `revoke_issued_permit`, `read_pending_content`, admission inspection. The control app constructs its own `ApprovalService` over the same store — no logic duplication, no database shortcut.
- Pending content DPAPI protection (user-scope, per-row entropy, `CRYPTPROTECT_UI_FORBIDDEN`) with deletion semantics verified in `test_pending_content_lifecycle.py` (11 tests).
- Echo-verified A2 approval transaction with queue caps (8/session, 64/global), TTLs 240/120, boot/revision/fingerprint re-validation — all invariant-pinned by the M4.6.3 empirical evidence.

### 1.3 Operator provisioning — `src/miku/operator_cli.py` (117 lines)

- `miku-operator add/disable` console script (already registered in `pyproject.toml`).
- 256-bit `op1_`-prefixed credentials printed exactly once; only domain-separated digests stored; grammar distinct from MCP tokens so cross-pasted tokens fail syntactically.
- Provisioning requires the state-directory single-instance lock — the gateway must be stopped; manual secure-paste handoff (ADR-042, D-5 approved).
- Disable revokes all sessions in the same transaction.

### 1.4 Test infrastructure — `tests/control/` (65 tests)

- `LiveControlServer`: a real uvicorn loopback listener in a daemon thread — **the exact threading model production needs**, already proven in tests.
- Full coverage: authentication, rate limiting, role denials, echo mismatch, expiry, streaming body caps, approval service transitions, content lifecycle.

### 1.5 The one spec'd endpoint that does NOT exist

`POST /control/v1/attempts/{id}/annotate` (spec 10.2, final row) is absent from the route table. Inspection correction: the existing `attempt_annotated` machinery is **recovery-internal** (`AttemptAnnotationReason` is a closed recovery vocabulary — staging-deletion intent and cleanup annotations, actor RECOVERY), not an operator-facing annotation transition. The spec endpoint — an approver annotating an `INDETERMINATE` outcome, audit-only — requires extending the closed vocabulary or adding a payload variant (see D5 in the decisions document). This is a genuine implementation gap, larger than a routing omission but still small.

## 2. What is missing — the actual M4.7 scope

1. **Production composition**: `server_cli.py` never creates the control app or starts its listener. `tests/security/test_production_composition.py` currently *pins its absence* (`test_control_api_listener_remains_absent`) — an M4.6.2 invariant that must be formally retired by a successor ADR, exactly as I12 was.
2. **The shared-registry correctness constraint**: `create_control_app` accepts a `registry` parameter. Production must pass **the same `SecretRegistry` instance** the gateway's `PermitService` uses. Approval writes the permit secret into the registry; redemption reads it. Divergent registries would make every approval un-redeemable — writes could never execute, a fail-closed but completely broken system. This is the single most important wiring invariant of the milestone.
3. **Two-listener process architecture**: uvicorn serves one app per `Server`; the MCP gateway currently runs as the single blocking `uvicorn.run`. The control listener needs its own `uvicorn.Server` in a managed thread (the test-proven pattern) with correct startup ordering, bind-failure semantics, and shutdown ordering.
4. **The annotate endpoint** (§1.5).
5. **Boot-binding coherence**: `ControlContext.boot` must be the identical verified `BootState` the gateway composition uses — sessions, approvals and audit must bind to the same boot identity.
6. **Operator-facing documentation**: the provisioning → login → review → decide workflow is currently undiscoverable except by reading spec text.

## 3. Architecture diagrams

### 3.1 Current production architecture (M4.6.3 state)

```mermaid
flowchart TB
    subgraph process["miku-server process (production)"]
        MCP[MCP listener<br/>127.0.0.1:port] --> GW[Starlette MCP app]
        GW --> EXEC[ToolExecutor]
        EXEC --> CEDAR[CedarPolicyEngine]
        EXEC --> DG[DeferredPermitGate]
        DG --> PS[PermitService]
        PS --> REG[(SecretRegistry<br/>in-memory)]
        PS --> STORE[(SQLite state store)]
        EXEC --> WS[RestrictedWorkspace]
    end
    OPERATOR[Human operator] -.->|no path exists| X[control plane<br/>NOT COMPOSED]
    PS -.->|approvals created but<br/>never decidable| STORE
```

### 3.2 Proposed M4.7 architecture

```mermaid
flowchart TB
    subgraph process["miku-server process (production)"]
        subgraph listeners["two loopback listeners, structurally separated"]
            MCP[MCP listener<br/>127.0.0.1:mcp_port]
            CTRL[Control listener<br/>127.0.0.1:8766<br/>HostOriginGuard]
        end
        MCP --> GW[Starlette MCP app]
        CTRL --> CAPP[Control Starlette app]
        GW --> EXEC[ToolExecutor]
        EXEC --> CEDAR[CedarPolicyEngine]
        EXEC --> DG[DeferredPermitGate]
        DG --> PS[PermitService]
        CAPP --> AS[ApprovalService<br/>control-plane transitions]
        PS --> REG[(ONE shared<br/>SecretRegistry)]
        AS --> REG
        PS --> STORE[(SQLite state store)]
        AS --> STORE
        EXEC --> WS[RestrictedWorkspace]
    end
    AGENT[MCP client/agent] -->|bearer token| MCP
    OPERATOR[Human operator<br/>miku-operator provisioned] -->|op1_ credential → session| CTRL
    AGENT -.->|never accepted| CTRL
    OPERATOR -.->|never accepted| MCP
```

### 3.3 Startup sequence extension (inserts into the approved M4.6 sequence)

Steps 1–13 unchanged (M4.6.2 composition). Then:

```
14.  recover_interrupted_boot (unchanged)
14.5 [NEW] create_control_app(store, boot, SHARED registry) — wrapped in
     HostOriginGuard; validate_loopback_binding enforced
14.6 [NEW] control uvicorn.Server thread started; block until .started or
     startup timeout — bind failure (port occupied) is FATAL: no listeners
     start, process exits closed
15.  create_starlette_app + uvicorn.run (MCP listener) — first request possible
     only with BOTH listeners fully bound
     shutdown: MCP exit → control server.should_exit → thread join (bounded)
```

## 4. Source-file and function inventory (composition touch points)

| File | Role in M4.7 |
|---|---|
| `src/miku/server_cli.py` | The composition diff: control app creation, listener thread, shutdown ordering |
| `src/miku/control_api/app.py` | Annotate endpoint addition only; otherwise unchanged |
| `src/miku/control_api/auth.py` | Unchanged — already complete |
| `src/miku/authorization/permits.py` | Unchanged — `ApprovalService` already exposes every control-plane transition |
| `src/miku/operator_cli.py` | Unchanged — provisioning already complete |
| `src/miku/storage/repositories.py` | Unchanged — annotate machinery exists (`attempt_annotated`) |
| `tests/control/support.py` | Reuse `LiveControlServer` patterns; no production logic here |
| `tests/security/test_production_composition.py` | Successor tests for the retired absence-invariant |
| `docs/DECISIONS.md` | ADR-056 proposal (control-plane production composition) |

## 5. Dependency and migration impact

- **No new dependencies**: uvicorn, Starlette already pinned.
- **No schema migration**: operators, sessions, approvals, audit vocabulary all exist (migrations 0001–0004).
- **No configuration surface change required** for the core milestone: the control port is fixed at 8766 per spec default (D3 in the decisions document examines whether configurability is needed — recommendation: fixed, because the port number is meaningless to security as long as binding is loopback-only, and every new config knob is a new misuse surface).
- **`implementation.version` and tool manifest**: unchanged — the control plane touches no fingerprinted tool contract.

## 6. Security analysis of the composition decision

Questions 1–9 from the commissioning brief, answered against actual code:

1. **Operator authentication**: boot-bound bearer sessions from 256-bit credentials, digest-only storage, rate-limited login — *already implemented and tested*.
2. **Credential provisioning/storage**: `miku-operator` CLI, print-once, manual secure paste — *already implemented*; what M4.7 adds is the operator workflow documentation.
3. **Content exposure minimization**: viewer sees metadata+intent; content is approver-only and digest-verified — *already correct*; no content in logs or audit payloads (audit carries digests, verified in pending-content tests).
4. **Genuine transitions**: the control app invokes `ApprovalService.approve/reject/revoke` — the identical service class the gateway's `PermitService` extends — *no duplication possible by construction*.
5. **Binding/replay/audit preservation**: unchanged by composition; the M4.6.3 empirical evidence covers it. M4.7 must add the missing end-to-end proof: approval granted *through the HTTP endpoint* redeems *through the executor* — the cross-plane integration test.
6. **Unauthorized access prevention**: loopback-only + exact Host/Origin + session auth + role bits — *already implemented*; M4.7 regression-tests them against the production-composed listener specifically.
7. **Isolation from MCP surface**: separate listener makes cross-application of middleware/auth structurally impossible — *already the design*; composition must not collapse the two listeners onto one port for convenience.
8. **Startup/shutdown/recovery**: control listener starts after recovery, before the MCP listener accepts; bind failure is fatal to startup (§7 decision D3); shutdown is MCP-first-then-control with bounded join.
9. **Unavailability when prerequisites unmet**: no verified boot → no control app (it cannot be constructed before step 12/13); store failure → closed errors; **deny-all mode decision in D1**.

## 7. Open design decisions (resolved in MILESTONE_4_7_DECISIONS.md)

- **D1**: control plane in deny-all mode — start it or not?
- **D2**: threading model for the second listener in one process.
- **D3**: port configurability and bind-failure semantics.
- **D4**: the shared-registry invariant — enforcement and regression proof.
- **D5**: the missing annotate endpoint — implement now or defer?
- **D6**: mid-run control-plane death — posture (audited degradation vs shutdown).
- **D7**: MCP client self-approval impossibility — what structural proof is required?

## 8. Sub-milestone breakdown

### M4.7.1 — Composition wiring and startup ordering

- **Objective**: server_cli composes the control listener in cedar mode per the §3.3 sequence; deny-all behavior per D1.
- **Files**: `server_cli.py`, composition tests.
- **Tests**: startup ordering probes (recovery → control bind → MCP listener), bind-failure fatality, shutdown ordering, boot identity coherence, absence/presence per D1, no env/CLI bypass.
- **Risks**: threading lifecycle bugs; silent half-startup. **Completion criteria**: full suite green; ordering empirically pinned.

### M4.7.2 — Cross-plane end-to-end validation

- **Objective**: the capstone proof — write approval granted through the real HTTP control endpoint redeems through the real executor; plus negative matrix (MCP token at control plane, control session at MCP plane, wrong Host/Origin, role denials, echo mismatch, expired approval).
- **Files**: new `tests/integration/test_control_plane_e2e.py`.
- **Risks**: shared-registry divergence — this sub-milestone is precisely what catches it.
- **Completion criteria**: the full lifecycle executes over HTTP; the negative matrix is complete; audit chain valid end-to-end.

### M4.7.3 — Annotate endpoint and ADR succession

- **Objective**: implement spec 10.2's final endpoint row using existing storage machinery; ADR-056 retires the absence invariant; operator workflow documented.
- **Files**: `control_api/app.py`, `DECISIONS.md`, control tests, `docs/DEMO_RUNBOOK.md` addition.
- **Completion criteria**: spec endpoint table fully implemented; ADR-056 accepted; full quality gates.

## 9. Test strategy summary

1. **Composition tests** (successor to the absence-invariant suite): presence/absence per mode, shared-registry identity assertion, boot identity coherence, startup ordering, bind-failure fatality, shutdown ordering.
2. **Cross-plane end-to-end**: HTTP-granted approval → executor redemption → file written; replay/modification/expiry refusals; the audit chain spanning both planes valid.
3. **Negative matrix at the production-composed listener**: MCP bearer token, malformed sessions, cross-plane token confusion, wrong Host/Origin, role violations, rate limiting — against the production wiring, not only test compositions.
4. **Regression**: full suite; tripwire implications assessed honestly (server_cli is already in the reviewed set; control_api/app.py may need to join it when the annotate endpoint lands).
5. **Adversarial review**: the composition diff gets the same independent-review treatment as M4.5/M4.6 received.

## 10. Explicit non-goals for M4.7

No TUI (M5). No multi-agent authentication. No policy hot reload. No two-person approval rule (D-8 future work). No remote/network exposure beyond loopback. No changes to Cedar, the executor, the permit state machine, TTLs, or the audit vocabulary beyond what the annotate endpoint uses (already existing). No credential-file handoff mechanism — manual paste remains the approved D-5 decision.

## 11. Acceptance criteria for the milestone series

1. An operator provisioned by `miku-operator` can log in at the production-composed control listener, inspect a pending approval, view exact content (approver role), approve with correct echoes, and the write then executes through the genuine redemption path — all durable-audited end-to-end.
2. Every negative path in §9.3 refuses closed.
3. Deny-all mode behavior is exactly as decided in D1, pinned by tests.
4. No regression in any existing invariant; full suite + all quality gates green; adversarial review of the composition diff complete.
