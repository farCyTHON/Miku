# Miku — Security Audit, Remediation and Project Evolution Report (M0 → M4.7)

- **Date:** 2026-12-20
- **Audited state:** branch `security/pre-audit-m0-m4.7`, commit `a9b31d5` (`checkpoint: Miku M0-M4.7 before security audit`)
- **Remediation branch:** `security/remediation-m0-m4.7` (uncommitted working tree on top of `a9b31d5`)
- **Environment:** Windows 11 x64, local NTFS, CPython 3.14, medium-integrity (non-elevated) user with symlink privilege
- **Verdict:** **PASS WITH CONDITIONS** (section 9)

**Independence limit, stated up front.** The M4.6 and M4.7 milestones were implemented in the same working sessions that produced this audit. The audit re-read the code and attacked it with new probes rather than re-running milestone evidence, but it is not independent of that implementation. Section 9 makes an outside review of this remediation a condition.

---

## 1. Executive summary

**What Miku is.** A local-first MCP tool gateway for Windows. An MCP client (an agent) can ask for three filesystem tools — `list_files`, `read_file`, `write_file` — inside one dedicated workspace. Miku decides in trusted code whether each call runs: Cedar policy authorizes it, a human operator must approve every write, and a single-use permit bound to the exact request is the only thing that lets a write reach the disk. Every decision is recorded in a hash-chained SQLite audit log.

**The problem it solves.** A model can be manipulated into requesting a harmful tool call. Miku does not try to judge the model; it constrains what a request can do once it crosses the execution boundary.

**Architecture now.** One process, two loopback listeners: the MCP gateway on `127.0.0.1:8765` (agent bearer token) and, only when a Cedar policy bundle is configured, the operator control plane on `127.0.0.1:8766` (operator credentials, boot-bound sessions, role bits). Both share one durable store, one verified boot state and one in-memory permit-secret registry.

**Overall assessment.** The core guarantees held under independent attack: no probe produced an unauthorized read, an unapproved write, a workspace escape, a permit replay, or a cross-plane credential crossover. The defects found are on the edges of the newest surface (the control plane) and in one long-standing ACL helper. None is Critical, High or Medium.

| Class | Found | Fixed | Open |
|---|---|---|---|
| Confirmed vulnerabilities | 2 (both Low) | 2 | 0 |
| Missing defense-in-depth | 2 (both Low) | 1 | 1 (AUD-06, needs a decision) |
| Documentation inconsistency | 1 | 1 (docs corrected; design option open) | 0 |
| Correctness defect, no security impact | 1 | 1 | 0 |
| Informational / accepted residual | 5 | — | 5 (documented) |

**Release readiness.** Suitable for the supervised classroom demonstration it is built for. Not ready to be described as release-hardened until the conditions in section 9 are met.

---

## 2. Project evolution from the beginning

Sources: the ten commits in Git history, `docs/MILESTONE_*.md`, `docs/DECISIONS.md` (ADR-001 to ADR-057) and the code. Where a milestone has no dedicated report, that is said rather than filled in.

| Commit | Date | Content |
|---|---|---|
| `73b87be` | 2026-12-03 | Secure MCP gateway foundation (M0–M2) |
| `6223b10` | 2026-12-03 | Cedar engine, path key, resource models (M3, M3.1) |
| `1bf4627`, `d691d37` | 2026-12-03 / 12 | M3.2 action-hierarchy hardening; PR #1 merge (M2.1 directory policy) |
| `9b846cb` | 2026-12-12 | M4.2 signed off (includes M3.3–M4.1) |
| `9ebfb8f` | 2026-12-13 | M4.3 signed off |
| `1391a37` | 2026-12-14 | M4.4 audited and signed off |
| `1e99551`, `3c1c2e6` | 2026-12-15 / 20 | M4.5 crash recovery; recovery hardening finalized |
| `a9b31d5` | 2026-12-20 | Checkpoint of M4.6.1–M4.7.3, previously uncommitted |

### M0 — Engineering foundation
- **Objective:** a buildable, typed, linted package with nothing executable.
- **Introduced:** `pyproject.toml`, `uv.lock`, strict mypy, ruff, pytest; frozen pydantic contracts; `DenyAllPolicyEngine`; explicit TOML configuration; allowlisted JSON logging that cannot serialize free text (ADR-007 to ADR-010).
- **Security controls:** unconditional default denial; no environment-variable configuration; log sanitization.
- **Incomplete:** no tools, no MCP, no policy.

### M1 — Restricted workspace and tool execution
- **Objective:** three filesystem operations that cannot leave the workspace.
- **Introduced:** `RestrictedWorkspace` on native Windows handles (`NtCreateFile` one component at a time, relative to held directory handles, reparse processing suppressed), lexical path grammar, staged writes committed by handle rename, `ToolExecutor` as the only entry point with a second policy check after handles are open (ADR-012 to ADR-014).
- **Defects/hardening:** hard-link and case-alias handling; rejection of ADS, device names, short names.
- **Evidence:** 258 passed, 6 skipped (the six symlink tests needed a privilege the account lacked at the time).
- **Incomplete:** not reachable by any external caller.

### M2 — MCP gateway and authentication
- **Objective:** expose the executor over MCP without granting authority.
- **Introduced:** MCP SDK 2.3.0 Streamable HTTP at `/mcp`, loopback-only; local bearer token; identity and session taken only from server-owned state; strict raw `tools/call` validation; body, session and time limits (ADR-015, ADR-016).
- **Evidence:** 298 passed, 6 skipped. Production still deny-all.

### M2.1 — Directory-policy enforcement
- **Objective:** authorize `list_files` against the directory actually listed.
- **Evidence in repo:** PR #1 (`d691d37`), ADR-020, and ADR-026, which records that PR #1 was reconciled to the canonical resource model rather than merged as written. There is no standalone M2.1 report.

### M3, M3.1, M3.2 — Cedar policy engine and hardening
- **Objective:** real authorization rules behind the `PolicyEngine` interface.
- **Introduced:** `CedarPolicyEngine` over `cedarpy` 4.12.2 (ADR-021); production kept deny-all (ADR-022).
- **Defects found by external audits and fixed:** case-sensitive matching on a case-insensitive filesystem → `pathKey` (ADR-023); revision did not cover engine versions (ADR-024); incomplete schema-binding check (ADR-025); action hierarchies and unlinked templates could widen policy (ADR-027, ADR-028); unvalidated literals (ADR-029); mutable engine state (ADR-030).
- **Evidence:** 457 → 580 → 641 passed, 6 skipped.

### M3.3 — Pre-Milestone 4 hardening
- **Defects fixed:** policy revision changed with line endings (ADR-031); a non-ASCII bearer value produced HTTP 500 instead of 401 (ADR-032); the one SDK-private session accessor was unpinned (ADR-033); undeclared direct dependencies (ADR-034).
- **Recorded limit:** ADR-035 — a policy Allow alone could perform a write in a permitting composition; Cedar must not reach production before permits and audit exist.

### M4.0 — Authorization and approval domain foundations
- **Evidence in repo:** `docs/MILESTONE_4_SPEC.md`, ADR-036 to ADR-039, `domain/canonical.py`, `domain/permits.py`. No standalone report.
- **Introduced:** canonical JSON (`miku-json/1`) with domain-separated hashing; intent and binding digests; approval and permit state machines; an AST guard forbidding pydantic validator bypasses in production source.

### M4.1 — Durable store and audit chain
- **Introduced:** SQLite store with schema CHECKs and triggers enforcing state machines, `BEGIN IMMEDIATE` transactions that commit state and audit together, a hash-chained append-only audit table verified at every start, a single-instance lock, an owner-only state directory (ADR-040).

### M4.2 — Startup integrity
- **Introduced:** tool-contract fingerprints checked against a packaged manifest, workspace-instance identity, a boot row written only after every check passes (ADR-041).

### M4.3 — Approvals and the operator control plane
- **Introduced:** approval creation with deduplication and caps, DPAPI-protected pending content, `miku-operator` provisioning, boot-bound sessions, role bits, a separate loopback control API with exact Host/Origin checks, echo-bound approve/reject, permit issuance into an in-memory secret registry (ADR-042 to ADR-045). Not composed into production at this stage.

### M4.4 — Permit gate and commit protocol
- **Introduced:** `PermitGate`; single-use redemption (registry pop → verify → one conditional reservation transaction); the commit gate that records `COMMIT_ISSUED` before the rename; executor-path audit (ADR-046, ADR-048 to ADR-051).
- **Defect found:** M4.3 minted a second, divergent permit secret, which would have made every permit unredeemable (ADR-047).

### M4.5 — Crash recovery
- **Introduced:** reconciliation of interrupted attempts by file identity, write-ahead staging deletion, `INDETERMINATE` for unprovable outcomes, orphan scan (ADR-052).
- **Defects found by two external audits and fixed:** deletion without durable intent; audit-chain identity across migrations; a trigger that allowed a combined update (ADR-053, migration 0004); foreign-key check ordering (ADR-054).

### M4.6.1–M4.6.3 — Policy files and production Cedar
- **Introduced:** validated, read-once policy files (type, reparse, ACL, size, encoding, substitution check); production Cedar composition, allowed only together with the full audit gate through the set-once `DeferredPermitGate` (ADR-055); empirical validation. Baseline 1,542 passed.

### M4.7.1–M4.7.3 — Production control plane
- **Introduced:** the control listener composed into `miku-server` exactly when Cedar and the gate exist, with shared registry and boot state, ordered startup/shutdown and a bounded join; a cross-plane end-to-end proof; the operator annotation endpoint (ADR-056).
- **Defect found:** the recovery scan could not enter any subdirectory, so a workspace with one subdirectory could never restart (fixed in M4.7.2).
- **Evidence:** 1,553 → 1,564 → 1,585 passed, 0 skipped.

---

## 3. Current architecture

```mermaid
flowchart LR
  subgraph Untrusted
    A[MCP client / agent]
  end
  subgraph Human
    O[Operator]
  end
  subgraph P["miku-server process (trusted)"]
    M["MCP listener 127.0.0.1:8765<br>bearer token, Host/Origin, strict params"]
    C["Control listener 127.0.0.1:8766<br>HostOriginGuard → ClosedFailureBoundary<br>operator session, role bits"]
    E[ToolExecutor]
    Ce[CedarPolicyEngine]
    G["DeferredPermitGate → PermitService"]
    R[(SecretRegistry<br>memory only)]
    W[RestrictedWorkspace<br>handle-relative NTFS]
    S[(SQLite store + hash-chained audit)]
  end
  A -->|tools/call| M --> E
  E -->|evaluate x2| Ce
  E -->|admit / redeem / audit| G
  G --- R
  G --- S
  E -->|execute| W
  O -->|login, review, approve| C
  C -->|ApprovalService| S
  C --- R
```

**Trust boundaries.** (1) MCP caller: everything it sends is untrusted; identity and session come from server state. (2) Operator: trusted only through an authenticated, boot-bound session with the right role bit. (3) Host and same-user processes: inside the trust boundary; Miku is not an OS sandbox. (4) Workspace content: data, never instruction.

**MCP execution flow.** Bearer check → Host/Origin → strict parameter shape → `ToolExecutor`: revalidate, `request_received` audit, path grammar, Cedar #1 with audit, (writes) permit gate, open handles, Cedar #2 with audit and revision comparison, I/O.

**Approval and redemption flow.**

```mermaid
sequenceDiagram
  participant A as Agent (MCP session S)
  participant G as Gateway
  participant O as Operator
  participant C as Control plane
  A->>G: write_file(path, content)
  G-->>A: approval_required (approval_id)
  O->>C: login → session
  O->>C: GET approval, GET content
  O->>C: approve {intent_hash, content_sha256}
  C->>C: permit ISSUED, secret → registry
  A->>G: identical write_file through session S
  G->>G: pop secret, verify binding, reserve, stage, commit gate, rename
  G-->>A: ok (permit COMMITTED)
```

**Credential boundaries.** Agent tokens match `[A-Za-z0-9_-]{32,512}`; operator credentials are `op1_` + 43 characters; each plane consults only its own verifier. Only domain-separated digests of operator credentials and session tokens are stored. Permit secrets never leave process memory.

**Durable audit vs operational log.** Security decisions go to the audit chain inside the same transaction as the state they describe; an audit failure denies the action. The operational log carries only allowlisted event names.

**Recovery annotations vs operator annotations.** Both are `attempt_annotated` events. Recovery's use actor RECOVERY and a recovery-only vocabulary; operators' use actor OPERATOR and a disjoint vocabulary, and change no state.

---

## 4. Findings

| ID | Severity | Class | Component | Status |
|---|---|---|---|---|
| AUD-01 | Low | Confirmed vulnerability | Control API error handling (M4.3/M4.7) | **Fixed** |
| AUD-02 | Low | Confirmed vulnerability | Login rate-limit auditing (M4.3) | **Fixed** |
| AUD-03 | Low | Missing defense-in-depth | `acl_is_owner_only` (M4.1, reused M4.6.1) | **Fixed** |
| AUD-04 | — | Documentation inconsistency | M4.7 runbook, threat model, decisions | **Docs corrected**; design option open |
| AUD-05 | Informational | Correctness defect | Control API listing filters | **Fixed** |
| AUD-06 | Low | Missing defense-in-depth | Configuration file permissions (M0/M2) | **Open** — decision needed |
| AUD-07 | Informational | Process | No CI pipeline | Open |
| AUD-08 | Informational | Operational | Recovery scan strictness and diagnostics | Accepted, documented |
| AUD-09 | Informational | Accepted residual | Listener-wide login lockout | Accepted, documented |
| AUD-10 | Informational | Hygiene | Expired permit secrets stay in memory until restart | Accepted, documented |
| AUD-11 | Informational | Exposure | Unauthenticated OAuth resource metadata on the MCP listener | Accepted, documented |

### AUD-01 — Unanticipated control-plane failures escaped as raw errors and tracebacks
- **Where:** `control_api/app.py` — `get_approval_content`, `_audit`, and the absence of any catch-all.
- **Weakness:** `get_approval_content` caught only `ApprovalServiceError`. A malformed approval id raised `StoreError` from the repository, which no handler caught. `_audit` let raw `sqlite3` errors (for example a busy database) escape past every endpoint's `except StoreError`.
- **Preconditions:** an authenticated approver for the content route; any authenticated request under store contention for the `_audit` path.
- **Impact:** the client received Starlette's plain-text `Internal Server Error` instead of a closed code, and uvicorn's own logger printed a full traceback with exception text to stderr — outside the allowlisted logging that M0 established. Tracebacks print source lines, not values, so no secret was shown in the reproduced case; the exposure is that any future exception whose message carries a value (pydantic validation errors do) would be logged verbatim.
- **Exploitable?** Yes, trivially, by an authenticated approver; impact is limited to information exposure in the local process log.

### AUD-02 — Unauthenticated callers could append audit events without bound
- **Where:** `control_api/auth.py` — `login`.
- **Weakness:** once the limiter was saturated, every further rejected login still opened a write transaction and appended an `operator_login_failed` event.
- **Preconditions:** none beyond reaching `127.0.0.1:8766` — any local process, including the agent's own host process. No credential needed.
- **Impact:** unbounded growth of the durable store (measured: 60 requests → 60 events) and repeated acquisition of the store's write lock, which the MCP path also needs for its mandatory audit. Availability only; nothing fails open.
- **Not measured:** actual denial of MCP requests through lock contention. The growth is demonstrated; the contention consequence is reasoned.

### AUD-03 — "Owner-only" check did not verify the owner
- **Where:** `storage/_win32.py` — `acl_is_owner_only`, used for the state directory and for policy files.
- **Weakness:** every DACL entry had to name the user, SYSTEM or Administrators, but the object's owner could be anyone. A Windows owner always holds implicit `WRITE_DAC`, so another account that owns the object can re-grant itself access after the check.
- **Preconditions:** another local account must be able to create the state directory or policy file at the configured path first (a writable parent directory). That is a provisioning mistake, not a default.
- **Impact:** that account could later read or alter the store (the audit chain is unkeyed by design) or replace the policy file before the next start, changing what reads the agent is allowed. Writes would still need human approval.
- **Evidence limit:** setting a foreign owner needs `SeRestorePrivilege`; `icacls /setowner Guest` was refused on this non-elevated account. The defect was confirmed by reading the code and by substituting the rendered owner SID at the one native boundary while the DACL walk stayed real. It was not reproduced with a genuinely foreign-owned file.

### AUD-04 — Documentation claimed the echo forces content review
- **Where:** `DEMO_RUNBOOK.md` steps 7–8, `THREAT_MODEL.md` (M4.7 table), `MILESTONE_4_7_DECISIONS.md` D7 item 4 — all written during M4.7.
- **Fact:** `intent_hash` and `content_sha256` are approval metadata returned to every authenticated role. An approver approved a write using only the listing, never calling the content endpoint (reproduced, HTTP 200).
- **What still holds:** the original spec claim (line 212) — the echo prevents approving something other than the request named. Only approvers can decide. MCP-client self-approval remains impossible for the credential-separation reasons, which do not depend on the echo.

### AUD-05 — Caller mistakes reported as a store outage
- `GET /approvals?state=bogus`, `?after=garbage` and `GET /permits?state=bogus` returned `500 store_unavailable`. Misleading health signal; no security impact.

### AUD-06 — The configuration file holding the agent token is not permission-checked (open)
- Policy files must pass the ACL check; the TOML file containing `mcp_bearer_token` is read with no such check. Another local account able to read it obtains agent capability (never operator capability). Verified by reading `load_settings` and `server_cli.main`; no exploit was run. Not fixed because refusing startup on a shared-directory config is a breaking operational change that needs the owner's decision (options in ADR-057).

### AUD-07 to AUD-11 — Informational
- **AUD-07:** the repository has no CI workflow; every gate in this report was run by hand.
- **AUD-08:** startup recovery refuses to start when the workspace holds a directory whose name is outside the path grammar, a multiply-linked file, a reparse point, or more than 1,000 entries in one directory (each reproduced; an outside canary stayed intact). This is deliberate fail-closed behavior, but the only diagnostic is `configuration_rejected`, which does not say why.
- **AUD-09:** five bad logins hold operator login closed for everyone for the window; any local process can keep it closed. Fails closed; already inside the documented local-attacker envelope.
- **AUD-10:** a permit that expires without a redemption attempt keeps its 32-byte secret in the registry until restart; `sweep_expired` has no production caller, so expiry is lazy only. Bounded by the human approval rate; the secret is unusable after the durable expiry.
- **AUD-11:** `/.well-known/oauth-protected-resource/mcp` answers without authentication with non-sensitive SDK metadata.

---

## 5. Before-and-after remediation record

### AUD-01
- **Before:** `GET /control/v1/approvals/not-a-uuid/content` → `500 text/plain "Internal Server Error"`, and `ERROR: Exception in ASGI application` with a traceback ending `miku.storage.errors.StoreError: invalid_input` on stderr.
- **Root cause:** incomplete exception mapping, and no boundary behind it.
- **Files:** `src/miku/control_api/app.py`, `src/miku/logging.py`.
- **Change:** the content route maps a malformed id to `404 not_found`; `_audit` converts any driver failure to a closed `StoreError`; a new `ClosedFailureBoundary` ASGI layer (inside `HostOriginGuard`) plus a Starlette handler return `{"error":"internal_error"}`, consume the exception before uvicorn can log it, and emit one allowlisted `control_request_failed` event.
- **Tests:** `test_malformed_approval_id_on_content_is_a_closed_404`, `test_unexpected_endpoint_failure_is_closed_and_never_logged_raw` (injects an exception carrying a canary string and asserts it reaches neither the response nor the server log, and that the listener keeps serving).
- **After:** `404 application/json {"error":"not_found"}`, no traceback.

### AUD-02
- **Before:** 60 bad logins → 60 audit events.
- **Root cause:** the rate-limited branch audited per request.
- **Files:** `src/miku/control_api/auth.py`.
- **Change:** `LoginRateLimiter.claim_episode_audit()` — a rate-limited rejection is audited once per saturation episode; the flag resets when the window reopens or a login succeeds.
- **Tests:** `test_rate_limited_logins_do_not_append_one_event_per_request` (40 requests → 6 events), `test_each_saturation_episode_is_audited_exactly_once` (a second episode after the window rolls is audited again).
- **After:** 60 bad logins → 6 audit events.
- **Not fixed by this:** the lockout itself (AUD-09).

### AUD-03
- **Before:** with the owner rendered as a foreign SID and a user-only DACL, `acl_is_owner_only` returned `True`.
- **Root cause:** the owner was read but used only to decide whether the OWNER RIGHTS pseudo-SID was acceptable.
- **Files:** `src/miku/storage/_win32.py`.
- **Change:** return `False` unless the owner is the current user, SYSTEM or Administrators.
- **Tests:** `tests/storage/test_acl_owner_verification.py` — foreign owner refused; SYSTEM and Administrators owners still accepted; a foreign-owned state directory makes `open_store` fail with `unsafe_state_permissions`.
- **After:** `False`. The simulated-owner caveat in section 4 applies to this evidence too.

### AUD-04
- **Change:** the three documents now state what the echo proves and that review is a procedural duty. No code changed. `test_echo_binding_proves_identity_of_the_decision_not_that_content_was_read` pins the real behavior so the claim cannot drift back.
- **Not done:** enforcing read-before-decide. Options and a recommendation are in ADR-057.

### AUD-05
- **Files:** `src/miku/control_api/app.py` (`_store_failure`).
- **Tests:** `test_invalid_query_parameters_are_invalid_request` (three cases). **After:** `400 {"error":"invalid_request"}`.

---

## 6. Controls that survived the audit

Each line was checked with a new probe in a disposable workspace, not only by the existing suite.

- **Default deny and fail-closed authorization.** An engine that raises, returns a non-decision, returns Allow without a revision, returns the wrong revision, or flips to Deny before I/O produced `policy_error` or `policy_denied` every time with the gate composed. No write occurred in any case.
- **Human approval for writes.** A permitting policy with no gate → `permit_unavailable`, file absent. With the gate and no approval → `approval_required`, file absent.
- **Permit binding and single use.** Covered by the 61-test concurrency, admission and adversarial group, run three times (61 passed each time).
- **Filesystem confinement.** Code review of the handle-relative backend found no path-based I/O on untrusted input. Recovery over a workspace containing a directory symlink to an outside canary refused to start and left the canary untouched.
- **Credential separation.** An operator credential at the MCP listener → 401. The MCP token at the control plane → 401 (existing test, re-read).
- **Listener isolation.** Valid token with a wrong Host → 421; with a wrong Origin → 403. The server uses `h11`, which rejects duplicate Host headers.
- **Durable audit.** Audit append failure denies the action on every executor path read; the chain verified after every probe.
- **Startup integrity.** Every failure class in `server_cli.main` is caught before a listener exists; recovery errors and integrity errors are `ValueError` subclasses and are in the handled set.
- **Control-plane authorization.** A viewer holding valid echoes → 403 on approve.
- **Supply chain.** `uv.lock` pins 50 packages from `pypi.org` only, with hashes; `pip-audit` over the 31 runtime packages: no known vulnerabilities.
- **Secrets in the repository.** No credentials, tokens or keys in tracked files; `.miku-data/` and `.env*` are ignored.

---

## 7. Remaining risks

| Item | Type | Owner / next action |
|---|---|---|
| AUD-06 config-file permissions | Open finding, Low | Project lead: choose option (b) in ADR-057, then implement with tests |
| Read-before-decide not enforced (AUD-04) | Design option | Project lead: decide on ADR-057 option (b) before the TUI milestone |
| AUD-03 verified only by simulation | Evidence gap | Re-run on an elevated account with a genuinely foreign-owned file |
| No CI (AUD-07) | Process | Add a Windows workflow running the section 8 gates on every push |
| Recovery refusal is not self-explaining (AUD-08) | Operational | Add a closed reason code to the startup log event |
| Listener-wide login lockout (AUD-09) | Accepted residual | Keep; revisit if the control plane ever leaves loopback |
| Same-user processes and administrators can read or edit the store; the audit chain is unkeyed | Accepted residual (spec D-7, threat model) | None; do not claim otherwise |
| Windows x64 / NTFS only | Platform limit | None planned |
| The session accessor depends on one private attribute of `mcp==2.3.0` | Dependency limit | Re-run the session canary on any SDK upgrade |
| Operator credentials do not expire or rotate | Operational | Disable and re-provision; consider rotation later |
| This audit did not fuzz the MCP SDK, did not test Cedar policy semantics beyond the fail-closed probes, and did not run on POSIX | Coverage limit | Include in the outside review |

---

## 8. Verification evidence

| Check | Result |
|---|---|
| Full suite, before remediation (M4.7.3 baseline) | 1,585 passed, 0 failed, 0 skipped |
| New regression tests before the fixes | 9 failed, 4 passed (the 4 are baseline/positive cases) |
| Full suite, after remediation | **1,599 passed, 0 failed, 0 skipped** in 178 s |
| Reconciliation | +8 `tests/control/test_security_audit_remediation.py`, +5 `tests/storage/test_acl_owner_verification.py`, +1 tripwire case (`storage/_win32.py`) = +14 |
| Control-plane, ACL, store and policy-file group | 134 passed |
| Concurrency / admission / cross-plane group, three consecutive runs | 61 passed × 3 |
| Tripwire | 17 passed (17 reviewed files) |
| `ruff format --check` | 171 files already formatted |
| `ruff check` | All checks passed |
| `mypy` (strict) | no issues in 48 source files |
| `uv lock --check` | consistent |
| `git diff --check` | clean |
| `pip-audit`, 31 runtime packages | No known vulnerabilities found |
| Leaked Python processes after the runs | none |
| Platform skips | none |

Probe scripts were kept outside the repository (`%TEMP%\miku-audit`). The original control-plane probe was re-run after the fixes and showed the corrected responses listed in section 5.

---

## 9. Final security assessment

**PASS WITH CONDITIONS.**

No Critical, High or Medium finding was identified, and both confirmed vulnerabilities are fixed with tests that failed before the fix. The conditions:

1. Decide and implement AUD-06 (configuration-file permissions).
2. Decide whether approval must require a prior content read (ADR-057).
3. Have someone who did not write M4.6–M4.7 review this remediation, including a real foreign-owner test for AUD-03.
4. Put the gates in CI.

Passing tests are not the basis for this verdict; the probes in sections 4–6 are. Equally, this audit is one pass by one reviewer with the coverage limits listed in section 7, and it does not show that Miku is free of vulnerabilities.

## 10. Addendum — conditions resolution (2026-12-20, same branch, uncommitted)

*This section was added after the audit closed. Sections 1–9 above are unchanged and describe the audit-time state; where they conflict with this addendum, this addendum is newer.*

Three of the four verdict conditions are now resolved in code; the fourth (independent human review) remains open by nature:

1. **AUD-06 — configuration-file permissions: FIXED.** `miku-server` loads configuration exclusively through `load_private_settings`, which enforces the policy-file rule on the TOML that holds the MCP bearer token: regular file, no reparse points, owner limited to the current user/SYSTEM/Administrators, DACL limited to those principals, bounded single read, device/inode identity and permissions re-validated with the handle still open — all before anything is parsed, failing closed with a reason-coded `ConfigurationError` that never discloses path or token. No environment or CLI bypass exists. Regression evidence: `tests/security/test_config_file_security.py` (22 tests). Compatibility: deliberately breaking for configurations kept in shared directories; the migration path is documented in the demo runbook. Decision record: ADR-058.
2. **Read-before-decide: ENFORCED.** The authoritative approve transaction now requires durable audit evidence that the deciding operator was served exactly this approval's content this boot — separating content retrieval from metadata views, one approval and one operator from another, and current from stale content. The record commits before any content byte is produced, so it exists exactly when content was produced; it does not claim human comprehension. Rejection deliberately does not require retrieval. Regression evidence: `tests/control/test_content_retrieval_before_approval.py`. Decision record: ADR-058.
3. **Independent review: STILL OPEN.** Nothing in this addendum substitutes for a reviewer who did not write M4.6–M4.7 or this remediation.
4. **CI: IMPLEMENTED.** `.github/workflows/ci.yml` runs every quality gate on a Windows runner for each push and pull request with SHA-pinned actions, minimal token permissions and no secrets. The workflow is validated locally (syntax, action inputs, pinned revisions, every gate command) but has not yet executed on a GitHub-hosted runner — the first real run happens when the branch is pushed.

The AUD-04 truth pin was re-expressed as `test_echoes_are_metadata_and_echo_identity_is_not_content_review` in the same module: the original pin demonstrated approval from metadata-only echoes, which is exactly the behavior the retrieval requirement now forbids, so the pin now records the separation — echoes remain metadata visible to every role, echo identity is not content review, and retrieval is what forces production of the bytes.

Additionally, `config.py` joined the integrity-tripwire reviewed set as the configuration enforcement point, with the four remediated files re-baselined; `implementation.version` stays 2 for the reasons recorded in ADR-058. The updated verdict and complete evidence are in `docs/SECURITY_AUDIT_CONDITIONS_REPORT.md`.
