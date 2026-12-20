# Miku — Security Remediation Changelog (M0 → M4.7 and the M0–M4.7 audit)

Chronological record of security-relevant changes. Dates come from the milestone documents and Git history; where a milestone has no dated report the entry says so instead of guessing.

**Kind** is one of: *Original* (first implementation of a control), *Hardening* (later strengthening, usually after an external audit), *Defect fix* (a bug found during milestone work), *Audit fix* (new in the M0–M4.7 audit, section C).

Sections A and B are prior milestone work, summarized from the repository's own records. Section C is the only work performed by this audit.

---

## A. Foundation through Cedar (M0 – M3.3)

| Date / milestone | Component | Requirement or problem | Original behavior | Change | Benefit | Evidence | Kind |
|---|---|---|---|---|---|---|---|
| 2026-12-03 · M0 | Domain models, policy | Nothing may execute by default | — | Frozen strict models; `DenyAllPolicyEngine` | Unconditional default denial | `MILESTONE_0.md`, ADR-009 | Original |
| 2026-12-03 · M0 | Config, logging | No implicit configuration; no secrets in logs | — | Explicit TOML only; allowlisted JSON log events that drop free text and exceptions | Log output cannot carry tokens, paths or content | ADR-010, `tests/unit/test_logging.py` | Original |
| 2026-12-03 · M1 | Workspace | Tools must not leave the workspace | — | Handle-relative single-component opens with reparse suppression; lexical grammar rejecting traversal, ADS, device and short names | Traversal, symlink, junction and alias escapes fail | ADR-012, `tests/security/test_workspace.py` | Original |
| 2026-12-03 · M1 | Workspace | Writes must not overwrite through a link | — | Stage to a private file, rename by handle; reject multiply-linked files | A late outside alias keeps its old bytes | ADR-014 | Original |
| 2026-12-03 · M1 | Executor | Authorization must be fresh at the side effect | — | One `ToolExecutor`; policy re-evaluated after handles are open | No stale decision reaches I/O | ADR-013 | Original |
| 2026-12-03 · M2 | MCP gateway | Loopback is not authentication | — | Bearer token before dispatch; identity and session from server state only; strict raw parameter validation; body, session and time limits | Forged identity fields and smuggled arguments rejected | ADR-015, ADR-016, `MILESTONE_2.md` | Original |
| M2.1 (PR #1, merged 2026-12-12; no standalone report) | Policy resource model | `list_files` authorized against the wrong resource | Root-level resource for every listing | Directory-aware resource, reconciled to the canonical model | Subdirectory listings need their own permission | ADR-020, ADR-026 | Hardening |
| 2026-12-03 · M3 | Policy | Real authorization rules | Deny-all only | `CedarPolicyEngine` behind `PolicyEngine`; production stays deny-all | Deterministic policy without exposing it yet | ADR-021, ADR-022 | Original |
| 2026-12-03 · M3.1 | Policy | Case-variant paths bypassed case-sensitive matching (external audit) | Exact-case entity IDs | Case-insensitive `pathKey` | `README.md` and `readme.md` are one resource | ADR-023 | Hardening |
| 2026-12-03 · M3.1 | Policy | Revision ignored engine versions; schema binding incomplete (external audit) | — | Versions in the revision; complete binding check at load | A changed engine or schema changes the revision or refuses to load | ADR-024, ADR-025 | Hardening |
| 2026-12-03 · M3.2 | Policy | Action hierarchies, unlinked templates and unchecked literals could widen policy (external verification) | Accepted | Rejected at load; engine state set once | No silent policy widening | ADR-027 – ADR-030 | Hardening |
| 2026-12-12 · M3.3 | Policy | Revision changed with line endings | CRLF and LF hashed differently | Line-ending canonical text | One revision per policy | ADR-031 | Defect fix |
| 2026-12-12 · M3.3 | MCP gateway | Non-ASCII bearer value caused HTTP 500 | `compare_digest` raised | Grammar check before comparison | 401, never 500; token never echoed | ADR-032 | Defect fix |
| 2026-12-12 · M3.3 | MCP gateway | SDK-private session accessor was unpinned | — | One accessor, pinned by an end-to-end canary | SDK drift fails closed and visibly | ADR-033 | Hardening |
| 2026-12-12 · M3.3 | Packaging | Undeclared direct dependencies | Relied on transitive installs | Declared and test-enforced | Reproducible dependency set | ADR-034 | Hardening |

## B. Authorization, permits, recovery and production composition (M4.0 – M4.7)

| Date / milestone | Component | Requirement or problem | Original behavior | Change | Benefit | Evidence | Kind |
|---|---|---|---|---|---|---|---|
| M4.0 (no standalone report) | Domain | Approvals must bind to exact requests | — | Canonical JSON with domain-separated hashing; intent and binding digests; state machines | Tamper-evident, unambiguous bindings | ADR-036 – ADR-038 | Original |
| M4.0.1 | Source guard | Pydantic validator bypass in production code | Possible | AST guard forbidding `model_construct` and field-replacing `model_copy` | Security models stay validator-consistent | ADR-039 | Hardening |
| 2026-12-13 · M4.1 | Store, audit | Durable, tamper-evident decisions | — | SQLite with CHECKs and triggers; state and audit commit together; hash chain verified at start; instance lock; owner-only state directory | Audit failure rolls back the action; a damaged chain refuses startup | `MILESTONE_4_1.md`, ADR-040 | Original |
| M4.2 (signed off 2026-12-12 per commit `9b846cb`) | Integrity | Tools and workspace must be the verified ones | — | Tool fingerprints vs packaged manifest; workspace-instance identity; boot row only after verification | Tool drift or a swapped workspace blocks startup | `MILESTONE_4_2.md`, ADR-041 | Original |
| M4.3 (signed off 2026-12-13) | Control plane | Human approval through a separate identity | — | Approvals with dedup and caps; DPAPI-protected content; `op1_` credentials stored as digests; boot-bound sessions; role bits; loopback control API; echo-bound decisions; login rate limit | An agent credential cannot approve; a decision cannot land on another request | `MILESTONE_4_3.md`, ADR-042 – ADR-044 | Original |
| M4.3 | Control plane | Pre-sign-off audit findings | — | Streaming body cap, access-denied auditing and related corrections | — | ADR-045 | Hardening |
| M4.4 (signed off 2026-12-14) | Permit gate | A policy Allow must not be write authority | Allow alone could write in a permitting composition (ADR-035) | `PermitGate`: single-use redemption, commit gate before rename, executor-path audit | At-most-once write per approval | `MILESTONE_4_4.md`, ADR-046, ADR-048 – ADR-051 | Original |
| M4.4 | Permits | Divergent second permit secret | Every permit would have been unredeemable | One secret, minted once | Redemption works and stays verifiable | ADR-047 | Defect fix |
| 2026-12-15 · M4.5 | Recovery | Crashes mid-write | Unreconciled attempts | Identity-based reconciliation; `INDETERMINATE` for unprovable outcomes; orphan scan | Honest outcomes after a crash; nothing retried | `MILESTONE_4_5.md`, ADR-052 | Original |
| M4.5 remediation | Recovery, store | External audit and re-audit findings | Deletion without durable intent; chain identity not preserved across migration | Write-ahead deletion intent; migration checkpoint | No unattributed deletion; migrations cannot alter the chain | ADR-052 amendment | Hardening |
| 2026-12-20 · M4.5 final | Store | Trigger allowed a combined terminal+identity update; FK check ran after writes | — | Additive migration 0004; FK check before any write | Schema-level invariant; no write on a broken store | ADR-053, ADR-054 | Hardening |
| M4.6.1 | Policy files | External policy files must be trustworthy | — | Type, reparse, ACL, size and encoding checks; read once; substitution check | No content swap between check and load | `MILESTONE_4_6_1_REPORT.md` | Original |
| M4.6.2 | Composition | Enable Cedar in production safely | Deny-all only | Cedar composed only with the full audit gate via set-once `DeferredPermitGate`; no switch selects Cedar alone | Reads can run under policy; writes still need approval | ADR-055 | Original |
| M4.6.3 | Validation | Empirical proof of the composition | — | Adversarial and concurrency suites; one stale docstring corrected | 1,542 passed | `MILESTONE_4_6_3_REPORT.md` | Hardening |
| M4.7.1 | Composition | Operators need a live control plane | Control API existed only in tests | Second loopback listener composed with Cedar; shared registry and boot state; ordered start/stop; bind failure fatal | Approvals work in production; no half-composed state | `MILESTONE_4_7_1_REPORT.md`, ADR-056 | Original |
| M4.7.2 | Workspace | Recovery scan could not enter subdirectories | A workspace with one subdirectory could never restart | Untyped opens request the list/read bit | Restart works on populated workspaces | `MILESTONE_4_7_2_REPORT.md` | Defect fix |
| M4.7.3 | Control plane | Record human reconciliation of `INDETERMINATE` | No endpoint | Approver-only, insert-only annotation with its own vocabulary | Audited reconciliation without state change | `MILESTONE_4_7_3_REPORT.md`, ADR-056 | Original |

## C. New in the M0–M4.7 security audit (2026-12-20, branch `security/remediation-m0-m4.7`, uncommitted)

| Finding | Component | Problem | Original behavior | Change | Benefit | Evidence | Kind |
|---|---|---|---|---|---|---|---|
| AUD-01 | `control_api/app.py`, `logging.py` | Unanticipated failures left the control plane raw | Malformed id on the content route → plain-text 500 and a uvicorn traceback; `_audit` leaked raw `sqlite3` errors | Malformed id → `404 not_found`; `_audit` maps driver failures to `StoreError`; `ClosedFailureBoundary` returns `internal_error`, consumes the exception and logs one allowlisted event | Every control-plane failure is a closed code; no traceback bypasses allowlisted logging | `tests/control/test_security_audit_remediation.py` (2 tests) | Audit fix |
| AUD-02 | `control_api/auth.py` | Unauthenticated audit growth | Every rate-limited login appended an event (60 → 60) | One marker per saturation episode (60 → 6) | Callers without a credential cannot grow the store or hold its write lock without bound | same module (2 tests) | Audit fix |
| AUD-03 | `storage/_win32.py` | ACL check ignored the owner | Foreign-owned object with a user-only DACL accepted | Owner must be the user, SYSTEM or Administrators | A foreign owner cannot later reopen the state directory or a policy file | `tests/storage/test_acl_owner_verification.py` (5 tests; owner simulated, see report) | Audit fix |
| AUD-04 | `DEMO_RUNBOOK.md`, `THREAT_MODEL.md`, `MILESTONE_4_7_DECISIONS.md` | Docs said the echo forces content review | Overclaim | Wording corrected; behavior pinned by a test | Operators are told the truth about what the echo proves | 1 truth-pin test | Audit fix (documentation only) |
| AUD-05 | `control_api/app.py` | Invalid filters reported as a store outage | `500 store_unavailable` | `400 invalid_request` | Accurate health signal | 3 parametrized tests | Audit fix |
| — | `tests/integrity/test_tripwire.py` | Reviewed-set coverage | 16 files | `app.py`, `auth.py`, `logging.py` re-baselined with reasons; `storage/_win32.py` added | ACL enforcement now trips review | 17 tripwire cases pass | Audit fix |
| — | `docs/DECISIONS.md` | Decision record | — | ADR-057, including the decisions deliberately left to the owner | Traceable remediation | — | Audit fix |

**Found by the audit and not changed by the audit itself** (see the audit report, section 7): AUD-06 configuration-file permissions (Low), read-before-decide enforcement (design option), AUD-07 no CI, AUD-08 recovery diagnostics, AUD-09 listener-wide login lockout, AUD-10 lingering expired permit secrets, AUD-11 unauthenticated OAuth metadata. AUD-06, read-before-decide and AUD-07 were subsequently resolved — see section D; the rest remain open.

## D. Audit-conditions remediation (2026-12-20, same branch, uncommitted)

| Finding / condition | Component | Problem | Original behavior | Change | Benefit | Evidence | Kind |
|---|---|---|---|---|---|---|---|
| AUD-06 | `config.py`, `server_cli.py` | The TOML holding the MCP bearer token was not permission-checked | Any readable file accepted; secrecy of the token depended on operator habit | `load_private_settings` validates owner, DACL, file type, reparse status, size and substitution before parsing; `miku-server` refuses anything else; no bypass exists | The agent credential cannot silently sit in a shared or tampered file; a permissive file fails startup closed | `tests/security/test_config_file_security.py` (22 tests) | Audit fix |
| ADR-057 open decision | `authorization/permits.py`, `storage/repositories.py`, `control_api/app.py`, `storage/errors.py` | An approver could grant without ever retrieving the content; the echo proved only identity of the decision | Approval required only correct echoes, role and freshness | The approve transaction requires a durable retrieval record binding operator, approval and boot; the record commits before content is served; refusal is the closed `409 content_not_retrieved` with no state mutation | Rubber-stamp approval without content production is impossible by construction; rejection stays friction-free because it cannot authorize | `tests/control/test_content_retrieval_before_approval.py` | Audit fix |
| AUD-07 | `.github/workflows/ci.yml` | Every quality gate existed only as a local habit | No CI | Windows workflow running lock check, frozen sync, full pytest, ruff format, ruff lint, strict mypy, tripwire and pip-audit; SHA-pinned actions, pinned uv, minimal permissions, no secrets, no continue-on-error | Gate regressions become visible on every push and pull request | the workflow itself; local validation recorded in the conditions report | Audit fix |
| — | `tests/integrity/test_tripwire.py` | Configuration enforcement was outside review coverage | 17 reviewed files | `config.py` added; four remediated files re-baselined with reasons; `implementation.version` stays 2 (justification in ADR-058) | A silent weakening of config validation or retrieval enforcement trips review | 18 tripwire cases pass | Audit fix |
