# Miku M4.5 Architecture — Evidence Note

Every major architectural claim in the three diagrams and the presentation,
mapped to the source files inspected. Baseline: branch `milestone/m4.5`, HEAD
`1e99551165497050dc40717340634849ccaf2005`, plus the uncommitted M4.5
remediation working tree (5 modified files, 2 new test modules). No
implementation file was modified for this work.

## Diagram A — current implemented architecture

| Claim | Evidence |
|---|---|
| `miku` is a foundation status command, not a server; prints `{"status":"foundation_only","policy":"deny_all","execution_enabled":false}` | `src/miku/app.py` (entire, esp. `main`); `pyproject.toml` `[project.scripts]` |
| `miku-server` is the real gateway entry point | `pyproject.toml` scripts; `src/miku/server_cli.py` |
| Startup order: config validation → workspace mkdir → open_store → RestrictedWorkspace → ToolExecutor/server construction → verify_startup_integrity → recover_interrupted_boot → Starlette app → uvicorn | `src/miku/server_cli.py` lines 27–69 (exact call sequence) |
| open_store performs lock, quick_check, migration verification, FK + chain verification before writes, migrations with checkpoint, post-migration verification | `src/miku/storage/database.py` (`open_store`, `_verify_quick_and_migrations`, `_check_foreign_keys`, `_verify_schema_objects`) |
| Host restricted to literal `127.0.0.1`; port range-validated | `src/miku/config.py` lines 45–46 (`Literal["127.0.0.1"]`) |
| Endpoint path `/mcp`; DNS-rebinding protection with explicit allowed hosts/origins | `src/miku/gateway/server.py` lines 309–328 (`create_starlette_app`) |
| Bearer-token authentication with scope and resource validation | `src/miku/gateway/server.py` lines 41–70 (`LocalBearerTokenVerifier`), 260–280 (AuthSettings) |
| Exactly three registered tools: `list_files`, `read_file`, `write_file` | `src/miku/gateway/server.py` lines 284–308 |
| Production policy engine is DenyAllPolicyEngine — denies every request without examining content | `src/miku/policy/deny.py` lines 22–27; `src/miku/app.py` lines 14–16 |
| No PermitGate/PermitService injection in production composition | `src/miku/server_cli.py` line 50 (`ToolExecutor(workspace)` — no `permits` argument); `src/miku/authorization/service.py` lines 91–117 |
| Startup integrity: workspace-instance verification, tool fingerprint verification, boot row | `src/miku/integrity/boot.py` lines 90–150 |
| Recovery runs before any listener; failure prevents startup | `src/miku/server_cli.py` lines 52–56; `src/miku/authorization/recovery.py` (`recover_interrupted_boot`) |
| SQLite state store: boots, permits, attempts, hash-chained audit events | `src/miku/storage/database.py`, `src/miku/storage/repositories.py`, `src/miku/audit/chain.py` |

## Diagram B — current MCP request sequence

| Claim | Evidence |
|---|---|
| Invalid/missing bearer token refused before dispatch | `src/miku/gateway/server.py` lines 41–70, 260–280 |
| Tool discovery returns the three tools | `src/miku/gateway/server.py` lines 284–308 |
| DenyAll denies **every** request — including reads, not just writes — before any filesystem access | `src/miku/policy/deny.py` lines 22–27 (unconditional deny); `src/miku/authorization/service.py` lines 130–138 (`_revision_of` raises `policy_denied` before any I/O); `src/miku/domain/models.py` lines 169–174 (default effect `deny`) |
| Client receives structured error with closed code `policy_denied` | `src/miku/gateway/server.py` lines 186–252 (`_failure`, `execute` exception mapping) |
| Errors never forward native messages, paths, or exception text | `src/miku/gateway/server.py` lines 248–252 |
| Write timeouts report `execution_outcome_unknown`, never a false outcome | `src/miku/gateway/server.py` lines 209–248 |

**Documentation-precision note:** the task framing "denies protected
operations" understates reality — the production engine denies *all* tool
operations, reads included. The diagrams state the accurate stronger fact.

## Diagram C — intended write-approval workflow (target design)

| Claim | Evidence |
|---|---|
| Approval TTL 240 s, permit TTL 120 s — fixed constants, not configuration | `src/miku/domain/permits.py` lines 53–56 (`APPROVAL_TTL_SECONDS`, `PERMIT_TTL_SECONDS`); `docs/MILESTONE_4_SPEC.md` D-3 |
| A policy Allow is never execution authority; the permit gate is the execution boundary | `src/miku/authorization/service.py` lines 91–117, 270–291 (`_admit_write`) |
| Approval redemption = identical repeated request bound to tool, arguments, session, workspace | `src/miku/authorization/permits.py` lines 470+, 543+ (`lookup_and_reserve` redemption path) |
| Two-phase write: staging, commit gate, rename; reauthorization before I/O | `src/miku/authorization/service.py` lines 293+ (`_execute_reserved_write`) |
| Restart cancels pending approvals and revokes permits of interrupted boots | `src/miku/authorization/recovery.py` (`cancel_prior_boot_rows` call in `recover_interrupted_boot`); `src/miku/storage/repositories.py` lines 832+, 1282+ |
| Uncertain outcomes finalize INDETERMINATE; no automatic retry | `src/miku/authorization/recovery.py` (`_reconcile_commit_issued`); `docs/MILESTONE_4_SPEC.md` §12/§14 |
| Audit evidence hash-chained; terminal COMMITTED outcomes never rewritten | `src/miku/audit/chain.py`; `src/miku/storage/repositories.py` lines 641–666 (`audit_committed_identity_mismatch` — append-only) |
| This path is not enabled in production | `src/miku/server_cli.py` line 50; `src/miku/policy/deny.py` |

## Discrepancies found and reported (not silently resolved)

1. **"Denies protected operations" vs reality:** production denies *all*
   operations. Diagrams use the accurate stronger statement.
2. **`miku-operator` CLI exists but is provisioning-only** (add/disable
   operators, `src/miku/operator_cli.py` line 1) — it is not the approval UI.
   The approval interaction surface in Diagram C is therefore described as the
   intended operator UI from the canonical specification, not as existing
   production functionality.
3. **Working tree vs HEAD:** the remediation working tree (F-01 FK ordering)
   is uncommitted. Evidence citations were validated by Archify against
   committed bytes at the pinned revision; the one production-code difference
   (pre-write FK check) does not alter any diagrammed structural claim.

## Validation status

All three diagrams passed Archify's complete `finalize` gate chain:
schema showcase validation, delivery, strict provenance check, and real-browser
check (`validate: pass, deliver: pass, check: pass, browser-check: pass`).
Perceptual visual review was not separately requested; one advisory
route-readability signal exists on Diagram A (a single suggested bend) —
automated gates all pass. Candidates (`*.candidate.json`) are the editable
sources; regenerate with `archify finalize <type> <candidate> <output>
--repo-root . --quality showcase`.
