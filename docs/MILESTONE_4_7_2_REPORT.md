# M4.7.2 — Cross-Plane End-to-End Security Validation Report

Verdict: **COMPLETE** — HTTP approval successfully redeems through the genuine MCP execution path, the negative security matrix passes, and one genuine production defect was discovered, fixed, and regression-tested.

## 1. Initial Git state

- Branch: `milestone/m4.5`; HEAD: `3c1c2e6` (`security: finalize M4.5 recovery hardening`).
- 34 dirty/untracked paths at start (M4.5–M4.7.1 work), all preserved. Nothing reset, cleaned, staged, committed, or pushed.

## 2. Test architecture

`tests/cross_plane_support.py` boots the **actual production composition** — the real `server_cli.main()` in a managed thread, with:

- genuine CedarPolicyEngine over the hardened fixture policy set (`tests/fixtures/cedar/policies.cedar` — the same text the cedar suites validate against);
- genuine DeferredPermitGate + PermitService + ApprovalService;
- real SQLite store and hash-chained audit, real RestrictedWorkspace;
- real control-plane listener on fixed port 8766 and real MCP uvicorn listener on a test port — both driven over real loopback HTTP;
- the identical SecretRegistry and BootState instances the production wiring creates (no test construction of either — the wiring under test is production's own).

The only test seams: uvicorn.Server instances captured through a subclass shim so the real MCP listener can exit at teardown, and — in exactly one test — the store clock injected through the production `open_store` clock parameter (internal, fail-closed, unavailable through production configuration/CLI/network). Nothing inserts operator, session, approval, or permit rows directly; no permit material is ever faked.

A universal post-scenario teardown proof runs for **every** test: full offline `verify_chain`, plus a scan of all audit payloads for bearer-token and operator-credential material.

The genuine MCP client is the real `streamable_http_client` + `ClientSession` stack — the same client machinery as the gateway integration suites. Control-plane traffic is real HTTP through httpx2.

**Critical workflow discovery during development:** approval binding correctly includes the exact MCP session (invariant 3). An initial harness draft that repeated the write from a *fresh* MCP client session correctly failed to redeem — the documented behavior, not a defect. All redemption tests run the documented workflow: ONE MCP client session writes, the operator decides over the separate control plane while the session is open, and the SAME session repeats the identical call. Control-plane calls inside async scenarios use `asyncio.to_thread` so the genuine sync control client runs byte-for-byte.

## 3. Genuine operator provisioning method

Operators are provisioned through `generate_credential`/`credential_digest`/`add_operator` — exactly the operations `miku-operator add` performs — executed **before** the composition boots, because production provisioning correctly requires the gateway stopped (the single-instance lock is the mutual-exclusion boundary). The harness never uses the CLI subprocess itself only because the lock correctly forbids provisioning while the gateway runs; the underlying operations are identical, including the fixed-shape test credentials (`op1_` + 43 chars) the existing control suites use.

## 4. HTTP login and approval evidence (capstone)

`test_capstone_http_approval_redeems_through_mcp_gateway` — every step real:

1. Login through `POST /control/v1/session` → 200, session token.
2. First MCP `write_file drafts/capstone.txt` → structured `approval_required` with a genuine approval id; file absent.
3. `GET /control/v1/approvals?state=PENDING_APPROVAL` → metadata row with `intent_hash`/`content_sha256` echoes, correct resource path, and **never the content** (asserted by scanning the row).
4. `GET .../content` → exact bytes under review; digest matches the metadata echo AND the independently computed documented construction `SHA-256("miku-content/1" || 0x00 || exact bytes)` — domain-separated, no normalization.
5. `POST .../approve` with exact echoes → 200 with a real permit id.
6. Identical repeat through the same MCP session → `status: ok`, `bytes_written` exact, file content exact.
7. Permit terminal state `COMMITTED` verified through `GET /control/v1/permits?state=COMMITTED`.
8. `GET /control/v1/status` → `store_health: ok` with a live audit head.
9. Offline post-shutdown: full chain verification plus the lifecycle vocabulary — `approval_requested`, `approval_granted`, `permit_issued`, `permit_reserved`, `execution_committed`, `operator_login_succeeded` all present; scan of every payload confirms no write content, no operator credential, no MCP bearer token, no session token.

## 5. MCP redemption evidence

Redemption is asserted end-to-end: structured success result, exact bytes on disk inside the workspace, terminal permit state, durable event sequence. No internal redemption shortcut exists anywhere in the harness — the only write path is the MCP transport.

## 6. Shared-registry identity and behavioral proof

`test_exactly_one_registry_exists_and_redemption_proves_sharing` counts `SecretRegistry` constructions through the boot: **exactly one**. The behavioral proof is the redemption itself — the gateway read the permit secret the control plane's approval transition wrote, which is impossible unless both planes share the instance (the secret exists in no database). Double redemption is impossible: the repeat produces a new approval, per documented semantics. A regression supplying divergent registries would fail this test closed — the HTTP approval would succeed but redemption would return `approval_required` forever.

## 7. Negative security matrix (all production-composed listeners)

| Case | Result |
|---|---|
| MCP bearer token as control credential | 401 unauthenticated |
| Invalid operator credential (valid shape) | 401 unauthenticated |
| Operator session token as MCP bearer | 401/403 at the MCP transport |
| Unauthenticated control requests | 401 |
| Wrong Host header | 421 invalid_host (pre-routing) |
| Wrong Origin | 403 invalid_origin (pre-routing) |
| Viewer reads approval content | 403 forbidden, audited denial |
| Viewer attempts approve | 403 forbidden |
| Wrong intent echo | 409 echo_mismatch, nothing mutates |
| Wrong content echo | 409 echo_mismatch, nothing mutates |
| Modified content after approval | new approval_required, no write, original permit undamaged |
| Modified path after approval | new approval_required, no write |
| Exact original after modified attempts | still redeems — permit never consumed |
| Expired approval (clock past 240 s TTL) | exactly 409 approval_expired, lazily expired, no write ever |
| Replay after COMMITTED | new approval row, no re-execution, bytes unchanged |
| Rejection lifecycle | 200 reject; repeat never redeems; no write ever |

Echo-mismatch immutability is asserted completely: approval still pending, zero permits exist, file absent. Documented duplicate-call semantics (EXECUTION_PERMITS.md 73–80) are preserved — a post-terminal identical call is a new approval, never a re-execution defect.

## 8. Audit verification

Universal teardown for every test: offline `verify_chain` passes, and all payloads are scanned for bearer/operator credential material. The capstone additionally pins the exact lifecycle vocabulary and absence of raw write contents. Failed decisions create no false success records — every negative test asserts filesystem ground truth (target absent), and the verified chain is what makes that evidence durable.

## 9. Defects discovered and fixes made

**One genuine production defect — the most important finding of the milestone.**

`scan_recovery_staging` could not recurse into any subdirectory: `open_child` requested the `0x0001` access bit only when the caller knew the type ahead (`directory is not None`), but untyped opens — exactly what the recursive scan performs — never received it. On Windows that bit is `FILE_LIST_DIRECTORY` on directory handles, so enumeration of every child directory failed, `scan_recovery_staging` raised `filesystem_unavailable`, and startup recovery failed closed — **permanently**. Any workspace containing any ordinary subdirectory (including `drafts/`, which the canonical policy-permitted write layout requires) made every subsequent Cedar-configured server start impossible: write once, never boot again.

The defect was invisible to every prior suite because no test in the entire repository had ever scanned a workspace containing a subdirectory during recovery — confirmed by inspection. It surfaced only because the cross-plane harness boots the real production composition against a realistically populated workspace.

Fix (minimal, in `_windows.py`): untyped opens now request the type-appropriate bit — one bit, `FILE_READ_DATA` on files and `FILE_LIST_DIRECTORY` on directories. Inspection paths never read file contents through it; confinement is enforced by handle-relative operations and reparse refusal, not access-bit minimalism. No security invariant weakens.

Regression evidence:
- New `test_scan_recovery_staging_recurses_into_plain_subdirectories` in `tests/security/test_recovery.py`: failed before the fix, passes after; asserts recursion depth, staging discovery at depth, exact metadata.
- All 55 existing recovery tests pass unchanged; the full suite passes (§11).

No other defects found. Test-authoring artifacts corrected during development (documented for honesty): naive raw-sha256 digest assumption (production digests are domain-separated — correct behavior), a wrong A3 reason code, audit schema column names, and the cross-session repeat harness mistake described in §2.

## 10. Changed-file list (M4.7.2 only)

Production source:

- `src/miku/workspace/_windows.py` — the access-mask defect fix, nothing else.

Tests:

- `tests/cross_plane_support.py` — new harness.
- `tests/integration/test_cross_plane_lifecycle.py` — new, 10 tests.
- `tests/security/test_recovery.py` — one regression test added.
- `tests/integrity/test_tripwire.py` — conscious re-baseline of `_windows.py` with documented reasoning in the file header.

Documentation:

- `docs/MILESTONE_4_7_2_REPORT.md` — this report.

No changes to: the control API, authentication, provisioning, PermitService semantics, Cedar authorization, audit gate, server_cli composition, dependencies, migrations, `implementation.version` (stays 2 — defect repair inside the uncheckpointed M4.5–M4.7 series restoring the already-documented scan contract; consistent with every prior in-series remediation precedent), or the tool manifest.

## 11. Quality gates

Environment: Windows 11, Python 3.14, privilege-enabled.

- **Full suite: 1,564 passed, 0 failed, 0 skipped** in 167 s — exact reconciliation vs the 1,553 M4.7.1 baseline: +10 cross-plane lifecycle tests, +1 recovery regression test. No other count changes; zero platform-dependent skips on this privilege-enabled Windows environment.
- All 65 control-plane tests pass; all 9 M4.7.1 composition tests pass.
- `ruff format --check` clean; `ruff check` clean; `mypy --strict src/miku` clean (48 files); `uv lock --check` consistent; `git diff --check` clean.

## 12. Remaining risks and limitations

- The defect class exposed here — recovery scan behavior only visible with realistic workspace population — suggests value in a future audit of other never-recursed paths; noted as a recommendation, not new scope.
- Rate-limiting of control login (5 failures/minute) is exercised only lightly in these tests to avoid tripping the genuine limiter; the dedicated control suites cover it exhaustively.
- The expired-approval test uses the production clock seam; wall-clock TTLs themselves are unchanged (240 s approval / 120 s permit), verified by reading the live constants in `permits.py` — the harness never overrides them.
- `POST /attempts/{id}/annotate`, ADR-056 succession, and migration analysis remain M4.7.3 scope, untouched.

**COMPLETE** — HTTP approval successfully redeems through the genuine MCP execution path and the negative security matrix passes.
