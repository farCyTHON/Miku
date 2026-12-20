# Milestone 4.6.2 — Production Authorization Composition Report

**Date:** 2026-12-20. **Status:** COMPLETE. **Verdict on the milestone series:** M4.6 is NOT complete — M4.6.3 empirical validation remains.

## 1. Architecture changes

Production may now compose `CedarPolicyEngine` when — and only when — the operator explicitly configures a policy bundle, and never without the full durable-audit `PermitGate`. The change is compositional: no new policy engine, no executor change, no schema migration, no dependency change. The pre-M4.6 deny-all startup is preserved byte-for-byte when no policy configuration exists.

Architecture decision succession: **ADR-055** (`docs/DECISIONS.md`) supersedes the production-restriction portion of ADR-022, which is preserved unchanged for the historical record. Invariant I12 ("production never injects a permit gate") is formally retired; the `PermitGate` protocol docstring was corrected in the same change.

## 2. DeferredPermitGate behavior

`src/miku/authorization/deferred.py` (133 lines) implements the full `PermitGate` protocol:

- Constructed uninitialized; thread-safe set-once `initialize(permit_service)` under a lock.
- Before initialization, every protocol method fails closed: lookup/admission methods and audit methods raise closed `WorkspaceError`s so the calling executor path dies before any side effect.
- After initialization, every method delegates exactly to the bound `PermitService`.
- Conflicting re-initialization raises; identical re-initialization is idempotent per the documented semantics.
- `ToolExecutor` is never mutated after construction — the gate object it holds is the same object throughout; only the gate's internal binding changes, exactly once, before any listener exists.

Tests: `tests/security/test_deferred_permit_gate.py` (8 tests) — uninitialized refusal for every protocol method, initialization conflict/idempotence, exact delegation, protocol conformance, concurrent initialization races, concurrent delegation. Additionally, the adversarial permit suite (132 tests across the permit/control security suites) now executes **through the adapter**: `tests/permit_support.py` wires `DeferredPermitGate` initialized with a real `PermitService` instead of injecting the service directly.

## 3. Startup ordering

`src/miku/server_cli.py` implements the approved 15-step sequence of `docs/MILESTONE_4_6_DECISIONS.md` Part 3:

1. Config parse/validate (policy-path validation from M4.6.1).
2.–3. `read_validated_policy_files` — ACL/reparse/identity/size/encoding validation, content read exactly once, before any other subsystem initializes.
4. Logging; 5. workspace mkdir; 6. `open_store` (lock, verification, migrations).
7. `CedarPolicyBundle` constructed **from the validated text** (paths never re-opened — U2); `CedarPolicyEngine` construction; revision taken from the validated engine.
8. `RestrictedWorkspace` opened.
9. `SecretRegistry` + uninitialized `DeferredPermitGate` constructed (Cedar mode only).
10. `ToolExecutor` constructed exactly once, immutable thereafter.
11. `create_mcp_server` — the one and only serving server instance.
12. `verify_startup_integrity` fingerprints **that serving instance**; boot row records the actual Cedar revision.
13. `PermitService` constructed against the verified `BootState` and the same registry; `deferred.initialize(service)` — composition complete, still no listener.
14. `recover_interrupted_boot` (with the registry, so in-memory permit secrets of prior boots are swept).
15. Only then: Starlette app + uvicorn listener.

Deny-all branch equivalence was verified line-by-line against `git show HEAD:src/miku/server_cli.py`: identical call sequence (`ToolExecutor(workspace)`, no registry, no gate), and the explicit `policy_revision=DENY_ALL_POLICY_REVISION` argument is byte-equivalent because that sentinel is the parameter default (`boot.py:96`).

No probe server is constructed anywhere. No listener exists before step 15. The startup-ordering tests in `tests/integration/test_startup_recovery.py` still verify recovery-before-listener; their hand-rolled test doubles were updated for the `registry` keyword-only parameter that has existed on `recover_interrupted_boot` since M4.5 (`recovery.py:311`) — a test-double signature fix, not a behavior change.

## 4. Policy loading and revision behavior

- Policy content is validated and read once by `read_validated_policy_files`; the engine consumes canonical text. No post-validation substitution window exists (U2 resolution from M4.6.1, honored).
- The boot row records `constructed.revision` — the validated engine's actual revision — never a recomputed or reloaded value.
- No hot reload: a policy change requires process restart and produces a new boot row.
- `miku status` now reports honest posture: unconfigured → `{"status":"foundation_only","policy":"deny_all","execution_enabled":false}` (legacy contract unchanged, pinned by existing smoke tests); configured+valid → `policy_active`/`cedar`/`sha256:` revision/`execution_enabled: true`; configured+invalid → rc 2 with exactly `{"status":"error","policy":"policy_invalid","execution_enabled":false}` and no sensitive paths in stderr (canary-tested).

## 5. ADR-022 succession

ADR-055 pins: deny-all exactness when unconfigured; invalid-policy startup refusal; evaluation-failure/identity-context/drift/audit-failure denial; Allow never bypasses write approval; Cedar+gate inseparability; no env/CLI bypass; no hot reload; single-agent only. Historical ADR-022 is not deleted. The vacuous "production abstinence" smoke test was honestly replaced: production may import Cedar machinery (composition is its job); what tests now assert is the abstinence that matters — no Cedar-without-gate path, no bypass surface, exact deny-all when unconfigured.

## 6. Test evidence

Focused suites (Windows 11, Python 3.14, symlink privilege available — consistent with the M4.5 adversarial-review environment finding):

| Suite | Result |
|---|---|
| `tests/security/test_deferred_permit_gate.py` | 8 passed |
| Adversarial permit + control suites through the adapter | 132 passed |
| `tests/security/test_production_composition.py` | 15 passed |
| `tests/security/test_cedar_production_write_gate.py` (real Cedar engine end-to-end) | 3 passed |
| `tests/integration/test_cli.py` (incl. 3 new posture tests) | 7 passed |
| `tests/integration/test_startup_recovery.py` | 6 passed |
| `tests/unit/test_policy.py` (re-pointed at `DenyAllPolicyEngine` directly) | 13 passed |
| `tests/integrity/test_tripwire.py` (re-baselined, expanded set) | 13 passed |

Full suite: **1,503 passed, 0 failed, 0 skipped** in 129s. Reconciliation against the M4.6.1 baseline of 1,478: +8 deferred-gate, +8 net composition-suite rewrite (7→15), +3 Cedar write-gate, +3 CLI posture, +3 tripwire reviewed-set expansion. Zero skips consistent with the privilege-enabled environment; privilege-less machines should expect the 6 platform skips documented in M4.5.

Quality gates:

- `ruff format --check`: 153 files clean. `ruff check`: clean (5 autofixes applied to new/changed test files — import ordering and unused imports only, no semantics).
- `mypy --strict src/miku/`: 48 source files clean.
- `uv lock --check`: consistent (lockfile untouched; no dependency changes).
- `git diff --check`: clean.

Composition test coverage includes: valid Cedar startup composes engine+gate with correct types; boot row records the Cedar revision; fingerprint verification targets the exact serving server instance (construction-count and identity assertions); no listener before gate initialization (ordering probe); invalid policy syntax/missing file/unknown-workspace-id each refuse startup with rc 2 before any listener; write approval remains mandatory end-to-end through a real Cedar engine (Allow → `ApprovalRequiredError` and nothing written; repeated identical request deduplicates to the same pending approval; forbid → `policy_denied` and nothing written); no control API listener; no environment/CLI policy bypass; no hot reload; M4.6.1 inertness regression preserved.

## 7. Security invariants preserved

1. No configuration → exact deny-all (byte-verified branch, pinned by tests).
2. Invalid configured policies fail startup before any listener.
3. Cedar evaluation failure denies; missing/invalid identity context denies; revision drift denies (executor unchanged — existing invariant).
4. Policy Allow never bypasses write approval — proven end-to-end with the real engine.
5. Cedar is never composed without the full audit gate — there is no code path constructing the executor with a Cedar engine and `permits=None`.
6. No environment-variable or CLI policy override; no hot reload; no multi-agent authentication; control API listener absent.
7. `implementation.version` stays 2 and the tool manifest is unchanged: the composition alters no fingerprinted tool contract and no security-domain behavior — it wires existing hardened components. The tripwire was re-baselined deliberately with a review note, and `server_cli.py`, `deferred.py`, `bundle_files.py` were **added** to the reviewed set because they are now enforcement points whose silent modification would weaken security.

## 8. Remaining M4.6.3 validation work

Composition is proven; empirical runtime proof is NOT yet done. M4.6.3 must still demonstrate, with the production composition actually running: audit-before-side-effect ordering under failure injection; concurrency behavior of the initialized gate under simultaneous requests; approval grant/redeem/replay lifecycle end-to-end (requires an approval injection path for testing, since the control API remains absent); restart/recovery behavior with a Cedar-configured boot; denial-path audit completeness for reads and listings. None of that is claimed here.

## 9. Production Cedar activation status

Production Cedar is **active when configured** as of this milestone: a valid operator-configured bundle composes the Cedar engine with the full audit gate, and policy-authorized reads/lists can execute with durable audit written before the side effect. Writes remain impossible in practice — approval is mandatory and no operator approval surface exists yet (control API remains uncomposed). Unconfigured production remains exactly deny-all.

## 10. Changed-file and git diff summary

**Source:** `src/miku/authorization/deferred.py` (new, 133 lines); `src/miku/server_cli.py` (rewritten composition, 141 lines); `src/miku/app.py` (status posture reporting, 84 lines); `src/miku/authorization/permits.py` (protocol docstring correction only).

**Tests:** `tests/security/test_deferred_permit_gate.py` (new, 8 tests); `tests/security/test_production_composition.py` (rewritten successor suite, 15 tests); `tests/security/test_cedar_production_write_gate.py` (new, 3 tests); `tests/permit_support.py` (composition through the adapter); `tests/integration/test_cli.py` (+3 posture tests); `tests/integration/test_startup_recovery.py` (test doubles updated); `tests/unit/test_policy.py` (factory removed → direct engine construction); `tests/integrity/test_tripwire.py` (reviewed re-baseline + expanded reviewed set).

**Docs:** `docs/DECISIONS.md` (ADR-055 appended); `docs/MILESTONE_4_6_PLAN.md` (boundary clarification); this report. Nothing committed or pushed; the pre-existing M4.5 remediation tree remains as it was.

## Verdict

**COMPLETE** — M4.6.2 production authorization composition is implemented, tested, and gate-clean. M4.6 as a whole is not complete: M4.6.3 empirical validation is outstanding, and the operator approval surface remains future work.
