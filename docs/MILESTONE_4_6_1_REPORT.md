# Milestone 4.6.1 — Policy Configuration and File Security: Completion Report

**Date:** 2026-12-19
**Verdict: COMPLETE** — all scope items implemented, all quality gates pass, production remains deny-all. Nothing committed or pushed.
**Prerequisites verified:** MILESTONE_4_6_PLAN.md, MILESTONE_4_6_DECISIONS.md, DECISIONS.md, THREAT_MODEL.md, POLICY_MODEL.md and MILESTONE_4_SPEC.md were read before implementation.

---

## 1. Changed files

| File | Change |
|---|---|
| `src/miku/config.py` (modified) | `policy_policies_path` / `policy_schema_path` optional fields; consistency validator; relative-path resolution extended to both |
| `src/miku/policy/bundle_files.py` (new, 156 lines) | Security-validated single-read policy file loading: type/reparse/ACL/size/encoding validation, identity chaining, `ValidatedPolicyFiles` |
| `tests/unit/test_policy_config.py` (new) | 11 tests — configuration surface |
| `tests/security/test_policy_file_security.py` (new) | 19 tests — file security validation |
| `tests/security/test_production_composition.py` (modified) | One enforcement test **strengthening-rewritten** (see §6 disclosure); one behavioral regression test added (now 7 total) |
| `docs/MILESTONE_4_6_DECISIONS.md` (modified) | U1 and U2 marked resolved with evidence |

No other source files touched. No changes to `cedar.py`, the executor, the gate, `server_cli.py`, `verify_startup_integrity`, any migration, or any schema.

## 2. Configuration behavior implemented

- Both fields absent → Settings load exactly as before; deny-all posture unchanged (D1 preserved).
- `policy_policies_path` alone → valid; absent schema means the packaged Miku schema at composition time.
- `policy_schema_path` without `policy_policies_path` → **rejected** ("a policy schema path requires a policies path") — partial configuration is never guessed.
- Identical schema/policies paths → rejected. Relative paths in direct construction → rejected; in TOML they resolve against the config file's parent, mirroring `workspace_root`/`state_dir` exactly.
- Policy files inside `workspace_root` or `state_dir` → rejected — a workspace-write-approved file must never be able to become a future policy input on restart.
- No environment-variable or CLI overrides exist. Error paths never echo raw input (canary-tested).

## 3. ACL security implementation

`read_validated_policy_text(path)` sequence, failing closed at every step with closed codes (`PolicyFileError`, seven codes, no paths/content/native text in messages):

1. Absolute-path requirement; `lstat` pre-check: existence, **reparse-first rejection** (symlinks, junctions, and every present-or-future reparse type via `FILE_ATTRIBUTE_REPARSE_POINT`), then regular-file type.
2. **ACL owner-only verification** reusing the exact state-file primitive `miku.storage._win32.acl_is_owner_only` — every DACL entry must be an allow for owner/SYSTEM/Administrators, inherited entries accepted under the same rules as the state directory, any query failure fails closed.
3. One open, one bounded read (`MAX_BUNDLE_TEXT_BYTES` = 256 KiB + 1 detection byte — the *same* constant the engine uses), strict UTF-8 decode, LF canonicalization via the engine's own `canonical_bundle_text` — validation and engine use identical size/encoding/canonicalization rules by shared import, not duplicated constants.
4. **Identity chaining**: pre-check `lstat` identity (volume + file index) must equal the open handle's `fstat` identity, and the post-read `lstat` must still name that same object, still regular, still reparse-free. Any divergence → `policy_file_substituted`.

`read_validated_policy_files(policies, schema=None)` returns `ValidatedPolicyFiles` carrying canonical texts — the M4.6.2 composition entry point.

## 4. U1 and U2 resolutions

**U1 — resolved: no change.** Deny-all mode keeps its exact current behavior: no gate, no read-path audit. Full durable audit-gate composition arrives exclusively with Cedar enablement in M4.6.3. Recorded in the decisions document.

**U2 — resolved by structural elimination.** Because `CedarPolicyBundle` accepts text directly (`schema_text=`/`policies_text=`), validation *returns the content* and M4.6.2 will build the bundle from that text — the engine never re-opens the path, so **no post-validation content-substitution window exists at all**. The inspected file is the loaded file, structurally. Honestly bounded accepted residuals (recorded in MILESTONE_4_6_DECISIONS.md): (a) the ACL fact is path-based and point-in-time — a swap-and-revert within the microsecond ACL→open window is undetectable but requires same-user host write access already inside the documented trust boundary; (b) file provenance *before* validation is outside any point-in-time check, exactly as for the TOML configuration. Handle-based ACL querying was considered and rejected as disproportionate for a boundary-internal residual. Windows reality noted during testing: a file object held open by validation cannot even be deleted underneath it — the platform itself narrows the window further.

## 5. Test results — exact counts

| Suite | Result |
|---|---|
| Focused: `test_policy_config.py` + `test_policy_file_security.py` | **30 passed** (11 config incl. 2-parametrized overlap case; 19 security) |
| Focused: cedar suites + config regression (`test_cedar_authorization`, `test_cedar_policy_authoring`, `test_case_insensitive_policy`, `test_cedar_hardening`, `test_config`) | **197 passed** |
| ADR-022 enforcement (`test_production_composition.py`) | **7 passed** — including the new behavioral invariant test |
| **Full suite** | **1,478 passed, 0 skipped in 128.24s** — baseline 1,447 + exactly 31 new (11 + 19 + 1). Zero skips because this machine currently has the symlink privilege (see M4.5 adversarial review finding L-4); on privilege-less machines expect 1,472 passed / 6 skipped |
| ruff format `--check` | 149 files already formatted |
| ruff check | All checks passed |
| mypy `--strict` (changed modules) | no issues |
| `uv lock --check` | consistent (51 packages) |
| `git diff --check` | clean |

Platform-dependent conditions: file-security tests are Windows-only by module-level skip (mirroring the workspace/store layers); the symlink test skips only when winerror 1314 occurs at runtime.

## 6. Threat-model implications and the enforcement-test disclosure

**Disclosure the owner must review:** `test_configuration_cannot_select_a_policy_engine` as written asserted that *no policy-named Settings field exists at all* — logically incompatible with this milestone's required fields. It was rewritten to pin the invariant the test actually protects, strictly **stronger** than before: (a) no enablement/switch-shaped field exists (`enable*`, `use_cedar`, `policy_engine`, `auth*`); (b) exactly the two inert path fields may carry `policy` in their names, both `Path | None` defaulting to `None`; plus (c) a **new behavioral test** proving that even with both policy paths configured in the TOML, `server_cli` still composes `DenyAllPolicyEngine` with `permits=None`. No enforcement test was deleted; coverage is a superset of the original intent. This was the minimal truthful resolution — the alternative was making the milestone impossible.

**Threat-model implications:**
- New attack surface closed by design: policy-file-as-write-target (overlap rejection), symlink/junction policy redirection, world-writable policy files, substitution during validation.
- The policy file joins the TOML and the database as security-critical operator-owned artifacts; its validation reuses the same ACL primitive family rather than inventing a parallel one.
- No invariant weakened: invariant 2 (invalid policy state denies) is *prepared for* but production remains deny-all, so nothing is yet exposed.

## 7. Known limitations

1. The validation machinery is implemented and tested but **not yet wired** into any composition — that is M4.6.2 by design. Until then the fields are inert data.
2. ACL validation is Windows-native; POSIX startup would fail closed at the storage layer regardless (pre-existing platform constraint).
3. The point-in-time ACL residual documented in §4 stands — accepted inside the trust boundary.
4. `miku.policy.bundle_files` imports `miku.policy.cedar` for the shared size constant and canonicalizer, which imports `cedarpy` — irrelevant today (nothing production-side imports the module) but noted for M4.6.2, where the production composition will import it deliberately and the no-cedarpy-import enforcement test gets its planned successor rewrite.

## 8. Production remains deny-all — confirmation

`src/miku/server_cli.py` is byte-unchanged in this milestone; `test_server_cli_composes_deny_all` and the new `test_server_cli_composes_deny_all_even_with_policy_paths_configured` both pass. No `PermitService`, `DeferredPermitGate`, or `CedarPolicyEngine` is constructed anywhere in production code. `execution_enabled` remains false.

## 9. Git diff summary

```
 M docs/DECISIONS.md                  (pre-existing M4.5 remediation — untouched this milestone)
 M docs/MILESTONE_4_SPEC.md           (pre-existing M4.5 remediation — untouched)
 M docs/THREAT_MODEL.md               (pre-existing M4.5 remediation — untouched)
 M src/miku/config.py                 (+34/−few: policy fields, validator, resolution)
 M src/miku/storage/database.py       (pre-existing M4.5 remediation — untouched)
 M tests/integrity/test_tripwire.py   (pre-existing M4.5 remediation — untouched)
 M tests/security/test_production_composition.py  (+60/−few: strengthened +1 test)
?? docs/MILESTONE_4_6_DECISIONS.md    (planning phase; U1/U2 now resolved in it)
?? docs/MILESTONE_4_6_PLAN.md         (planning phase)
?? docs/architecture/                 (diagram artifacts, pre-existing untracked)
?? src/miku/policy/bundle_files.py    (new validation module)
?? tests/security/test_policy_file_security.py / test_recovery_hardlink_safety.py (latter pre-existing M4.5)
?? tests/storage/test_startup_integrity_regressions.py (pre-existing M4.5)
?? tests/unit/test_policy_config.py
```

Nothing staged, committed, or pushed. The M4.5 remediation working tree is preserved exactly as before.

## 10. Completion verdict

**M4.6.1 IS COMPLETE.** Every scope-A/B/C/D item implemented with evidence; U1/U2 resolved and recorded; all quality gates pass with exact counts; production verifiably deny-all. M4.6.2 (composition wiring) and M4.6.3 (gate composition) are not started.
