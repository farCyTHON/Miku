# CI Windows ACL Fix Report

Date: 2026-05-25. Branch `security/remediation-m0-m4.7`, on top of `c90efb4`
("security: complete Miku audit remediation"). Scope: the first hosted GitHub
Actions run failed in `pytest tests -q` with `configuration_rejected` /
`reason_code: config_file_permissions` across Cedar restart, CLI posture, and
control-plane composition tests. This report records the root cause, the
native Windows ACL evidence, the fix, and the full regression results.

Nothing here is staged, committed, or pushed. No production source file was
modified; the production ACL validation is unchanged in every respect.

## 1. Root cause

The failure was in the **test fixtures**, not in the production validation.

Pytest's `tmp_path` lives under the machine's temporary directory, and files
written into it inherit that tree's DACL. The inherited chain is
**profile-dependent**:

- On an interactive workstation profile, the user's own temp tree carries an
  inherited entry granting the user directly, so a freshly written TOML file
  ends up with ACEs for the user, SYSTEM, and Administrators — which the
  production predicate accepts.
- On a provisioned CI runner (`windows-latest`), the inherited chain does not
  grant the test user directly. The effective DACL is limited to SYSTEM and
  Administrators (and may carry foreign service trustees on some images).

The production predicate `acl_is_owner_only` (`src/miku/storage/_win32.py`)
requires, in addition to a restricted owner and exclusively allowlisted
trustees (current user / SYSTEM / Administrators / OWNER RIGHTS under a
restricted owner), that **at least one ACE directly grants the current user**
(the `user_granted` requirement — the owner holds implicit `WRITE_DAC`, so a
file the user cannot even read through the DACL is anomalous and fails
closed). A SYSTEM+Administrators-only inherited DACL satisfies the trustee
allowlist but has no user grant, so the file is correctly refused with
`config_file_permissions`.

Every local run passed because the workstation profile inherits a compliant
chain. The fixtures were therefore **accidentally dependent on inheritance
luck** — the exact environmental assumption the AUD-06 enforcement was built
to distrust. The hosted runner exposed the assumption.

The same applied to policy/schema files (validated by
`read_validated_policy_files` in `src/miku/policy/bundle_files.py` with the
same predicate) and to one pre-created state directory (validated by
`open_store` in `src/miku/storage/database.py`).

## 2. Windows ACL evidence

Direct access to the hosted run log was unavailable from this machine (the
repository is private and no `gh` CLI is installed), so the runner posture was
reproduced locally with native ACL manipulation. The reproduced DACL is the
shape the runner inheritance produces — SYSTEM and Administrators only, no
direct user entry:

```
icacls <file> /inheritance:r
icacls <file> /grant:r SYSTEM:F Administrators:F
```

Observed against production code, unmodified:

| Condition | `acl_is_owner_only` | `load_private_settings` |
|---|---|---|
| DACL = SYSTEM:F + Administrators:F, owner = current user (runner shape) | `False` | `ConfigurationError` ("Configuration is unavailable or invalid") — the exact CI failure signature |
| Same file after `secure_private_file` (user + SYSTEM + Administrators, inheritance broken) | `True` | accepted, settings loaded |

This is the exact reproduction of the hosted failure mechanism and the proof
that the helper produces files the production validation genuinely accepts —
verified by the production predicate itself, not by a test-side re-imagining
of it.

## 3. Fix design

New shared test helper module `tests/windows_acl_support.py`:

- `secure_private_file(path)` — replaces the file's DACL through the native
  `SetNamedSecurityInfoW` API with a protected DACL of exactly full control
  for the current user, SYSTEM, and Administrators — byte-for-byte the shape
  production `create_private_directory` uses for the state directory — with
  inheritance broken so no foreign or missing trustee from the machine's temp
  tree can influence the result. **The production predicate
  `acl_is_owner_only` is then evaluated as the oracle**: if the result does
  not satisfy it, the helper itself fails the test loudly rather than letting
  the failure surface deep inside a server startup.
- `secure_private_directory_for_inheritance(path)` — the inheritable-ACE
  variant, used only by the inheritance-acceptance tests that intentionally
  exercise that production behavior.
- `write_private_config(path, text)` — writes a TOML configuration and secures
  it, the one-call form for config factories.

No environment-variable or CLI bypass was added. No test was skipped. No
production behavior changed. The negative ACL tests are not only preserved —
they are strengthened, because positive-case files are now hardened
explicitly instead of inheriting whatever the machine happens to apply, so
the positive/negative contrast is genuine on every machine profile.

Additionally, `tests/cross_plane_support.py` no longer pre-creates the state
directory with a plain `mkdir`: `open_store` creates a missing state directory
through the production `create_private_directory` path, so its owner-only DACL
is genuine rather than inherited. This is strictly more production-faithful.

## 4. Affected fixtures and files changed

Test files modified (config/policy factories now harden what they write):

- `tests/cross_plane_support.py` — server config, fixture policy file, state-directory creation removed
- `tests/integration/test_cedar_restart.py` — config, both policy revisions
- `tests/integration/test_control_plane_composition.py` — config, policy file
- `tests/integration/test_startup_recovery.py` — config
- `tests/integration/test_demo_client.py` — config
- `tests/integration/test_cli.py` — six config/policy write sites, including the invalid-Cedar negative-input file (which must be well-permissioned so the exercised failure is the intended syntax error, not the permission gate)
- `tests/control/test_operator_auth.py` — config
- `tests/unit/test_bearer_token.py` — config
- `tests/security/test_production_composition.py` — config and three policy write sites
- `tests/security/test_workspace.py` — config (plus import ordering)
- `tests/security/test_config_file_security.py` — positive-case factory hardened; negative tests unchanged in intent (22/22 pass)
- `tests/security/test_policy_file_security.py` — positive-case factory and schema writes hardened (19/19 pass)

New files:

- `tests/windows_acl_support.py` — the shared helper
- `docs/CI_WINDOWS_ACL_FIX_REPORT.md` — this report

Explicitly reviewed and **not** changed, with reasons:

- `tests/unit/test_config.py`, `tests/unit/test_policy_config.py` — exercise
  `load_settings`, the unenforced client-side path; ACL validation is not in
  scope there.
- `tests/unit/test_cedar_policy_engine.py`,
  `tests/unit/test_cedar_revision_canonicalization.py` — exercise
  `CedarPolicyBundle.from_files`, which reads bounded text without ACL
  validation by documented design; the enforced reader is
  `read_validated_policy_files`, used by the production startup path.
- `tests/integrity/support.py` — never pre-creates the state directory;
  `open_store` creates it privately through production code.

**Zero production source files were modified.** `git status` confirms the
dirty set is exactly the files above.

## 5. Regression results

Blast-radius suite (every test file whose factory changed, plus the two ACL
security suites and the cross-plane lifecycle):

```
256 passed in 66.98s
```

This includes the regression requirements individually:

1. A correctly secured temporary configuration is accepted — probe evidence
   in section 2 plus every positive server-startup test in the 256.
2. An insecure configuration is rejected — the runner-shaped ACL probe fails
   closed, and the negative ACL tests (foreign trustees, missing user grant,
   world-writable, inherited hostile entries) all pass inside
   `test_config_file_security.py` (22/22) and `test_policy_file_security.py`
   (19/19).
3. AUD-06 security tests still pass — 22/22, unmodified in intent.
4. Cedar startup and deny-all startup work with secured configurations —
   `test_cedar_restart.py` and `test_production_composition.py` green.
5. CLI and recovery integration tests execute their intended behavior —
   `test_cli.py`, `test_startup_recovery.py` green; note the invalid-Cedar
   negative test now genuinely exercises the syntax rejection rather than
   tripping the permission gate first.
6. No existing invariant weakened — no production file changed; the securing
   direction is strictly toward stronger fixture hygiene.

Full suite, exact CI command:

```
uv run pytest tests -q
1642 passed in 182.77s
```

**Count reconciliation: exactly the pre-fix local baseline of 1,642 passed,
0 failed, 0 skipped.** No test was added, removed, or skipped — the diff is
purely fixture hardening, so the count must not move, and it did not.

## 6. Full quality-gate results

All eight CI gates, in the exact forms `.github/workflows/ci.yml` runs them:

| Gate | Command | Result |
|---|---|---|
| 1. Lockfile | `uv lock --check` | consistent |
| 2. Sync | `uv sync --frozen --all-groups` | 50 packages verified |
| 3. Full suite | `uv run pytest tests -q` | 1,642 passed, 0 failed |
| 4. Format | `uv run ruff format --check .` | 177 files already formatted |
| 5. Lint | `uv run ruff check .` | all checks passed |
| 6. Types | `uv run mypy` | no issues in 48 source files, strict mode |
| 7. Tripwire | `uv run pytest tests/integrity/test_tripwire.py -q` | 18 passed |
| 8. Dependency audit | `uv export … -o requirements` + `uvx --from pip-audit==2.10.1 pip-audit -r …` | no known vulnerabilities in the 31-package runtime closure |

One gate-form correction surfaced during verification: piping the export
through `/dev/stdin` does not work in a Windows Python interpreter. The
workflow already uses the correct form (a temporary requirements file under
`$env:RUNNER_TEMP` in pwsh); the local verification above used that exact
form. No workflow change was needed.

Process/listener hygiene after the runs: zero stray `miku` processes, zero
stray test listeners.

## 7. Honest limitations

- The exact hosted-runner DACL was reproduced by construction (SYSTEM +
  Administrators only, protected) rather than copied from the runner, because
  the private run log was not accessible from this machine. The reproduction
  matches the observed failure signature exactly, and the fix is verified by
  the production predicate rather than by assumption — but the decisive
  evidence is the next hosted run, which must go green without any skip,
  bypass, or production change.
- If the runner image additionally carries foreign *service* trustees in the
  inherited chain (rather than merely omitting the user grant), the outcome is
  identical: those fixtures were equally dependent on inheritance and are now
  hardened against both shapes, because inheritance is broken entirely and the
  DACL is replaced with the exact accepted set.
- `tests/compatibility/test_dependencies.py` and the in-memory Cedar unit
  suites never touch the enforced readers and are unaffected.

## 8. Verdict

The failure was a test-fixture defect exposed by correct production
enforcement, not a production defect. The fix hardens every fixture that feeds
the enforced readers, verifies each hardened artifact with the production
predicate itself, and preserves — in fact sharpens — every negative ACL test.
All eight CI gates pass locally in their exact workflow forms with the test
count unmoved at 1,642. The remaining proof point is the hosted rerun.
