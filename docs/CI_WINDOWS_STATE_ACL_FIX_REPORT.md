# CI Windows State-Directory ACL Fix Report

Date: 2026-05-25. Branch `security/remediation-m0-m4.7`, on top of `12d1ca4`
("test: harden Windows ACL fixtures for CI"). Scope: the second hosted GitHub
Actions run failed in `pytest tests -q` with **1,634 passed, 8 failed, 0
skipped**. All eight failures raised
`miku.storage.errors.StoreError: unsafe_state_permissions` from inside
`open_store()` during test setup, across:

- `tests/integration/test_demo_client.py`
- `tests/integration/test_mcp_gateway.py`
- `tests/security/test_cedar_authorization.py`
- `tests/security/test_mcp_gateway_transport.py`
- `tests/security/test_mcp_session_canary.py`

Nothing here is staged, committed, or pushed. No production source file was
modified.

## 1. Root cause — fixture misuse, not a production defect

All five affected files build their server compositions through the shared
`gateway_case` fixture in `tests/conftest.py`. That fixture contained:

```python
state = tmp_path / "state"
state.mkdir()          # <-- the defect
```

The state directory was **pre-created with a plain `mkdir()`** before
`open_store(state)` ran. A plain mkdir inherits the machine temp-tree DACL —
the same profile-dependent inheritance chain as the first CI failure wave:

- On an interactive workstation profile the inherited chain grants the user
  directly, so the directory satisfies the owner-only predicate and every
  local run is green.
- On the provisioned `windows-latest` runner the inherited chain does not
  grant the test user directly (SYSTEM + Administrators shape). The
  production `open_store` validates pre-existing state directories with
  `acl_is_owner_only` (`src/miku/storage/database.py`, `_prepare_location`),
  which requires — among restricted ownership and allowlisted trustees — at
  least one ACE directly granting the current user (`user_granted` in
  `src/miku/storage/_win32.py`). The runner-shaped directory has no such
  grant, so the validation correctly fails closed with
  `unsafe_state_permissions`.

Why exactly eight tests: `open_store` is only invoked in `gateway_case`'s
**permitting composition** branch (`permitting_policy=True` or an explicit
`policy_engine`); non-permitting compositions never open the store. The eight
failures are precisely the permitting-composition tests in the five files.
This is also why the wave only surfaced now: in the first hosted run the same
tests died earlier, at the configuration-file permission gate fixed in
`12d1ca4`; with configs hardened, startup progressed one layer deeper and hit
the state-directory validation.

Answers to the investigation questions, explicitly:

1. **Is pytest's `tmp_path` passed directly as `state_dir`?** No — nowhere in
   the suite. Every consumer uses a child path (`tmp_path / "state"`).
2. **Is a state directory created with plain `mkdir()` before `open_store()`?**
   Yes — exactly one site remained: `tests/conftest.py` in `gateway_case`.
   (The equivalent site in `tests/cross_plane_support.py` was already removed
   in the previous fix.) A comprehensive scan confirms no other pre-creation:
   `tests/integrity/support.py`, `tests/storage/test_database.py`,
   `tests/security/test_cleanup_identity_trigger.py` and all other
   `open_store` callers pass missing child paths and let production create
   them — which is why all storage-suite tests passed on the hosted runner in
   both runs.
3. **Does production `create_private_directory()` produce an ACL accepted by
   `acl_is_owner_only()`?** Yes — proven two ways: (a) the second hosted run
   itself, in which every test whose state directory is production-created
   passed (1,634 of them, including the entire storage and integrity suites);
   (b) the local probe below against unmodified production code.
4. **What are the actual owner and DACL properties of the rejected
   directory?** Owner: the current user (creation ownership is correct). DACL:
   inherited, effectively SYSTEM + Administrators with no direct user grant —
   acceptable trustees under the allowlist, but failing the mandatory
   `user_granted` requirement. Reproduced exactly in the probe below.

Instrumentation note: rather than adding temporary logging, the failing path
was identified structurally — the directory **must** have existed before
`open_store()` because the fixture's unconditional `mkdir()` is the only
creation site in that flow, and `open_store`'s existing-directory branch is
the only branch that validates rather than creates. The error could not have
originated anywhere else.

## 2. Native Windows ACL evidence

Probe executed against unmodified production code (`uv run python`, throwaway
temp tree), with the runner posture reproduced via `icacls`:

| Shape | `acl_is_owner_only` | `open_store` outcome |
|---|---|---|
| `create_private_directory` output (production creation of a missing dir) | `True` | — |
| Plain `mkdir` child on this workstation | `True` | — (explains why local runs were always green) |
| Same plain-mkdir shape but DACL replaced with SYSTEM+Administrators only, inheritance broken — the runner posture | `False` | `StoreError` — the exact CI failure signature |
| `open_store` creating a missing directory itself, end to end | `True` | store opens |

Conclusion: production creation is machine-independent because it writes an
explicit protected SDDL DACL (`user + SYSTEM + Administrators`, inheritance
broken) instead of depending on inheritance. The fixture bypassed that path
by pre-creating the directory itself.

## 3. Fix

One file changed — `tests/conftest.py`: the plain `state.mkdir()` is removed.
The fixture still uses the same child path `tmp_path / "state"`, but the
directory is now created exclusively by the genuine production path:
`open_store` → `_prepare_location` → `create_private_directory`, whose DACL
is correct by construction on any machine profile. A comment in the fixture
records why pre-creation is forbidden.

Nothing else in the fixture or its consumers depended on the pre-created
directory: verified that `state` is consumed only by the `open_store(state)`
call inside the permitting branch, and that no test references the state path
independently.

Per the constraints: `acl_is_owner_only` is untouched, no user-ACE
requirement was relaxed, no trustee added, no production validation modified,
no test skipped, the production predicate is not mocked anywhere, and no CI
bypass exists. The investigation confirmed this was fixture misuse, so no
production correction was needed — had `create_private_directory` failed its
own validator, the storage suite's `test_store_dir_created_with_private_acl`
and every production-boot test would have failed on the runner too, and they
did not.

## 4. Files changed

- `tests/conftest.py` — 6 insertions, 1 deletion (the mkdir removal plus the
  explanatory comment). This is the entire diff.
- `docs/CI_WINDOWS_STATE_ACL_FIX_REPORT.md` — this report.

`git status` confirms the dirty set contains nothing else.

## 5. Regression results

Required proofs:

1. **Fresh state directories are created securely by production code** —
   probe evidence above (`create_private_directory` → predicate `True`;
   `open_store` end-to-end → predicate `True`), plus the always-green
   `test_store_dir_created_with_private_acl` in the storage suite.
2. **Existing insecure state directories remain rejected** — probe evidence
   (runner-shaped dir → `StoreError`) plus the unchanged AUD-03 owner/ACL
   suites: `tests/storage` + `tests/security/test_cleanup_identity_trigger.py`
   + both file-security suites = **183 passed**.
3. **Existing secure state directories are accepted** — every store-opening
   test in the suite, unchanged.
4. **All eight previously failing tests reach their intended behavior** — the
   five affected files pass in full locally: **38 passed**
   (`test_demo_client.py`, `test_mcp_gateway.py`,
   `test_cedar_authorization.py`, `test_mcp_gateway_transport.py`,
   `test_mcp_session_canary.py`). Honesty note: these tests also passed
   locally before the fix, because the workstation inheritance is compliant —
   local green is necessary but not sufficient evidence here. The structural
   proof is that the insecure-creation site no longer exists and creation is
   now delegated to the machine-independent production path; the decisive
   confirmation is the hosted rerun.
5. **AUD-03 and AUD-06 expectations unchanged** — no production or security
   test file touched; both ACL security suites pass unmodified (22/22 config,
   19/19 policy).
6. **No filesystem, recovery, or audit invariant weakened** — the change
   strictly removes a fixture-side shortcut around the production creation
   path.

Full suite, exact CI command:

```
uv run pytest tests -q
1642 passed in 188.35s
```

**Count reconciliation: 1,642 passed, 0 failed, 0 skipped — exactly the
established baseline.** No test was added, removed, or skipped; the diff is a
single deleted fixture line plus a comment, so the count cannot move, and it
did not. Note the hosted count arithmetic is consistent with the diagnosis:
1,634 + 8 = 1,642 — the runner ran the identical suite, and the eight
failures were the only tests exercising the one defective fixture path.

## 6. Full quality-gate results

All eight CI gates, in the exact forms `.github/workflows/ci.yml` runs them:

| Gate | Command | Result |
|---|---|---|
| 1. Lockfile | `uv lock --check` | consistent (51 packages resolved) |
| 2. Sync | `uv sync --frozen --all-groups` | verified |
| 3. Full suite | `uv run pytest tests -q` | 1,642 passed, 0 failed |
| 4. Format | `uv run ruff format --check .` | 178 files already formatted |
| 5. Lint | `uv run ruff check .` | all checks passed |
| 6. Types | `uv run mypy` | no issues in 48 source files, strict mode |
| 7. Tripwire | `uv run pytest tests/integrity/test_tripwire.py -q` | 18 passed |
| 8. Dependency audit | `uv export …` + `uvx --from pip-audit==2.10.1 pip-audit -r …` | no known vulnerabilities in the 31-package runtime closure |

Process hygiene after the runs: zero stray `miku` processes or listeners.

## 7. Honest limitations

- As with the previous fix, the exact runner DACL was reproduced by
  construction rather than copied from the host (the private run log is not
  accessible from this machine). The reproduction matches the failure
  signature exactly, and the fix removes the defective mechanism entirely
  rather than patching around it — but the decisive evidence remains the next
  hosted run.
- The two CI failure waves shared one root cause family — fixture dependence
  on workstation-specific ACL inheritance — surfacing layer by layer (config
  files first, state directory second). A systematic scan was performed for
  the remaining layer: workspace roots are not ACL-validated (confinement is
  their boundary, not privacy), and no other plain-mkdir or direct-`tmp_path`
  state/config/policy creation exists anywhere in the suite. No third wave
  of this family is expected; if one appears, it would indicate a creation
  site this scan missed, not a new class of defect.

## 8. Verdict

Fixture misuse, fixed at the single defective site. Production ACL validation
is correct as written — it caught exactly the environmental assumption it was
designed to distrust — and remains byte-for-byte unchanged. All eight gates
pass locally in their exact workflow forms with the test count unmoved at
1,642. The remaining proof point is the hosted rerun.
