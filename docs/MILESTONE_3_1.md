# Milestone 3.1 — Security remediation and hardening

- **Date:** 2026-12-03
- **Base:** local `main` at `73b87be`, with Milestone 3 as uncommitted and untracked
  work. Nothing was committed, no branch was switched, and nothing was merged or
  pushed. PR #1 was not merged or cherry-picked.
- **Input:** the independent audit `Miku_M3_Security_Audit.md`. It was delivered in the
  project library, not in this repository, and its verdict was PASS WITH CONDITIONS.
- **Platform:** Windows 11 x64, NTFS (C: and G:), CPython 3.14.10 and 3.13.7.
- **Status:** the M3-01, M3-02, M3-03, M3-09 and M3-10 remediations are implemented
  and tested, and the M3-04 guidance is documented. Production is still
  `DenyAllPolicyEngine`.

## Findings addressed

| ID | Severity | Result |
|---|---|---|
| M3-01 | Medium | **Fixed.** A case-insensitive `pathKey` is used for policy matching, and policies that would match case-sensitively are rejected at load (ADR-023). |
| M3-02 | Low | **Fixed.** The validator probe and a load-time evaluation probe reject incompatible schemas (ADR-025). The independent verification later found these probes miss action hierarchies (N-01); fixed in Milestone 3.2 (ADR-027). |
| M3-03 | Low | **Fixed.** The revision covers the cedarpy and Cedar core versions, and the engine refuses to load an unverified binding (ADR-024). |
| M3-04 | Info | **Documented.** Policy-scoping guidance is in `POLICY_MODEL.md`. No global authorization behavior was added. |
| M3-09 | Info | **Closed.** All six requested test gaps now have tests. The six symlink tests are still skipped (see below). |
| M3-10 | Info | **Decided.** The resource model is canonical, and the PR #1 incompatibility is documented with a reconciliation path (ADR-026). |
| M3-05, -06, -07, -08 | Info | Not in scope. Unchanged and still open (see Limitations). |

## M3-01: path normalization

**Strategy.** `miku.workspace.paths.path_key(parts)` revalidates the components
against the path grammar. It then maps ASCII `A`–`Z` to `a`–`z` with
`str.translate` and changes nothing else.

**Why this matches Windows.** Windows treats two names as equal when each UTF-16
unit is equal after mapping through the volume's upcase table (`$UpCase` on NTFS,
or the OS table for `CompareStringOrdinal(..., bIgnoreCase=TRUE)`). `validate_path`
admits only ASCII `[A-Za-z0-9_. -]`. Within that alphabet, the upcase mapping is
exactly `a`–`z` → `A`–`Z`.

Checked on this machine; the evidence is in `tests/unit/test_path_key.py`:

- `CompareStringOrdinal` ignore-case agrees with key equality for all 65×65 grammar
  character pairs.
- No BMP code point outside ASCII compares equal to any grammar character. A full
  scan of U+0080–U+FFFF was run once during the investigation. The test suite checks
  the risky subset.
- On the real NTFS volume, every spelling that resolves to a stored file has the
  same key as that file.

**Why not `lower()`/`casefold()`.** Python maps U+0130, U+212A KELVIN SIGN, U+017F,
U+00DF, the `ﬀ`–`ﬆ` ligatures and others onto ASCII letters. Windows does not.
These characters are outside the grammar anyway. The explicit table keeps the
argument independent of Unicode data versions.

**Original path versus policy key.**

| | Example for a request `Drafts/SECRET.txt` | Used for |
|---|---|---|
| Python `FileResource.path`, Cedar `path` | `Drafts/SECRET.txt` | The filesystem (open/create exactly this spelling) and diagnostics |
| Cedar `pathKey` | `drafts/secret.txt` | Policy matching |
| Cedar entity ID | `File::"test-workspace/drafts/secret.txt"` | `==`/`in` scopes and hierarchy |
| Parent entities | `Directory::"test-workspace/drafts"` (`path` `Drafts`) → `Workspace::"test-workspace"` | Hierarchy |

The root listing still uses `Workspace::"<id>"`, with nothing to normalize.
Directory listings use `Directory::"<id>/<key>"`. The binding version is now
`miku-cedar-binding/2`, and the schema declares `pathKey: String` on Directory and
File.

**Load-time enforcement.** The adapter converts the policies to Cedar's JSON form
(`cedarpy.policies_to_json_str`). It rejects the bundle with
`policy_not_case_normalized` if the policies do any of the following:

- read `resource.path`;
- use a `File::`/`Directory::` literal whose path part is not lowercase key text;
- compare `pathKey` with a `like` pattern or `==`/`!=` literal that is not key text;
- use `pathKey` in any other way.

Without this check, `forbid … in Directory::"ws/Private"` would load and never
match anything.

**Behavior change to note.** Permits are case-insensitive too, because Windows
treats `PUBLIC` and `public` as the same directory. One existing test expected
`list_files PUBLIC` to be denied by a `public` permit. That expectation contradicts
M3-01, so those two parameters moved to a new test asserting they are the *same
entity*. Stronger checks were added alongside:

- `PUBLICITY` and `Public/Nested` are still denied (they were added to the same
  isolation test);
- through the executor, `PUBLIC` is refused by the backend (`unsafe_entry`) because
  the stored name is `public`.

**Windows assumptions.**

- The workspace is on a local NTFS volume with default (case-insensitive)
  directories.
- In a directory where per-directory case sensitivity is enabled (`fsutil file
  setCaseSensitiveInfo`), `a.txt` and `A.txt` can be different files but share one
  key. That over-restricts, which is acceptable, and Miku does not detect it.
- 8.3 short names (`~`), streams (`:`), trailing dots and spaces, device names and
  non-ASCII names are all rejected by the grammar before any policy is evaluated.

## M3-03: revision composition

```text
sha256:hex(SHA-256(canonical_json({
    "binding": "miku-cedar-binding/2",
    "cedar_engine": "4.12.0",
    "cedarpy": "4.12.2",
    "policies": <exact text>,
    "schema": <exact text>})))
```

The canonical JSON has sorted keys, no whitespace and ASCII escapes.

**Sources for 4.12.0.** cedarpy has no runtime API for the core version. The value
was verified from three places:

- the CycloneDX SBOM shipped in the cedarpy 4.12.2 wheel
  (`cedarpy-4.12.2.dist-info/sboms/cedarpy.cyclonedx.json`), which lists
  `cedar-policy`, `cedar-policy-core` and `cedar-policy-formatter` at 4.12.0;
- the crate names compiled into `_internal.cp314-win_amd64.pyd`;
- cedarpy's README release table.

It is stored as the explicit constant `CEDAR_ENGINE_VERSION`, next to
`CEDARPY_VERSION`. On every engine construction, `installed_engine_versions()`
re-reads the installed cedarpy version and the SBOM. If either differs from the
constants, or the SBOM is missing or unreadable, loading fails with
`engine_unverified`.

The revision is computed once in the constructor and no API reassigns it
afterwards. (Verification N-04: plain attribute assignment was still possible;
Milestone 3.2 blocks ordinary reassignment, see ADR-030.) Every existing revision value changed in 3.1. No permits exist yet,
so nothing is invalidated in practice.

## M3-02: schema-binding check

These checks run before the policies are parsed. Any failure raises
`schema_binding_mismatch`.

1. **Validator probe.** For `list_files`/Workspace, `list_files`/Directory,
   `read_file`/File and `write_file`/File, a policy reads `gatewayId`, `sessionId`
   and `workspaceId`, plus `workspaceId`, `path` and `pathKey` for Directory and
   File, under Cedar's strict validator.
2. **Evaluation probe.** There are eight synthetic requests: a root listing, a
   nested listing, root and nested reads, and root and nested writes, with
   mixed-case paths. Each one goes through the real `_build()` and `is_authorized`
   with the candidate schema, so Cedar validates the request context and every
   entity and parent edge. Each must give an error-free Allow from a policy that
   requires the expected `in Workspace::…` or `in Directory::…` ancestor.

Seventeen deliberately incompatible schemas now fail at load:

- context narrowed, optional, mistyped or extended, per action;
- `pathKey` removed, optional or mistyped;
- `workspaceId` removed;
- an extra required attribute;
- four unusable hierarchies;
- two narrowed action pairings.

Cedar checks parent types *transitively*, so `File in [Directory]` still admits
root files under the Workspace. That schema is correctly accepted, and a test
documents it. The runtime denial paths stay in place as defense in depth.

## Tests

| File | New tests | Covers |
|---|---|---|
| `tests/security/test_case_insensitive_policy.py` | 25 | Real `ToolExecutor` + `CedarPolicyEngine` + NTFS backend. Requested cases 1–7: `secret`/`SECRET`/mixed writes and reads denied; unrelated names allowed and created with their spelling; case-insensitive directory forbid (stored as `Private`); parent and sibling isolation; byte snapshots of the workspace and outside directory around every denial; the legacy `resource.path` policy rejected. |
| `tests/unit/test_path_key.py` | 22 | Key function; rejection of non-grammar input including the Unicode cases above; Windows `CompareStringOrdinal` equivalence; real NTFS resolution. |
| `tests/unit/test_cedar_hardening.py` | 71 | Normalization check (accept/reject); entity IDs, attributes and parents; revision changes for schema, policy, binding, cedarpy and engine, and equality for identical inputs; `engine_unverified` paths; version pins against `pyproject.toml`, `uv.lock` and the binary; 17 incompatible schemas; probe fail-closed; a forbid that errors at runtime alongside an Allow. |
| `tests/unit/test_cedar_policy_engine.py` | +5 net | NoDecision is still exercised with real Cedar (request altered after build). Two schemas that previously loaded and then denied now assert `PolicyLoadError`, plus a runtime defense-in-depth test. The case-variant directory test was added. |

No test was removed or skipped. One expectation changed: `Public`/`PUBLIC` is now
the same directory entity, as described under "Behavior change to note". Two tests
now check stricter outcomes:
`test_schema_requiring_unsupplied_context_is_rejected_at_load` and
`test_schema_with_incompatible_hierarchy_is_rejected_at_load` expect rejection at
load, where they previously expected denial at evaluation.

**Mutation checks.** Each was applied to `cedar.py` and reverted afterwards; the
working copy was compared byte-for-byte with a backup.

| Mutation | Result |
|---|---|
| Case-exact entity IDs | 66 failed, 100 errors |
| `pathKey` = original path | 12 failed |
| Normalization check removed | 14 failed |
| Engine version not hashed | 1 failed |
| cedarpy version not hashed | 1 failed |
| Evaluation probe removed | 13 failed |
| Installed-version check disabled | 4 failed |

## Commands and results

These commands ran from the repository root in Git Bash, with
`UV=.miku-data/tooling/Scripts/uv.exe` (uv 0.13.12).

| Command | Result |
|---|---|
| `$UV lock --check` | Resolved 51 packages; lock consistent (no dependency change in 3.1) |
| `$UV run --locked --group compatibility ruff format --check .` | 63 files already formatted |
| `$UV run --locked --group compatibility ruff check .` | All checks passed |
| `$UV run --locked --group compatibility mypy src` | Success: no issues found in 24 source files |
| `$UV run --locked --group compatibility mypy --platform win32 src` | Success: no issues found in 24 source files |
| `$UV run --locked --group compatibility mypy --platform linux src` | 16 errors, all pre-existing, in Windows-only `workspace/sandbox.py` and `authorization/service.py`; none in `policy/` or `paths.py` |
| `$UV run --locked --group compatibility pytest tests -q` (3.14.10) | **580 passed, 6 skipped** (Milestone 3: 457 passed, 6 skipped) |
| `$UV run --locked --group compatibility pytest -q` (default testpaths, no `tests/compatibility`) | **570 passed, 6 skipped** |
| Same `pytest tests` on CPython 3.13.7 (separate env in scratch) | **580 passed, 6 skipped** |

**Skipped tests.** The six skips are the inherited symlink cases at
`tests/security/test_workspace.py:80`, `WinError 1314`. This account lacks the
symlink privilege and Developer Mode is off, and no Windows setting was changed.
They are **not** passes. Junction and hard-link cases do run and pass.

**Clean install.**

- `uv build` produced the wheel and sdist, and the wheel contains `cedar.py` and
  `miku.cedarschema`.
- A fresh 3.14 venv got the 31 locked runtime requirements (`--require-hashes`),
  then the wheel with `--no-deps`. `uv pip check` reported that all packages are
  compatible.
- `miku`, run in an empty directory, printed `"policy": "deny_all",
  "execution_enabled": false`, exited 0 and created nothing.
- Importing `miku.app`, `miku.server_cli` and `miku.gateway.server` loaded no cedar
  module.
- `installed_engine_versions()` returned `("4.12.2", "4.12.0")` from the installed
  SBOM, and an engine loaded.
- `pytest` and `textual` are absent.

## Production

This milestone does not change production:

- `miku.app.create_policy_engine()` and `server_cli` compose `DenyAllPolicyEngine`.
- There is no setting, environment variable, CLI flag or fallback for Cedar.
- Production imports do not load `cedarpy`.
- The existing `tests/security/test_production_composition.py` passes unchanged.
- Permits, approvals, durable audit and fingerprints were not started.

## Files

**Created:**

- `docs/MILESTONE_3_1.md`
- `tests/security/test_case_insensitive_policy.py`
- `tests/unit/test_cedar_hardening.py`
- `tests/unit/test_path_key.py`

**Modified:**

- `src/miku/workspace/paths.py`: `path_key`, `PATH_KEY_CHARACTERS`.
- `src/miku/policy/cedar.py`:
  - engine version constants and verification;
  - revision payload;
  - full validator probe and evaluation probe;
  - normalization check;
  - key-based entity IDs and the `pathKey` attribute.
- `src/miku/policy/miku.cedarschema`: `pathKey`, binding `/2` header.
- `tests/fixtures/cedar/policies.cedar`: `pathKey` forbid and a subtree forbid.
- `tests/unit/test_cedar_policy_engine.py`: see Tests.
- Documentation:
  - `docs/POLICY_MODEL.md`
  - `docs/THREAT_MODEL.md`
  - `docs/ARCHITECTURE.md`
  - `docs/DECISIONS.md` (ADR-023 to ADR-026, with amendment notes on ADR-020 and
    ADR-021)
  - `docs/TEST_PLAN.md`
  - `docs/IMPLEMENTATION_PLAN.md`
  - `docs/MILESTONE_3.md` (superseded-in-part note and correction)
  - `README.md`

## Remaining findings and limitations

- **M3-05.** The executor checks only that the revision stays the same across its
  two calls. Pinning an operator-approved revision is Milestone 4 design input.
- **M3-06.** cedarpy is a community-maintained native dependency. A Cedar fix needs
  a cedarpy release, then a re-verification and constant update here.
- **M3-07.** The 256 KiB limit applies only to `from_files`.
- **M3-08.** The domain layer imports the path grammar.
- **Installs without the SBOM.** An install of cedarpy without its SBOM, for
  example a source build that omits it, cannot load the Cedar engine. This fails
  closed and production is unaffected.
- **Case-sensitive directories.** Per-directory case-sensitive NTFS folders are
  handled conservatively (over-restriction).
- **Grammar scope.** The key argument holds only for the ASCII grammar. Widening
  the grammar requires new upcase-table semantics.
- **Symlink tests.** The six symlink tests have still never run.
- **Platforms.** There is no CI. Strict mypy is clean only for Windows. The
  filesystem layer is not an OS sandbox.
- **PR #1 (M3-10).** It still has to be reconciled to the canonical model before
  any permit format is persisted (ADR-026).

- **Verification findings N-01 to N-04** are addressed in `MILESTONE_3_2.md`.

## Milestone 4 readiness

The audit's three conditions for Milestone 4 are resolved locally:

- M3-01: the path key is decided and tested.
- M3-03: the engine version is in the revision.
- M3-10: the resource model is canonical.

Recommendation: start Milestone 4 after one deliberate step. Reconcile PR #1's
non-resource Milestone 2.1 items onto this canonical model, or explicitly defer
them. Then Milestone 4 permits and their records can bind to:

- the `pathKey`-based resource identity, keeping the original path for display and
  approval;
- the engine-inclusive revision.

Production must stay deny-all until permits, durable audit and fingerprints exist
(ADR-011, ADR-022).
