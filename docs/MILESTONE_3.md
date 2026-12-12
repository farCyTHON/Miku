# Milestone 3 verification: Cedar policy engine

Date: 2026-12-03
Base commit: `73b87be` (local `main`; Milestone 2.1 / PR #1 is **not** merged here)
Platform verified: Windows 11 x64 (local NTFS), CPython 3.14.10 and 3.13.7, Git Bash
Status: **complete for the approved scope; production remains `DenyAllPolicyEngine`**

> **Superseded in part by [Milestone 3.1](MILESTONE_3_1.md)** (audit remediation).
> The entity IDs now use a case-insensitive `pathKey`. The binding version is
> `miku-cedar-binding/2`, and the revision payload adds the cedarpy and Cedar
> engine versions. The binding check is stricter, and the test counts below are
> from before 3.1. This record is kept as the Milestone 3 evidence.

A Cedar-backed `PolicyEngine` exists, is validated, and is exercised by tests and
explicit test compositions. No production composition selects it. No production MCP
filesystem operation became authorized as a result of this milestone.

## Scope

1. **Prerequisite: directory-aware `list_files`.** This was missing locally. Root
   listings authorize against `WorkspaceResource`, and subdirectory listings
   against `DirectoryResource(workspace_id, path)` (ADR-020).
2. **Cedar adapter** `CedarPolicyEngine` in `src/miku/policy/cedar.py`, plus the
   packaged schema `src/miku/policy/miku.cedarschema` (ADR-021).
3. **Immutable SHA-256 policy revision** over the schema, the policies, and the
   binding version.
4. **Production boundary unchanged:** `DenyAllPolicyEngine` remains the only
   production engine (ADR-022).

Out of scope, and not implemented: approvals, execution permits, tool
fingerprinting, durable audit, the TUI, hot reload, and the other Milestone 2.1
items (bearer-token grammar, SDK session canary, transitive dependency
declarations).

## Cedar binding choice

| Check | Finding |
|---|---|
| Official bindings | The `cedar-policy` GitHub org publishes Rust (`cedar`), Java (`cedar-java`) and Go (`cedar-go`). It has **no Python binding**. |
| Candidate | `cedarpy` on PyPI, source `k9securityio/cedar-py`, Apache-2.0. Community-maintained, **not** an official Cedar project binding. |
| Version | `4.12.2`, the latest release (2026-10-14). Its Cargo.lock bundles Cedar 4.12.0 (see ADR-008). The repository was active (last push 2026-12-01, not archived). |
| Python support | `requires_python >=3.10`. Windows wheels exist for cp310–cp314 (`win_amd64`). It ships `py.typed` and stubs. Verified on 3.14.10 and 3.13.7. |
| Dependencies | No runtime dependencies (only dev extras). It is a native extension (`_internal.*.pyd`). |
| Decisions | `AuthzResult.decision` is `Decision.Allow`, `Deny` or `NoDecision`. `diagnostics.reasons` lists determining policy IDs. `diagnostics.errors` lists evaluation and request-building errors. |
| Errors | Malformed requests (an unknown action, a wrong principal or resource type, missing or extra context) return `NoDecision` with errors. A missing entity returns `Deny` with errors. A runtime error in one policy can coexist with `Allow` from another. Parse errors raise `ValueError`. |
| Validation | `Schema.from_str` parses Cedar schema text. `PolicySet.from_str` parses policies. `validate_policies(policies, schema)` runs the strict validator. `Entities.from_json_str(json, schema=…)` validates entities against the schema. |

`cedarpy==4.12.2` moved from the `compatibility` group to the **runtime**
dependencies, because `src/miku/policy/cedar.py` imports it. The `uv.lock` diff only
moves its requirement into the project's runtime dependencies. No package version
changed, and `uv lock --check` passes.

## Entity and action model

```text
Agent::"<agent_id>"                     principal, from the authenticated token
Workspace::"<workspace_id>"             resource for list_files at the root
Directory::"<workspace_id>/<a/b>"       resource for list_files of a subdirectory
File::"<workspace_id>/<a/b.txt>"        resource for read_file / write_file

Directory in [Workspace, Directory]     attrs: workspaceId, path
File      in [Workspace, Directory]     attrs: workspaceId, path
context: { gatewayId, sessionId, workspaceId }  (all required Strings)
```

| Tool | Cedar action | Resource types |
|---|---|---|
| `list_files` | `Action::"list_files"` | `Workspace` (root), `Directory` (subdirectory) |
| `read_file` | `Action::"read_file"` | `File` |
| `write_file` | `Action::"write_file"` | `File` |

Every value comes from the request after it has been revalidated
(`RequestContext`, which is built only from server state) and from the resource
that `ToolExecutor` derived from the pinned workspace and `validate_path` output.
The adapter re-derives the resource itself and refuses one that does not match the
request exactly. Identifiers cannot contain `/` and path components cannot be
empty, so `"<workspace>/<path>"` IDs are unambiguous across workspaces. Write content
never reaches Cedar.

`resource == Directory::"ws/public"` grants exactly that directory.
`resource in Directory::"ws/public"` grants it and its descendants, but never its
parent, its siblings, or name-prefix lookalikes such as `publicity`.

## Policy loading and validation

`CedarPolicyEngine(bundle)` performs these steps in its constructor. The first
failure raises `PolicyLoadError(code)`, so an engine object only exists for a
validated bundle:

1. Parse the schema. On failure: `schema_invalid`.
2. Run the **binding check**: validate a fixed set of probe policies against the
   schema. The probes use every principal/action/resource pairing, every required
   attribute, and every context attribute that the adapter produces. A schema
   missing any of these, typing one differently, or making one optional fails with
   `schema_binding_mismatch`.
3. Parse the policies. On failure: `policy_invalid`.
4. Run the strict validator on the policies against the schema. On failure:
   `policy_validation_failed`.

`CedarPolicyBundle.from_files` reads at most 256 KiB per file as strict UTF-8.
When no schema path is given, it uses the packaged schema. Error codes are closed
and never include Cedar messages, policy text or paths.

## Fail-closed decision handling

`evaluate()` never raises. It returns Allow **only** when all of these hold: the
`AuthzResult` is genuine, its decision is `Allow`, `diagnostics.errors` is an empty
list, and `diagnostics.reasons` is a non-empty list. All other cases deny:

| Situation | Decision |
|---|---|
| Cedar `Deny`, no errors | `deny / policy_denied` (carries the revision) |
| `NoDecision` | `deny / policy_error` |
| `Allow` with any evaluation error | `deny / policy_error` |
| `Allow` with no determining policy | `deny / policy_error` |
| Malformed request, principal, context or resource; resource not derived from the request; resource/context workspace mismatch; action/resource kind mismatch | `deny / policy_error` |
| Entity validation failure, exception from cedarpy, non-`AuthzResult` return, unknown decision value | `deny / policy_error` |

`ToolExecutor` still maps every non-allow decision to `policy_denied`. It still
requires a revision on Allow and checks that the revision is unchanged at the
second, immediately-before-I/O authorization.

## Policy revision

```text
sha256:hex(SHA-256(canonical_json({"binding": "miku-cedar-binding/1",
                                   "policies": <exact text>, "schema": <exact text>})))
```

Canonical JSON (sorted keys, no whitespace, ASCII escapes) keeps the fields
unambiguous. Any change to the schema text, the policy text (including whitespace
and comments), or the binding version changes the revision. The revision is fixed
when the engine is constructed. There is no hot reload.

## Why production still uses `DenyAllPolicyEngine`

A Cedar Allow is necessary for future protected execution, but it is not
sufficient. Durable audit before successful reads, tool-definition fingerprint
verification, and intent-bound one-time permits for writes do not exist yet.
`miku.app.create_policy_engine()` and `miku.server_cli` therefore still compose
`DenyAllPolicyEngine`. `Settings` has no policy/Cedar field. No environment
variable, CLI flag, or fallback selects Cedar. Importing the production entry
points does not import `cedarpy`, and a test asserts that.

## Files created

- `src/miku/policy/cedar.py`
- `src/miku/policy/miku.cedarschema`
- `tests/cedar_support.py`
- `tests/fixtures/cedar/policies.cedar`: the synthetic test policy set
- `tests/unit/test_cedar_policy_engine.py`
- `tests/unit/test_resource_model.py`
- `tests/security/test_cedar_authorization.py`
- `tests/security/test_production_composition.py`
- `docs/MILESTONE_3.md`

## Files modified

- `src/miku/domain/models.py`: added `DirectoryResource`, canonical-path validators on directory and file resources, and `resource_for()`.
- `src/miku/authorization/service.py`: derives the resource with `resource_for()`. A derivation failure is `invalid_path`.
- `src/miku/policy/__init__.py`: updated the docstring.
- `pyproject.toml`, `uv.lock`: `cedarpy==4.12.2` is now a runtime dependency.
- `tests/conftest.py`: `gateway_case(policy_engine=…)` for explicit test compositions.
- `tests/integration/test_workspace.py`: now asserts the directory resource for a subdirectory listing and the workspace resource for root.
- `tests/unit/test_policy.py`: the deny-all engine also denies directory resources.
- `tests/compatibility/test_dependencies.py`: updated the docstring.
- `README.md`, `docs/ARCHITECTURE.md`, `docs/POLICY_MODEL.md`, `docs/THREAT_MODEL.md`, `docs/TEST_PLAN.md`, `docs/IMPLEMENTATION_PLAN.md`, `docs/DECISIONS.md`.

## Commands and results

Run from the repository root in Git Bash with `UV=.miku-data/tooling/Scripts/uv.exe`
(uv 0.13.12):

| Command | Result |
|---|---|
| `$UV lock` then `$UV lock --check` | resolved 51 packages, lock consistent |
| `$UV sync --locked --group compatibility` | OK |
| `$UV run --locked --group compatibility ruff format --check .` | 60 files already formatted |
| `$UV run --locked --group compatibility ruff check .` | All checks passed |
| `$UV run --locked --group compatibility mypy src` (strict, on Windows) | Success: no issues found in 24 source files |
| `$UV run --locked --group compatibility mypy --platform win32 src` | Success: no issues found in 24 source files |
| `$UV run --locked --group compatibility mypy --platform linux src` | 16 errors, all `has-type`/`no-any-return` in Windows-only `workspace/sandbox.py` and `authorization/service.py`; none in `policy/cedar.py` |
| `$UV run --locked --group compatibility pytest tests -q` on 3.14.10 | **457 passed, 6 skipped** |
| Same suite on CPython 3.13.7 (separate env) | **457 passed, 6 skipped** |
| Baseline at `73b87be`, same command | 298 passed, 6 skipped |

The 6 skips are the inherited Windows symlink cases (`WinError 1314`, which need
symlink privilege). They are untested coverage, not passes. No Milestone 3 test was
skipped.

Mutation checks, each reverted after the run:

- Ignoring `diagnostics.errors` made 4 tests fail.
- Treating `NoDecision` as allow made 2 fail.
- Removing the resource/request consistency check made 4 fail.
- Restoring root-only listing resources made 20 fail.

### Clean installation

`uv build` produced the wheel and sdist; the wheel contains `miku/policy/cedar.py`
and `miku/policy/miku.cedarschema`. A fresh venv installed the 31 locked runtime
requirements with `--require-hashes`, then the wheel with `--no-deps`.

- `uv pip check`: all packages compatible.
- Installed versions include `cedarpy 4.12.2` and `mcp 2.3.0`. `textual` and `pytest` are absent.
- `miku`, run in an empty directory, printed `{"status": "foundation_only", "policy": "deny_all", "execution_enabled": false}`, exited 0, and created nothing.
- The packaged schema loads, and an engine built from it with an empty policy set constructs.

## Test coverage map (requested cases)

| # | Case | Where |
|---|---|---|
| 1 | Valid Allow | `test_cedar_allow_requires_a_matching_permit`, `test_cedar_allows_only_policy_scoped_operations` |
| 2 | Explicit Deny | `test_explicit_forbid_overrides_permit`, `test_no_matching_permit_is_an_implicit_deny` |
| 3 | NoDecision | `test_real_cedar_nodecision_denies` (real Cedar), `test_injected_nodecision_denies` |
| 4 | Allow + errors | `test_real_allow_with_evaluation_errors_denies` (real Cedar integer overflow), injected variant, executor variant |
| 5 | Malformed/missing principal | `test_malformed_principal_identity_denies`, `test_missing_context_field_denies`, `test_non_request_input_denies` |
| 6 | Malformed/missing resource | `test_malformed_resource_denies`, `test_resource_not_derived_from_the_request_denies` |
| 7 | Invalid action | `test_unknown_tool_action_denies`, `test_action_resource_type_mismatch_denies`, schema and policy variants |
| 8 | Invalid schema | `test_invalid_or_incompatible_schema_is_rejected`, `test_schema_with_incompatible_hierarchy_denies_at_evaluation` |
| 9 | Invalid policy | `test_invalid_policy_is_rejected` |
| 10 | Directory-scoped list | `test_directory_scoped_listing`, executor and MCP tests |
| 11 | Root-only cannot list subdirectories | `test_root_only_policy_cannot_list_subdirectories` |
| 12 | No parent/sibling reach | `test_directory_policy_does_not_reach_parent_siblings_or_children`, `test_directory_subtree_policy_still_excludes_parent_and_siblings` |
| 13 | Cross-workspace | `test_policy_for_one_workspace_denies_another`, `test_resource_from_another_workspace_than_context_denies`, executor variant |
| 14 | Revision stability | `test_revision_is_stable_and_well_formed` |
| 15 | Revision change | `test_revision_changes_with_policy_schema_or_binding`, `test_revision_fields_are_unambiguous` |
| 16 | Exceptions/unexpected responses | `test_unexpected_cedar_responses_deny`, `test_entity_construction_failure_denies`, `test_load_time_cedar_exceptions_fail_closed` |
| 17 | Production uses deny-all | `tests/security/test_production_composition.py` (including real `server_cli.main()` composition) |
| 18 | Existing suites | all 298 pre-existing tests still pass. One assertion was updated deliberately (subdirectory listing now carries `DirectoryResource`) and none were removed. |

Each denial test in `test_cedar_authorization.py` compares a full snapshot (names
and bytes, including any staging files) of the workspace and of the outside
directory, before and after the call.

## Known limitations

- **cedarpy is community-maintained.** A Cedar engine upgrade arrives only with a
  cedarpy release. The dependency is pinned exactly, and any bump needs the Cedar
  tests and a review of the release notes.
- **Not merged with Milestone 2.1.** PR #1 replaces `WorkspaceResource` with
  `DirectoryResource(path=".")`. This milestone follows the Milestone 3 spec
  instead: root uses `Workspace`. Merging the two will conflict in
  `domain/models.py`, `authorization/service.py`, the tests and `DECISIONS.md`.
  PR #1 uses ADR numbers 017–019, so this milestone uses ADR-020 to ADR-022.
- The other Milestone 2.1 items are not present here: bearer-token grammar and the
  non-ASCII 401, the SDK session canary, and transitive dependency declarations.
- `resource in Directory::…` includes descendants, which is Cedar's semantics.
  Policies that must name exactly one directory should use `==`.
- Directory and file entity IDs are case-exact. The Windows backend also enforces
  the exact stored case, so a case variant is denied by Cedar or rejected by the
  backend. **Correction (audit M3-01):** that holds for existing names only. A
  new file named `SECRET.txt` evaded a lowercase `like` forbid. Fixed in
  Milestone 3.1 (ADR-023).
- Cedar diagnostics are dropped, not logged, to avoid leaking paths. Durable audit
  will need a sanitized decision record that includes the determining policy IDs.
- Entities are rebuilt and schema-validated on every evaluation. That is
  acceptable for the MVP, and Milestone 7 benchmarks will measure it.
- Inherited limits still apply: the six symlink tests have never run, there is no
  CI, strict mypy is clean only for the Windows platform, and the filesystem layer
  is not an OS sandbox.

## Next

Recommended next step: merge or reconcile Milestone 2.1 (PR #1) with this branch,
choosing one root-resource representation. Then start Milestone 4 (approvals and
intent-bound permits), together with the minimal durable audit and tool-fingerprint
prerequisites from ADR-011. Production must stay deny-all until all of them exist.
