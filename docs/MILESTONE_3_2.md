# Milestone 3.2 — Cedar action-hierarchy hardening

- **Date:** 2026-12-03
- **Base:** local `main` at `6223b10` (Milestones 3 and 3.1 are committed there;
  the working tree was clean at the start). Nothing was committed, no branch was
  switched, and nothing was merged or pushed.
- **Input:** the independent verification report `Miku_M3_1_Verification.md`
  (project library): N-01 (Low), N-02, N-03, N-04 (Informational).
- **Platform:** Windows 11 x64, CPython 3.14.10 and 3.13.7, cedarpy 4.12.2 / Cedar 4.12.0.
- **Status:** all four findings addressed and tested. Production is still
  `DenyAllPolicyEngine`.

## Findings addressed

| ID | Severity | Result |
|---|---|---|
| N-01 | Low | **Fixed.** Schema action hierarchies are rejected at load by a structural check on Cedar's derived Action entities, backed by an evaluation probe (ADR-027). |
| N-02 | Info | **Mitigated.** Malformed and case-colliding workspace literals are rejected; an optional `workspace_ids` scope rejects unknown workspaces (ADR-029). |
| N-03 | Info | **Fixed.** Unlinked templates are rejected at load (ADR-028). |
| N-04 | Info | **Mitigated and decided.** Ordinary reassignment of engine state is refused; Milestone 4 must not trust object state for permits (ADR-030). |

## N-01: how the check works

cedarpy exposes no schema inspection API. `Entities.from_json_str("[]",
schema=…)` makes Cedar add the schema's Action entities, with transitive
parents, and `str()` renders them as Cedar JSON (documented by cedarpy). That is
the same view `action in` evaluates against. The engine requires every rendered
entity to be one of the three supported actions, typed `Action`, with
`parents == []`. This runs right after the schema parses, before any probe
evaluation or policy parse, with code `schema_action_hierarchy`.

A second probe evaluates `permit (principal, action in Action::"<other>",
resource)` for every probe shape and every other supported action, and requires
a clean Deny (`schema_binding_mismatch` otherwise).

Load order is now: bundle type → workspace scope → engine version → schema parse
→ **action hierarchy** → validator probe → evaluation probe → **action
independence probe** → policy parse → policy validation → **templates** →
`pathKey` normalization → **resource literals**.

## New load-failure codes

`schema_action_hierarchy`, `policy_template_unsupported`,
`policy_resource_literal_invalid`, `policy_workspace_ambiguous`,
`policy_workspace_unknown`, `workspace_scope_invalid`. All are closed codes; no
Cedar text is carried.

## Tests

`tests/security/test_cedar_policy_authoring.py` (61 tests):

- packaged schema loads, its actions are flat, and normal decisions still work;
- 12 hierarchy schemas rejected: `list_files in [write_file]`, `read_file in
  [write_file]`, custom group, shared group, transitive group, transitive through
  another supported action, unbracketed parent, quoted and `Action::`-qualified
  parent, annotated declaration, group in another namespace, extra action inside
  a supported action, extra unrelated action;
- raw Cedar evaluation shows three of those schemas really widen an `action in`
  permit (the threat), and with both checks monkeypatched off the engine allows
  `list_files` from an `action in Action::"write_file"` permit; with only the
  structural check off, the independence probe still refuses the schema;
- JSON-schema `memberOf` cannot reach the engine (`schema_invalid`); cyclic
  hierarchy is `schema_invalid`;
- with the packaged schema, `action in Action::"write_file"` denies `list_files`
  (root and directory) and `read_file`, and still allows `write_file`; exact and
  action-set permits keep working;
- a hierarchy schema fails before any `is_authorized` call or policy parse, and
  no engine object exists;
- malformed renderings of the Action set fail closed;
- three template forms rejected alone and beside the fixture; with the check
  disabled, the template forbid demonstrably denies nothing;
- the reviewer's `Test-Workspace` forbid is rejected as ambiguous; a lone
  wrong-case literal is caught with `workspace_ids`; four case-collision forms;
  ten malformed literals; multi-workspace bundles load; scope validation;
- `_revision`, `_policies`, `_schema` cannot be reassigned or deleted.

One existing test (`test_incompatible_hierarchy_still_denies_if_it_reaches_evaluation`)
now swaps the schema through `__dict__` because ordinary assignment is refused.

Mutation checks (each guard removed in turn, full suite run): structural check
13 failures; independence probe 1; parents check 8; template check 3; ambiguity
check 5; path-literal check 4; freeze 3. Source restored and diff-checked after.

## Commands and results

All via `.miku-data/tooling/Scripts/uv.exe`:

| Command | Result |
|---|---|
| `uv lock --check` | lock up to date (51 packages) |
| `uv run --locked --group compatibility ruff format --check .` | 65 files already formatted |
| `uv run --locked --group compatibility ruff check .` | all checks passed |
| `uv run --locked --group compatibility mypy src` (strict) | no issues, 24 files |
| `… mypy --platform win32 src` | no issues, 24 files |
| `… pytest tests -q -rs` on 3.14.10 | **641 passed, 6 skipped** |
| same on 3.13.7 | **641 passed, 6 skipped** |
| `… pytest -q` (testpaths) | 631 passed, 6 skipped |
| `uv build` | sdist and wheel built; wheel contains `miku/policy/miku.cedarschema` |

The 6 skips are the inherited symlink tests (`tests/security/test_workspace.py:80`,
no symlink privilege, `WinError 1314`). They did **not** run.

## Remaining limitations

- Without `workspace_ids`, a workspace misspelled the same way in every literal
  is undetectable. No production composition passes a scope yet.
- Two real workspaces whose IDs differ only in case cannot share a bundle.
- Workspace IDs inside `like`, `.contains()` and records are not interpreted.
- The action check depends on cedarpy's `str(Entities)` rendering; a change fails
  closed, but a cedarpy bump must re-run these tests (ADR-024 already requires it).
- N-04: deliberate in-process mutation is still possible.
- Earlier open items are unchanged: M3-05 (pin approved revision in M4), M3-06,
  M3-07, M3-08, PR #1 reconciliation (ADR-026), symlink tests, no CI.

## Milestone 4 readiness

The verification's N-01 condition is resolved. The other condition remains:
reconcile (or explicitly defer) PR #1's Milestone 2.1 items onto the canonical
resource model before any permit format is persisted. Milestone 4 permits must
store the approved revision in the permit store and compare it with a fresh
decision's `policy_revision` (ADR-030), bind to one exact action, and the
composition that enables Cedar should pass `workspace_ids`.
