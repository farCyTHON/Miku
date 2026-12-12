# Cedar Policy Model

## Responsibility split
- **Cedar:** deterministic authorization decision (Permit/Forbid) based on principal, action, resource, and trusted context.
- **Miku workflow:** decides whether an otherwise permitted operation requires human review, stores pending approval, issues permits, handles expiry/replay, and audits.
- **Tool runner:** validates the permit and performs the constrained side effect.

`REVIEW` is not a native Cedar decision. Do not encode a third decision in Cedar or infer approval from a missing policy result.

## Entity model (Milestone 3, hardened in Milestone 3.1)

The schema is packaged as `src/miku/policy/miku.cedarschema` (binding version
`miku-cedar-binding/2`). The adapter is `src/miku/policy/cedar.py`. See ADR-021,
ADR-023 to ADR-026, `MILESTONE_3.md` and `MILESTONE_3_1.md`.

The resource model is **canonical** (ADR-026). Every future milestone builds on it:

| Operation | Resource |
|---|---|
| `list_files` of the workspace root (`"."`) | `WorkspaceResource` → `Workspace::"<workspace_id>"` |
| `list_files` of a subdirectory | `DirectoryResource` → `Directory::"<workspace_id>/<pathKey>"` |
| `read_file`, `write_file` | `FileResource` → `File::"<workspace_id>/<pathKey>"` |

The root is never `DirectoryResource(".")`. (Unmerged PR #1 uses that form. See
ADR-026 for how to reconcile it.)

- `Agent::"<agent_id>"` is the principal. It comes from the authenticated bearer token, never from a caller-supplied label.
- `Workspace::"<workspace_id>"` is the configured workspace. It is the resource for a root `list_files`.
- `Directory::"<workspace_id>/<pathKey>"` is a non-root directory. It is the resource for a subdirectory `list_files`. It has the attributes `workspaceId`, `path` and `pathKey`, and is `in` its parent Directory or the Workspace.
- `File::"<workspace_id>/<pathKey>"` is the resource for `read_file` and `write_file`. It has the same attributes and the same parent rule.
- Actions are `list_files` (Workspace, Directory), `read_file` (File) and `write_file` (File).
- Context is the required `{gatewayId, sessionId, workspaceId}`, all built from server state.

### `path` and `pathKey` (Milestone 3.1, ADR-023)

Windows compares file names case-insensitively, but Cedar compares strings
exactly. Before 3.1, `forbid … when { resource.path like "*secret*" }` denied
`drafts/secret.txt` and allowed `drafts/SECRET.txt`, which NTFS treats as the
same name (audit finding M3-01).

| Value | Contents | Used for |
|---|---|---|
| `path` attribute and the Python resource `path` | The canonical path exactly as requested, with its case preserved, e.g. `Drafts/SECRET.txt` | Opening, creating and naming files; diagnostics. **Never for policy matching.** |
| `pathKey` attribute | `path` with ASCII `A`–`Z` lowered and nothing else changed, e.g. `drafts/secret.txt` | All policy matching on names |
| Directory/File entity ID | `<workspace_id>/<pathKey>` | `==` and `in` scopes |

Policy authoring rules, **enforced when the policy loads**. A bundle that breaks
any of them fails with `PolicyLoadError("policy_not_case_normalized")`:

1. Do not read `resource.path` in a policy. Use `resource.pathKey`.
2. Write `File::` and `Directory::` literals with a lowercase path part, for
   example `Directory::"ws/drafts/private"`, not `…/Private`.
3. A `like` pattern or `==`/`!=` literal compared with `resource.pathKey` must be
   lowercase key text. That means only `a-z 0-9 _ . - space /` and `*`.
4. `pathKey` may only appear in `like`, `==` or `!=` comparisons with such literals.
   Other uses, such as `.contains(resource.pathKey)`, are refused because the check
   does not model them.

A non-normalized rule could never match a key. Without these checks, a `forbid`
written that way would silently fail to protect anything.

Workspace and Agent IDs are case-exact identifiers from server configuration and
the token store. They are not filesystem names and are not folded.

Case folding applies to `permit` rules as well. `permit … resource == Directory::"ws/public"`
covers `PUBLIC` and `Public`, because Windows treats them as the same directory.
The backend still opens an existing entry only by its stored spelling, and any
other spelling is refused with `unsafe_entry`. Folding never joins names that
differ in anything other than ASCII letter case, so `public` and `publicity`
remain different, and parent and sibling isolation is unchanged.

### Scoping operational policies (audit observation M3-04)

The Agent principal is not tied to a workspace in Cedar. An unscoped rule such as
`permit (principal == Agent::"a", action == Action::"read_file", resource);`
applies to whichever workspace the gateway is pinned to. Workspace isolation does
not depend on policy text. The trusted context pins one workspace per gateway,
`ToolExecutor` rejects any other workspace (`workspace_mismatch`), and the adapter
rejects a resource whose workspace differs from the context's. Future operational
policies, and the permits that Milestone 4 binds to them, should still name their
intended scope:

```cedar
permit (principal == Agent::"agent-1", action == Action::"read_file",
        resource is File in Directory::"workspace-1/docs")
when { resource.workspaceId == context.workspaceId };
```

Use `resource in Workspace::"<id>"` or a `Directory::` scope instead of a bare
`resource`. Avoid global rules. Miku adds no global authorization behavior.

The schema deliberately has no `pathClass`, `riskClass` or `toolFingerprint` yet.
Python's workspace layer rejects outside-workspace paths before policy evaluation,
so Cedar never sees them. Approval status is never a Cedar input.

### Load-time authoring checks (Milestone 3.2)

Besides strict schema validation and the `pathKey` check, a bundle must pass:

- **Independent actions (ADR-027).** The schema may declare only `list_files`,
  `read_file` and `write_file`, with no `memberOf`/`in` relation of any kind and
  no other action. Cedar's own derived Action entities are inspected, so every
  schema syntax is covered, and an evaluation probe confirms that
  `action in Action::"<x>"` never matches a different action. Otherwise:
  `schema_action_hierarchy` (or `schema_binding_mismatch`). Write
  `action in [Action::"read_file", Action::"list_files"]` to cover several
  actions explicitly.
- **No templates (ADR-028).** Policies with `?principal`/`?resource` slots are
  refused (`policy_template_unsupported`); Miku cannot link them.
- **Well-formed workspace literals (ADR-029).** `Workspace::"<id>"`,
  `Directory::"<id>/<pathKey>"`, `File::"<id>/<pathKey>"` and
  `workspaceId == "<id>"` comparisons must use a valid workspace identifier and a
  canonical key (`policy_resource_literal_invalid`). A bundle may name several
  workspaces, but not two that differ only in case
  (`policy_workspace_ambiguous`). A caller that knows the served workspaces can
  pass `workspace_ids=` to the engine, and then any other workspace is refused
  (`policy_workspace_unknown`).

## Example policies

The synthetic test set is `tests/fixtures/cedar/policies.cedar`. It is not a
production policy. Production composes `DenyAllPolicyEngine` (ADR-022).

```cedar
// Root listing only; grants no subdirectory listing.
permit (principal == Agent::"test-agent", action == Action::"list_files",
        resource == Workspace::"test-workspace");

// Exactly one directory: not its parent, siblings, or children.
permit (principal == Agent::"test-agent", action == Action::"list_files",
        resource == Directory::"test-workspace/public")
when { resource.workspaceId == context.workspaceId };

// Files anywhere under public/.
permit (principal == Agent::"test-agent", action == Action::"read_file",
        resource is File in Directory::"test-workspace/public")
when { resource.workspaceId == context.workspaceId };

// Explicit hard deny; a forbid overrides any permit. pathKey makes it
// case-insensitive: SECRET.txt and SeCrEt.TXT are denied too.
forbid (principal, action, resource is File) when { resource.pathKey like "*secret*" };

// Hard deny for a directory subtree, in every spelling (drafts/Private, ...).
forbid (principal, action, resource in Directory::"test-workspace/drafts/private");
```

`resource == Directory::…` names exactly one directory. `resource in Directory::…`
also covers that directory's descendants (Cedar hierarchy semantics), but never its
parent, siblings, or name-prefix lookalikes. Policies are validated with Cedar's
strict validator, so `resource.pathKey` on a `list_files` rule needs `resource is Directory`.

## Approval workflow mapping

| Tool | Cedar evaluation | Miku workflow |
|---|---|---|
| `list_files` | Permit for configured workspace | Execute after normal validation |
| `read_file` | Permit only for in-workspace file | Execute after normal validation |
| `write_file` | Permit only for in-workspace file and permitted risk class | Create pending request; require human approval and matching one-time permit |
| Unknown tool | No matching permit | Deny |
| Outside-workspace path | Explicit forbid / no permit | Hard deny; approval cannot override |

## Policy lifecycle
- Load policies and schema from controlled files.
- Validate the complete bundle before activation.
- If validation fails, do not activate it.
- Calculate and record a policy bundle hash/revision. Since Milestone 3.1 it covers the schema text, the policy text, the binding version, the cedarpy version, and the Cedar core engine version (ADR-024). Since Milestone 3.3 the schema and policy text are line-ending canonical (CRLF and bare CR become LF, nothing else changes) before they are parsed or hashed, and the canonicalization version `miku-text-lf/1` is part of the revision (ADR-031).
- A permit records the policy revision under which it was approved.
- If the active policy revision changes before execution, require re-evaluation; for this MVP, invalidate pending permits on policy revision change.
- Do not allow the TUI to edit and hot-reload raw policy text until validation, atomic activation, rollback, and audit are implemented.

## Cedar integration note
The official Cedar engine is implemented in Rust. The Cedar project publishes no Python binding. `cedarpy==4.12.2` (bundling Cedar 4.12.0, verified from the SBOM in its wheel) is community-maintained and explicitly not an official Cedar team binding. The adapter refuses to load under any other installed cedarpy or bundled Cedar version until `CEDARPY_VERSION` and `CEDAR_ENGINE_VERSION` in `cedar.py` are re-verified and updated. It is pinned, imported only by `miku/policy/cedar.py`, and kept behind `PolicyEngine`. Only an error-free Cedar Allow with a determining policy permits. Deny, NoDecision, any diagnostic error, and any exception deny. If cedarpy stops being viable, stop and report it; do not silently substitute Python booleans for Cedar.
