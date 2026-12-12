# Architecture Decision Log

Record material decisions here using: date, status, context, decision, alternatives, consequences.

## ADR-001 — Python application with Cedar authorization
- **Status:** Proposed
- **Context:** Need a manageable implementation language for MCP integration, TUI, and local orchestration while using a dedicated policy language.
- **Decision:** Use Python for gateway orchestration, domain models, permits, storage, workspace tools, control API, TUI, and tests. Use Cedar for authorization policy semantics behind a `PolicyEngine` adapter.
- **Integration note:** The official Cedar engine is Rust. `cedarpy` offers Python bindings but is community-maintained and not officially supported by the Cedar team. Verify packaging/platform support before committing to it.
- **Consequences:** Fast iteration and one main application language; a dependency/integration risk remains at the Cedar boundary. The adapter limits that risk.

## ADR-002 — Official MCP Python SDK v2
- **Status:** Proposed
- **Context:** Need a maintained, standard MCP client/server implementation.
- **Decision:** Use the official `mcp` Python SDK v2 and verify examples against current docs. The v2 API renamed the high-level server class to `MCPServer`; avoid old v1 examples.
- **Consequences:** Keep protocol implementation delegated to the official SDK. Pin the exact compatible release in the lockfile after initial smoke tests.

## ADR-003 — Textual TUI
- **Status:** Proposed
- **Context:** Need a compact, high-quality terminal control room rather than a large web frontend.
- **Decision:** Use Textual for the operator UI.
- **Consequences:** Cross-platform terminal UI. Keep it as a separate process from MCP transport.

## ADR-004 — Local Streamable HTTP for MVP
- **Status:** Proposed
- **Context:** MCP stdio reserves stdin/stdout, while a full-screen TUI needs terminal input/output.
- **Decision:** Run gateway over Streamable HTTP bound only to `127.0.0.1`; TUI connects through a separate authenticated operator/control interface.
- **Consequences:** Adds local service authentication and Host/Origin validation requirements. Do not bind to external interfaces.

## ADR-005 — Protected server, not universal proxy
- **Status:** Proposed
- **Context:** A universal proxy for arbitrary third-party MCP tools creates broad compatibility and security scope.
- **Decision:** Miku registers and executes its own narrow protected tools in the MVP.
- **Consequences:** Smaller, more testable scope; later versions may explore upstream server mediation.

## ADR-006 — Deterministic demo client, no LLM agent
- **Status:** Accepted for MVP
- **Context:** Building an autonomous agent is not necessary to evaluate the gateway's enforcement properties.
- **Decision:** Use a scripted MCP client to generate reproducible scenarios. Add an LLM-connected client only as an optional later integration.
- **Consequences:** Demo isolates gateway behavior and is easy to reproduce; it does not evaluate model behavior.

## ADR-007 — Milestone 0 package and dependency boundary
- **Date/status:** 2026-12-03; accepted for Milestone 0.
- **Context:** The host is Windows 11 x64 with CPython 3.14.6, Python 3.13.5, pip, Rust, and MSVC Build Tools. There was no existing implementation or environment.
- **Decision:** Use distribution `miku-gateway`, import package `miku`, a `src/` layout, a locally bootstrapped uv 0.13.12, Hatchling 1.33.0, and a committed `uv.lock`. Declare Python 3.11+ and select Python 3.14 for development. Actual verification is on 3.14.6 only.
- **Dependencies:** Pydantic 2.14.4 is the only direct runtime dependency. Development tools are pytest 9.2.0, Ruff 0.17.6, and mypy 2.4.1. Exact transitive versions and hashes are in the lockfile.
- **Alternatives:** Global pip installations risk contaminating the existing interpreter. Handwritten requirements without a resolver lock do not provide equivalent reproducibility.
- **Consequences:** The source distribution has an explicit file allowlist, and Ruff excludes `.miku-data`, even before Git initialization. Local tooling, caches, state, and credentials must never enter distributable artifacts. No Git repository or remote is created as part of this milestone.

## ADR-008 — Validate future dependencies without integrating them
- **Date/status:** 2026-12-03; accepted. cedarpy's placement is superseded by ADR-021 (now a runtime dependency).
- **Decision:** Keep `mcp==2.3.0`, `textual==8.2.8`, and `cedarpy==4.12.2` in an optional `compatibility` dependency group. Only `tests/compatibility` imports them; the installed foundation does not require them.
- **Evidence:** The Windows CPython 3.14 cedarpy wheel installs and evaluates native policies. Its release Cargo.lock identifies Cedar 4.12.0. MCP v2 imports and transport signatures are verified against the installed official package. Textual completes a headless lifecycle.
- **MCP API:** Use `MCPServer` from `mcp.server`, `Context` from `mcp.server.mcpserver`, and transport configuration on `run`/`streamable_http_app`. The client uses `httpx2`, and `streamable_http_client` yields two streams. Mounted ASGI applications must manage the MCP session manager lifespan. Caller metadata and transport session IDs do not establish authenticated identity.
- **Cedar semantics:** Native probes cover Allow, implicit Deny, explicit Forbid, validation, malformed policy/schema, and missing context. Cedar can return Allow together with evaluation errors from another policy. Miku's future adapter must deny on any such diagnostics, on `NoDecision`, or on an exception.
- **Consequences:** ADR-001 remains proposed for production integration. The dependency evidence supports ADR-002/003, but no MCP server or operator UI has been implemented. No claim is made about live protocol behavior or interactive terminal rendering.
- **Sources:** https://github.com/modelcontextprotocol/python-sdk/blob/v2.3.0/docs/migration.md ; https://textual.textualize.io/getting_started/ ; https://github.com/k9securityio/cedar-py/blob/v4.12.2/Cargo.lock

## ADR-009 — Immutable contracts and unconditional default denial
- **Date/status:** 2026-12-03; accepted.
- **Decision:** Use strict, frozen Pydantic models with rejected extra fields and nested typed argument models. Retain no mutable caller dictionaries. Preserve content exactly and exclude write content from model representations.
- **Authorization:** `PolicyEngine` is a structural protocol. `DenyAllPolicyEngine` is the only application implementation and always returns `deny/policy_unavailable` without I/O. Configuration cannot select an allow engine.
- **Decision model:** Default to denial. An Allow requires an explicit SHA-256 policy revision and an unambiguous `policy_allowed` reason. Review is not a policy decision; an Allow is not an execution capability.
- **Consequences:** Models are data contracts, not security proofs. Authentication, resource derivation, path confinement, revision verification, canonicalization, and execution-time checks remain future work. Future code must not bypass validation with Pydantic's `model_construct` or unvalidated `model_copy(update=...)`.

## ADR-010 — Explicit configuration and allowlisted diagnostics
- **Date/status:** 2026-12-03; accepted.
- **Decision:** Load only an explicitly selected TOML file, or safe in-code defaults. Reject unknown fields and invalid values, enforce loopback configuration, and keep state and workspace paths disjoint. Resolve supplied relative locations against the config directory. Do not read environment configuration or create directories.
- **Logging:** Emit JSON on stderr using a closed schema of event/reason codes and UUID correlation IDs. Strip raw messages, arguments, arbitrary extras, exception details, and stack traces before dispatching Miku logger records. Do not change the root logger.
- **Alternatives:** Pattern-based secret redaction can miss unknown secret formats; arbitrary structured dictionaries still leak content. Allowlisting reduces that risk.
- **Consequences:** Diagnostics deliberately contain limited debugging detail and are not durable audit. Third-party logging requires separate review. Configuration path checks are not a filesystem sandbox.

## ADR-011 — Execution prerequisites take precedence over milestone ordering
- **Date/status:** 2026-12-03; accepted for implementation planning.
- **Context:** Earlier milestones describe successful calls, while integrity and audit were grouped under Milestone 6.
- **Decision:** Keep public execution disabled until all controls required for an operation exist. Introduce minimal integrity verification and durable audit before successful protected calls; Milestone 6 expands them. Writes remain disabled until exact approvals and permits exist.
- **Windows work:** Milestone 1 must define portable path syntax, reject Windows aliases and link escapes, and state how opened-file identity and concurrent filesystem changes are handled. Do not equate `resolve()`/containment checks with atomic confinement.
- **Consequences:** Milestone 1 may test filesystem primitives using explicit fixtures, but must not add a runtime authorization bypass. The trusted-host assumption does not make Miku an OS sandbox.

## ADR-012 — Windows handle-relative workspace backend
- **Date/status:** 2026-12-03; accepted for Milestone 1.
- **Decision:** Use standard-library ctypes with explicit native prototypes/ABI checks for Windows 64-bit/local NTFS. Open the trusted root from its drive, then use single-component `NtCreateFile` calls relative to held directory handles with `FILE_OPEN_REPARSE_POINT`. Enumerate with `NtQueryDirectoryFile`; inspect actual handles before data access.
- **Rejection:** Unsupported platforms/filesystems, reparse points, hard-linked regular files, case-sensitive directories, invalid names, unknown native errors, and resource-limit violations fail closed. There is no weaker `Path.resolve()`/open fallback.
- **Paths:** Use bounded ASCII `/`-separated relative names and exact stored case. Reject ADS, device/UNC/drive paths, DOS devices, traversal, short-name aliases, and Unicode filenames. Reserve `.miku-*` for staging. Preserve UTF-8 file contents exactly.
- **Configuration:** Preserve configured path components rather than resolving junctions away. Existing overlap checks still compare resolved locations, but the native opener receives the original path.
- **Consequences:** No new dependency is needed. POSIX operations are unavailable. The native boundary requires independent review before stronger isolation claims, and retained handles can block directory rename/deletion until the workspace closes.
- **Sources:** https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile ; https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerydirectoryfile ; https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfileinformationbyhandle

## ADR-013 — One internal executor with fresh policy checks
- **Date/status:** 2026-12-03; accepted for Milestone 1.
- **Decision:** `ToolExecutor` revalidates requests, binds workspace identity, derives resources, evaluates policy before entering the runner, prepares safe handles, and evaluates again immediately before data access. A changed revision, malformed result, denial, or exception blocks execution.
- **Default:** `DenyAllPolicyEngine` remains the only shipped implementation. Test-only engines are injected through the same `PolicyEngine` protocol; no configuration/CLI bypass exists. The CLI's Milestone 0 JSON status remains unchanged.
- **Consequences:** This is an internal foundation, not an externally usable gateway. Permits, audit, and integrity gates remain mandatory before enabling live successful calls.

## ADR-014 — Staged writes committed by handle
- **Date/status:** 2026-12-03; accepted for Milestone 1.
- **Context:** An adversarial Windows test demonstrated that exclusive file sharing does not prevent an outside hard link from being created to an open file. In-place overwrite could then change that outside alias.
- **Decision:** Never write the old target's data stream. Create a random 256-bit private staging name in the held parent, write/flush and inspect its handle, then commit using `NtSetInformationFile(FileRenameInformation)` relative to that parent. A previously absent target must still be absent at commit. Existing-target replacement changes the directory entry without following destination links.
- **Failure behavior:** Failed staging or commit preserves the old target; cleanup deletes the staging object by handle. A crash/cleanup failure can leave an orphan; reserved names are inaccessible through tools and cause listings to fail closed.
- **Consequences:** Replacement does not preserve old ACLs, ADS, encryption, metadata, or file identity. It is not compare-and-swap on the original target. Crash durability/exactly-once execution are not guaranteed. Hostile local actors racing links against staging files require OS isolation/permissions; this implementation does not prove complete race safety.
- **Sources:** https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information ; https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetinformationfile


## ADR-015 — Local bearer authentication with server-owned MCP context
- **Date/status:** 2026-12-03; accepted for Milestone 2.
- **Context:** MCP v2 caller metadata is untrusted, while the generated argument models ignore unknown fields. Loopback alone is not authentication.
- **Decision:** Require an explicit local bearer token for `miku-server`; reject startup without it. Require at least 32 characters and non-repetitive content as minimal format checks, use constant-time comparison, and derive the sole demo principal from server configuration. Use the SDK connection's server-generated/ownership-checked session ID. Validate exact loopback Host and Origin through the SDK transport controls. Bind only `127.0.0.1` and use stateful Streamable HTTP JSON responses.
- **Raw validation:** Gateway middleware accepts only exact argument keys for the three tools before SDK coercion. Identity/workspace/session/task/input-response/request-state fields are rejected rather than treated as authority.
- **Consequences:** A static config-resident token is only a local demo credential; operators must generate a unique random value and protect the file. It is not multi-user identity, OAuth enrollment, or operator-control authentication. The MCP SDK may expose protected-resource metadata as part of its auth composition, but no authorization server issues tokens. Token rotation/storage and separate control-plane credentials remain future work.

## ADR-016 — Transport success remains separate from execution authority
- **Date/status:** 2026-12-03; accepted for Milestone 2.
- **Decision:** Every MCP tool body creates a fresh immutable `ToolRequest` from trusted server context and invokes the existing `ToolExecutor`. Production server composition injects no permitting policy and therefore still denies all filesystem operations. Successful MCP filesystem behavior is confined to tests that explicitly inject a fixture through the same executor.
- **Limits:** Request bodies are capped (default 1,200,000 bytes), sessions are capped at 16 with a 300-second idle timeout, and executor deadlines default to five seconds. Python cannot preempt a native filesystem syscall already running in a worker thread; an outer response timeout is an ambiguity boundary, not rollback or proof of exactly-once execution.
- **Consequences:** A correctly rejecting gateway is a valid Milestone 2 result. Cedar, approvals/permits, tool fingerprints, durable audit, operator control, and the TUI remain mandatory before live successful protected execution.

> ADR numbers 017–019 are used by the unmerged Milestone 2.1 branch (PR #1).
> Milestone 3 uses 020–022 so the two logs can be merged without renumbering.

## ADR-020 — Directory-aware `list_files` authorization resource
- **Date/status:** 2026-12-03; accepted for Milestone 3 (local prerequisite).
- **Context:** `ToolExecutor` authorized every listing, including subdirectories, against `WorkspaceResource`. A policy could not tell the root from `public/`. The Milestone 2.1 fix exists only in an unmerged branch.
- **Decision:** Root listings authorize against `WorkspaceResource(workspace_id)`. Subdirectory listings authorize against `DirectoryResource(workspace_id, path)`. File tools authorize against `FileResource`. `resource_for()` derives the resource only from the pinned workspace identity and `validate_path` components. `DirectoryResource` and `FileResource` reject any path that is not the canonical joined output of `validate_path`, including root (`"."`).
- **Alternative:** PR #1 represents the root as `DirectoryResource(path=".")` and removes `WorkspaceResource`. That was not chosen because the Milestone 3 specification requires the root listing to authorize against the Workspace resource, which maps directly to a Cedar `Workspace` entity.
- **Consequences:** Listing and reading remain separate authorizations. Merging PR #1 needs a reconciliation of this representation. Made canonical by ADR-026.

## ADR-021 — Cedar adapter through cedarpy 4.12.2
- **Date/status:** 2026-12-03; accepted for Milestone 3. ADR-001 is accepted for the adapter, not for production enablement (ADR-022).
- **Dependency:** The Cedar project publishes no Python binding (only Rust, Java and Go). `cedarpy==4.12.2` (k9securityio/cedar-py, Apache-2.0, community-maintained, bundles Cedar 4.12.0) is pinned as a **runtime** dependency because `miku.policy.cedar` imports it. It has Windows wheels for cp310–cp314 and is typed. It is imported only in `miku/policy/cedar.py`.
- **Model:** The packaged schema `miku/policy/miku.cedarschema` declares `Agent`, `Workspace`, `Directory in [Workspace, Directory]` and `File in [Workspace, Directory]`. Directory and File carry `workspaceId` and `path`. The actions are `list_files` (Workspace, Directory), `read_file` (File) and `write_file` (File). Context is the required `{gatewayId, sessionId, workspaceId}`. Entity IDs are `"<workspace_id>/<path>"`. Entities and the request are built only from the revalidated `ToolRequest` and the server-derived resource. The adapter re-derives the resource and rejects any mismatch.
- **Loading:** The constructor parses the schema, runs a binding check (probe policies validated against the schema), parses the policies, and runs the strict validator. Any failure raises `PolicyLoadError` with a closed code, so an unvalidated engine cannot exist.
- **Decisions:** Allow requires a genuine `AuthzResult` with `Decision.Allow`, no diagnostics errors, and at least one determining policy. Deny maps to `policy_denied`. Everything else maps to `policy_error`, including NoDecision, Allow with errors, malformed input, an entity validation failure, unexpected result shapes, and exceptions. `evaluate` never raises.
- **Revision:** `sha256` over canonical JSON of the exact schema text, the exact policy text, and the binding version `miku-cedar-binding/1`. It is fixed at construction, with no hot reload. *(Amended by ADR-024: the payload now also includes the cedarpy and Cedar engine versions. ADR-023 changes the binding to `/2` and adds `pathKey`. ADR-025 extends the binding check.)*
- **Consequences:** Cedar decides authorization; Python only validates structure and maps results. Engine updates depend on cedarpy releases. Diagnostics are not logged pending a sanitized durable audit record.

## ADR-022 — Production stays deny-all after Milestone 3
- **Date/status:** 2026-12-03; accepted.
- **Decision:** `miku.app.create_policy_engine()` and `miku.server_cli` continue to compose `DenyAllPolicyEngine`. There is no configuration field, environment variable, CLI flag, development bypass, or fallback that selects Cedar or allows execution when Cedar is unavailable. `CedarPolicyEngine` is used only by unit tests and by explicit test compositions (`ToolExecutor(policy_engine=…)`, `gateway_case(policy_engine=…)`).
- **Rationale:** A Cedar Allow is necessary but not sufficient. Successful protected reads also need durable audit written before the side effect, plus tool-fingerprint verification. Writes additionally need a consumed, intent-bound, one-time permit. Enablement will be a reviewed code change in a later milestone.
- **Enforcement:** Tests assert the deny-all type in the app, executor default and `server_cli.main()` composition, the absence of policy fields in `Settings`, and that the production entry points do not import `cedarpy`.

> Milestone 3.1 (audit remediation) uses ADR-023 to ADR-026.

## ADR-023 — Case-insensitive policy key for File and Directory resources
- **Date/status:** 2026-12-03; accepted for Milestone 3.1 (audit finding M3-01, Medium).
- **Context:** Cedar compares strings exactly, and NTFS compares names case-insensitively. `forbid … when { resource.path like "*secret*" }` denied `write_file drafts/secret.txt`, but `drafts/SECRET.txt` was allowed and created. Hard-deny boundaries must not depend on how a client spells a name (invariant 7).
- **Investigation:** `validate_path` admits only ASCII `[A-Za-z0-9_. -]`. Windows compares names by mapping each UTF-16 unit through the volume's upcase table (NTFS `$UpCase`, and `CompareStringOrdinal(…, bIgnoreCase=TRUE)` for the OS table). Within that alphabet, the table maps exactly `a`–`z` to `A`–`Z`. These were verified on the development machine (Windows 11, NTFS C: and G:):
  - `CompareStringOrdinal` agrees with ASCII folding for all 65×65 grammar character pairs.
  - No BMP character outside ASCII compares equal to any grammar character.
  - The real NTFS volume resolves a spelling to a stored name only when their ASCII folds are equal.

  Python's `str.lower()` and `str.casefold()` are **not** equivalent. They map U+0130, U+212A KELVIN SIGN, U+017F, U+00DF, ligatures and others onto ASCII letters, which Windows does not do.
- **Decision:**
  - `miku.workspace.paths.path_key(parts)` revalidates the components against the grammar and then applies `str.translate` with an `A`–`Z`→`a`–`z` table only.
  - File and Directory entities gain a required `pathKey: String` attribute, and their IDs become `"<workspace_id>/<pathKey>"`, so `==`/`in` scopes and hierarchy edges are case-insensitive.
  - `path` keeps the original canonical spelling. The Python resources and the filesystem layer are unchanged: they still open and create exactly the requested spelling.
  - The binding version becomes `miku-cedar-binding/2`.
  - At load time, `policies_are_case_normalized` walks Cedar's JSON policy form and rejects, with `policy_not_case_normalized`, any read of `path`, any non-lowercase `File::`/`Directory::` path literal, any non-key literal compared with `pathKey`, and any other use of `pathKey`.
- **Alternatives:**
  - Fold with `casefold()`. Rejected, as shown above.
  - Rely on the backend's exact-name check. It blocks aliasing *existing* names but not *creating* a new name.
  - Reject a case variant of an existing name. That does not help with names that do not exist yet.
  - Only document the risk. Rejected: a silent fail-open would remain.
  - Remove `path` from Cedar entirely. It was kept for diagnostics and for schema stability, and policies cannot read it.
- **Consequences:**
  - Equivalence is exact for the grammar on default NTFS directories.
  - It is over-restrictive, which is acceptable, in a directory with per-directory case sensitivity enabled (`fsutil file setCaseSensitiveInfo`). There `a.txt` and `A.txt` can be distinct files but share one key. Miku does not detect such directories.
  - Permits fold too: a permit for `public` covers `PUBLIC`, and the backend still refuses any spelling other than the stored one.
  - 8.3 short names (`~`), alternate data streams (`:`), trailing dots and spaces, and non-ASCII names cannot be requested, so they cannot be used to create aliases.

## ADR-024 — Policy revision includes the cedarpy and Cedar engine versions
- **Date/status:** 2026-12-03; accepted for Milestone 3.1 (audit finding M3-03, Low; a precondition for Milestone 4 permits).
- **Context:** The revision covered only the schema, the policies and the binding version. A cedarpy upgrade could change evaluation without changing the revision, so a permit bound to it would survive the change.
- **Decision:** The revision is `sha256` over canonical JSON of `{binding, cedar_engine, cedarpy, policies, schema}`.
  - `CEDARPY_VERSION = "4.12.2"` and `CEDAR_ENGINE_VERSION = "4.12.0"` are explicit constants in `cedar.py`.
  - cedarpy has no runtime API for the core version. The engine version was verified from the CycloneDX SBOM shipped in the cedarpy 4.12.2 wheel (`cedar-policy`, `cedar-policy-core` and `cedar-policy-formatter` are all 4.12.0), from the crate names compiled into the native extension, and from cedarpy's README release table.
  - At every engine construction, `installed_engine_versions()` reads the installed cedarpy version (package metadata) and the SBOM's `cedar-policy` version. It refuses to load (`engine_unverified`) unless both equal the constants.
  - A test pins `CEDARPY_VERSION` to `pyproject.toml` and `uv.lock`, and another compares `CEDAR_ENGINE_VERSION` with the crate versions embedded in the binary.
- **Consequences:**
  - A cedarpy bump fails closed until someone re-verifies the adapter and updates both constants, which changes every revision.
  - All revisions changed in 3.1, because the binding version and payload changed. No permits exist yet, so nothing is invalidated in practice.
  - An installation without the SBOM (for example a build from source without it) cannot load the Cedar engine. Production is unaffected (ADR-022).

## ADR-025 — Complete schema-binding check at load time
- **Date/status:** 2026-12-03; accepted for Milestone 3.1 (audit finding M3-02, Low).
- **Context:** The validator probe read each context attribute for only one action and never exercised the hierarchy. A schema with a narrowed `read_file` context, or `File in [Workspace]`, loaded as a healthy engine and then denied every affected call.
- **Decision:** Two checks now run before the policies are even parsed. Either failure raises `schema_binding_mismatch`.
  1. **Validator probe.** For each of the four action/resource pairings, a policy reads all three context attributes and, for Directory and File, `workspaceId`, `path` and `pathKey`. The strict validator rejects any of these that are missing, optional, mistyped, or not applicable.
  2. **Evaluation probe.** Eight synthetic requests cover a root listing, a nested directory listing, and root-level and nested reads and writes. Each one runs through the real `_build` and `is_authorized` with the candidate schema, so Cedar validates the request context and every entity, its attributes and its parent edges. Each must produce a clean Allow from a policy that requires the expected `in Workspace` or `in Directory` ancestor.
- **Consequences:**
  - An incompatible schema cannot produce an engine. The runtime denial paths stay in place as defense in depth.
  - Cedar checks parent types *transitively*, so `File in [Directory]` (with `Directory in [Workspace]`) still accepts a root-level file under the Workspace. That schema is correctly accepted.
  - Wider schemas, such as extra resource types on an action, are accepted because the adapter never builds those pairings.

## ADR-026 — Canonical resource model; PR #1 is reconciled to it, not merged
- **Date/status:** 2026-12-03; accepted (audit finding M3-10). Supersedes the "reconcile later" note in ADR-020.
- **Decision:** The Milestone 3 model is canonical for all future Miku work:
  - `WorkspaceResource` for a root listing;
  - `DirectoryResource` for a subdirectory listing;
  - `FileResource` for file operations.

  The root is **never** `DirectoryResource(".")`, and `DirectoryResource`/`FileResource` continue to reject `"."`. PR #1 (Milestone 2.1) is neither merged nor cherry-picked into this branch.
- **Known incompatibility with PR #1:**
  - It deletes `WorkspaceResource` and authorizes the root as `DirectoryResource(path=".")`, in `domain/models.py`, `authorization/service.py` and their tests.
  - It uses ADR-017 to ADR-019.
  - It also carries unrelated Milestone 2.1 work: bearer-token grammar with the non-ASCII 401, the SDK session canary, and transitive dependency declarations.
- **How to reconcile, during the next GitHub synchronization:**
  - Port those unrelated items onto this branch.
  - Keep this branch's `resource_for()`, the resource classes, and the Cedar mapping.
  - Drop PR #1's root-as-directory change and its tests, or rewrite those tests against `WorkspaceResource`.
  - Keep ADR numbers 017 to 019 for PR #1's records.
- **Consequences:** Milestone 4 permits bind to this representation, so the reconciliation must happen before any permit format is persisted.

## ADR-027 — Miku actions are independent; schema action hierarchies are rejected
- **Date/status:** 2026-12-03; accepted for Milestone 3.2 (verification finding N-01, Low). Amends ADR-025.
- **Context:** Cedar derives `Action` entities, with their transitive `memberOf` ancestors, from the schema and adds them to every entity set built against it. A schema with `action list_files in [write_file]` passed both ADR-025 probes, because they use `action == …`, and then `permit (…, action in Action::"write_file", …)` also authorized `list_files`. ADR-025's claim that an incompatible schema cannot produce an engine therefore did not cover the action dimension.
- **Investigation:** cedarpy 4.12.2 exposes no schema inspection API (`Schema` has only `from_str`/`from_json_str`). It does document that `str(Entities)` renders entities back to Cedar JSON, and `Entities.from_json_str("[]", schema=…)` yields exactly the schema-derived Action entities with their transitive parents. That is Cedar's own parsed view, the same one `action in` evaluates against, independent of which schema syntax wrote it.
- **Decision:**
  1. **Structural check (`schema_action_hierarchy_is_flat`).** Right after the schema parses, and before any probe or policy parse, the rendered Action set must contain only `list_files`, `read_file` and `write_file`, each of type `Action` with `parents == []`. Any action group, inheritance (direct, transitive, cross-namespace), extra action, duplicate, missing `parents` field or unexpected rendering fails with `schema_action_hierarchy`. A *missing* supported action is left to the binding probe (`schema_binding_mismatch`).
  2. **Evaluation probe (`_probe_action_independence`).** Defense in depth: for every probe shape, `permit (principal, action in Action::"<other>", resource)` must give a clean Deny for each other supported action, through the real `_build` and `is_authorized`. Failure is `schema_binding_mismatch`.
- **Why so strict:** Miku authorizes three fixed tools. An action group would let one permit silently cover tools with different risk (a read permit becoming a write permit, or the reverse), and Milestone 4 permits bind to a single exact action. Extra, unused actions grant nothing today but cannot be proven harmless against future tools, so they are refused too. Schema text is not pattern-matched.
- **Consequences:** The packaged schema is unchanged and loads. Policies may still use `action in [Action::"a", Action::"b"]` (a set of exact actions); that is not a hierarchy. Adding a tool later means updating `SUPPORTED_ACTIONS` with the binding.

## ADR-028 — Unlinked policy templates are rejected
- **Date/status:** 2026-12-03; accepted for Milestone 3.2 (N-03, Informational).
- **Context:** `forbid (principal, action, resource in ?resource);` validates and loads, but an unlinked template is not a policy and enforces nothing. Miku has no template-linking API.
- **Decision:** After validation, `policies_have_templates` reads Cedar's JSON policy form (`policies_to_json_str`). A non-empty `templates` map or `templateLinks` list, or an unparseable set, fails with `policy_template_unsupported`.
- **Consequences:** A hard-deny cannot be written in a form that silently does nothing. Template linking stays out of scope; if it is ever added it needs its own design, linking API, revision coverage and tests.

## ADR-029 — Workspace and resource literals are validated at load
- **Date/status:** 2026-12-03; accepted for Milestone 3.2 (N-02, Informational).
- **Context:** `forbid (…, resource in Directory::"Test-Workspace/drafts/private")` loaded beside rules for `test-workspace` and never matched. Workspace `Identifier`s are case-exact (`[A-Za-z0-9_.:-]{1,128}`), so `Test-Workspace` is a legal, different workspace. The policy engine is not told which workspaces exist, and one bundle may serve several.
- **Decision:** `resource_literal_failure` walks Cedar's JSON policy form and collects every workspace ID named by a `Workspace::` literal, the prefix of a `Directory::`/`File::` literal, or a string compared with `==`/`!=` to a `workspaceId` attribute.
  - Each must be a valid `Identifier`, and a `Directory`/`File` literal must be `<Identifier>/<pathKey>` where the key is exactly `path_key(validate_path(key))`. Otherwise: `policy_resource_literal_invalid` (such a literal can never match a resource the adapter builds).
  - Two collected IDs equal under ASCII case folding but spelled differently: `policy_workspace_ambiguous`. This catches the reviewer's case.
  - Optional `CedarPolicyEngine(bundle, workspace_ids=…)`: every collected ID must be in that set, otherwise `policy_workspace_unknown`. An empty, non-identifier or bare-string scope is `workspace_scope_invalid`. The scope changes only which bundles load, never a decision, so it is not in the revision.
- **Consequences:** Legitimate multi-workspace bundles load. Bundles naming two workspaces that differ only in case are refused even though the grammar allows such IDs; that trade-off is deliberate. Without `workspace_ids`, a workspace misspelled consistently (and never alongside the correct spelling) still loads; callers that know their workspaces should pass the scope. Workspace IDs in other expressions (`like`, `.contains`, records) are not interpreted.

## ADR-030 — Engine state is set once; revisions are not trusted from object state
- **Date/status:** 2026-12-03; accepted for Milestone 3.2 (N-04, Informational).
- **Context:** `engine._revision = "sha256:000…"` succeeded, after which `revision` and every decision reported the forged value. Only trusted in-process code can do this.
- **Decision:** `CedarPolicyEngine` refuses ordinary reassignment and deletion of `_schema`, `_policies` and `_revision` once set (`AttributeError`). No `__slots__` or deeper immutability machinery is added, because Python cannot stop deliberate in-process code (`object.__setattr__`, `__dict__`) and pretending otherwise would be false assurance.
- **Requirement for Milestone 4:** permit validation must not treat an engine attribute as the source of truth. A permit stores the revision approved by the operator in the permit store; at execution the executor compares it with the `policy_revision` of a fresh `evaluate()` decision, and the permit record itself carries its own integrity protection (store-level, not object-level). In-process code is inside the trust boundary (THREAT_MODEL).
