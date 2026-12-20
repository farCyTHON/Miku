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
- **Amendment (2026-12-12, Milestone 3.3): actual Git state.** The wording "neither merged nor cherry-picked" above described the plan, not the history that resulted. Verified facts:
  - Local `main` contains merge commit `d691d37` ("Merge pull request #1 from Nahid8072/main"), with parents `73b87be` (Milestone 2) and `1bf4627` (Milestone 3.2).
  - The merge tree is identical to its second parent `1bf4627`, so the merge added no reconciliation of its own. PR #1 is *represented in local merge history*, but the merged branch carries this repository's Milestone 3 to 3.2 line, not PR #1's original Milestone 2.1 change set.
  - The canonical resource model is intact: `WorkspaceResource` for the root, `DirectoryResource` for subdirectories, `FileResource` for files. `DirectoryResource(".")` is rejected and is not the root representation.
  - At `d691d37` none of PR #1's three unrelated Milestone 2.1 items was present: no bearer-token grammar or non-ASCII 401 (a non-ASCII bearer token produced HTTP 500), no SDK session canary, no direct dependency declarations.
  - Milestone 3.3 ports those three items onto the canonical model, re-implemented rather than copied: ADR-032 (bearer grammar), ADR-033 (session canary), ADR-034 (direct dependencies). The merge commit alone is not evidence that any Milestone 2.1 item was integrated; their presence is established by the M3.3 code and tests.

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

## ADR-031 — Cedar bundle text is line-ending canonical before parsing and hashing
- **Date/status:** 2026-12-12; accepted for Milestone 3.3. Amends ADR-024.
- **Context:** With `core.autocrlf=true`, the checked-in fixture and schema are LF in Git and CRLF in the Windows worktree. `CedarPolicyBundle.from_files` decoded bytes exactly (CRLF kept) while `default_schema_text()` read in text mode (newlines translated), so the same policy text had two revisions and `test_bundle_files_are_bounded_and_strict` failed. Milestone 4 permits bind to a revision, so it must not depend on checkout settings.
- **Decision:** `canonical_bundle_text` replaces CRLF with LF and then any remaining bare CR with LF. Nothing else changes: spaces, tabs, comments, a byte-order mark and other Unicode separators stay exactly as written.
  - Applied to every source: `from_files` (strict UTF-8 bytes, then canonicalization), the packaged schema (read as bytes, strict UTF-8, canonicalized), `CedarPolicyBundle` construction (string fields stored canonical), `CedarPolicyEngine` (parses, validates and hashes one canonical text) and `compute_policy_revision` (idempotent).
  - The revision payload gains `"text": "miku-text-lf/1"` (`TEXT_CANONICALIZATION`), so the rule is versioned. The payload remains canonical JSON of binding version, cedarpy version, Cedar engine version, canonical schema, canonical policies and the canonicalization version.
- **Semantics:** the engine enforces the canonical text, so the revision describes exactly what is enforced. A raw CR or LF inside a Cedar string literal is rewritten too; such a literal can never equal a Miku identifier, path key or context value, because none of those can contain CR or LF.
- **Consequences:** revisions are stable across LF, CRLF, bare-CR and mixed checkouts; every other edit, including whitespace and comments, still changes the revision. Revisions computed before M3.3 differ (the payload changed); none had been persisted.

## ADR-032 — Local bearer tokens use the URL-safe Base64 grammar
- **Date/status:** 2026-12-12; accepted for Milestone 3.3 (Milestone 2.1 item, re-implemented).
- **Context:** Any string of 32+ characters with 16 distinct characters was accepted as a configured token. An incoming non-ASCII bearer value reached `hmac.compare_digest`, which raises `TypeError` for non-ASCII `str`, and the request returned HTTP 500.
- **Investigation:** Miku has no token generator. The documented and tested generation is `secrets.token_urlsafe(32)` (43 characters of `[A-Za-z0-9_-]`), and the README placeholder uses the same alphabet. The SDK passes everything after `"Bearer "` to the verifier unmodified.
- **Decision:** `miku.config.is_bearer_token_syntax` accepts only `[A-Za-z0-9_-]` with length 32 to 512 (a subset of RFC 6750 `b64token`, ASCII only).
  - Configured tokens must match it and keep the 16-distinct-character check. Errors name the rule, never the token.
  - `LocalBearerTokenVerifier` refuses a malformed configured token at construction, and rejects any candidate outside the grammar (non-ASCII, whitespace, `=`, `+`, `/`, `.`, wrong length, non-string) *before* comparison, so the SDK answers HTTP 401.
  - Well-formed candidates are compared with `hmac.compare_digest` over ASCII bytes. The grammar check reveals nothing about the secret.
- **Consequences:** tokens from `token_urlsafe` keep working. Hand-written tokens with other characters must be regenerated. Standard Base64 padding is not accepted.

## ADR-033 — One isolated SDK-private accessor, pinned by an end-to-end canary
- **Date/status:** 2026-12-12; accepted for Milestone 3.3 (Milestone 2.1 item, re-implemented).
- **Context:** MCP SDK 2.3.0's public `Context` does not expose the Streamable HTTP session ID. The gateway read `ctx.session._connection.session_id` inline. Fabricated session IDs were rejected, but nothing proved the attribute still is the server-issued session ID.
- **Decision:**
  - `miku.gateway.server.sdk_transport_session_id(ctx)` is the only place Miku reads SDK-private state. It returns `None` for any unexpected shape, which fails the call closed (`policy_error`).
  - `tests/security/test_mcp_session_canary.py` drives the real SDK over raw HTTP: it initializes a session, reads the `Mcp-Session-Id` the server issued, calls a tool, and requires that the `RequestContext.session_id` seen by the policy equals it. A tampered session ID after a real session gets HTTP 404 before dispatch. It also asserts `mcp==2.3.0` in `pyproject.toml` and as the installed version.
  - No runtime self-probe: the server starts no extra listener to test itself.
- **Consequences:** an SDK upgrade that moves, renames or changes the meaning of the attribute fails the canary explicitly (verified by simulating a missing attribute and a wrong value). Upgrading `mcp` requires re-verifying the accessor and updating the pin together.

## ADR-034 — Directly imported runtime packages are declared directly
- **Date/status:** 2026-12-12; accepted for Milestone 3.3 (Milestone 2.1 item, re-implemented).
- **Decision:** `anyio`, `starlette`, `uvicorn` and `httpx2` are imported by `src/miku` and are now direct dependencies, with lower bounds at the verified locked versions and upper bounds at the next major version (`uvicorn<1`). `mcp` and `cedarpy` stay exactly pinned. `mcp.types` ships in the `mcp` distribution, so nothing else is missing. `uv.lock` was regenerated with `uv lock`; no resolved version changed.
- **Enforcement:** `tests/security/test_runtime_dependencies.py` maps every third-party import in `src/miku` to its distribution, fails if it is not a direct dependency, and checks that the lockfile metadata agrees.

## ADR-035 — A policy Allow is not execution authority for writes (Milestone 4 requirement)
- **Date/status:** 2026-12-12; recorded in Milestone 3.3, to be implemented in Milestone 4. Nothing is implemented here.
- **Context:** `ToolExecutor` authorizes, reauthorizes before I/O and then executes. With a permitting test composition (fixture policy or `CedarPolicyEngine`), a policy Allow alone performs `write_file`. Production is safe only because it composes `DenyAllPolicyEngine`.
- **Requirement:** before any composition other than deny-all ships, `write_file` must require both a fresh policy Allow *and* the atomic consumption of a valid one-time permit bound to the exact canonical request, identities, workspace, tool fingerprint and approved policy revision (`EXECUTION_PERMITS.md`). The approved revision comes from the permit store, not engine object state (ADR-030). Wiring Cedar into the existing executor without that gate is forbidden.

## ADR-036 — Approved Milestone 4 decisions
- **Date/status:** 2026-12-12; accepted. The user approved the defaults of `docs/MILESTONE_4_SPEC.md` with refinements. Section 0 of the specification holds the binding text.
- **Decisions:** only `write_file` needs approval (D-1); redemption repeats the identical call (D-2); approval TTL 240 s and permit TTL 120 s, fixed constants (D-3); restart cancels pending approvals and revokes issued permits (D-4); operator credentials by manual secure paste, no credential file (D-5); pending content under DPAPI user scope if feasible, else an owner-only ACL with the limitation documented (D-6); unkeyed append-only hash chain, startup refused on verification failure (D-7); no two-person approval for the demo (D-8); audit kept indefinitely, pending content deleted at terminal states, `VACUUM INTO` backups by the operator (D-9); identity re-verification of `COMMITTED` attempts after an unclean shutdown, with an alert (D-10); separate loopback control listener (D-11).
- **Refinements:** a store that fails chain or integrity verification is never written to; it is preserved, listeners stay offline and the incident goes only to diagnostics. A duplicate call while pending or redeeming creates no competing approval or attempt. A completed or consumed permit never authorizes another operation, and an identical repeat needs a new approval and permit (spec 7.6, I15, I16).
- **Consequences:** `docs/EXECUTION_PERMITS.md` was rewritten around the separate approval and permit machines. Production remains `DenyAllPolicyEngine`.

## ADR-037 — `miku-json/1` and one domain-separated hashing module
- **Date/status:** 2026-12-12; accepted and implemented in M4.0 (`src/miku/domain/canonical.py`).
- **Decision:** a strict RFC 8785 subset. `canonical_mj1` validates every value first (exact built-in types only, so no `bool` as an integer, no enums or other subclasses, no floats, integers `0..2^53-1`, keys `^[a-z][a-z0-9_]{0,63}$`, no lone surrogates, depth at most 32, `null` only with `allow_null=True`), then encodes with `json.dumps(sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)`. Golden vectors written by hand from the rules pin that encoder byte for byte (controls, `"`/`\`/`/`, U+007F, U+2028/2029, non-BMP, composed vs. decomposed, BOM character). `parse_mj1` rejects a BOM, malformed UTF-8/JSON, duplicate keys, floats/exponents/NaN, and any input whose canonical re-serialization differs (whitespace, key order, `-0`, alternative escapes).
- **Hashing:** `tagged_sha256(tag, data) = SHA-256(tag || 0x00 || data)` over a closed tag set, plus one named helper per use: content, intent, binding, tool fingerprint (the only `null`-permitting schema), tool set, workspace instance, audit event (`raw(prev_hash) || MJ1(event)`), audit genesis (store ID) and permit secret (`secret || raw(binding_digest)`, exactly 32-byte secret). Errors carry closed codes and never echo input or secrets.
- **Consequences:** no other module may hash security-relevant documents itself. The operator-credential tag is added to the same closed set in M4.3.

## ADR-038 — Permit domain model, state machines and duplicate admission
- **Date/status:** 2026-12-12; accepted and implemented in M4.0 (`src/miku/domain/permits.py`). No storage or execution wiring.
- **Intents:** frozen, strict, extra-forbid models `WriteFileIntent`, `ReadFileIntent` and `ListFilesIntent`, discriminated by `tool`. Every field is required; `action` must equal `tool`; resource kinds are fixed per tool (root listing: `workspace` with path `.`; subdirectory listing: `directory`; file tools: `file`); `path` must be the canonical validated spelling and `path_key` must be derived from it. `build_intent` takes only a validated `ToolRequest` (trusted gateway context) and `BootState`. It rejects gateway or workspace mismatch, non-canonical paths and oversized content, and digests the bytes from `encode_write_content` (strict UTF-8, which M4.4 must also use for the actual write). `BootState` refuses a tool-set fingerprint not derived from its tool fingerprints.
- **Bindings:** `PermitBinding` (`miku-binding/1`) exists only for approval-required intents. It requires a lifetime of exactly 120 s, lowercase UUIDv4 identifiers, and four distinct IDs.
- **States:** separate `ApprovalState`, `PermitState` and `AttemptPhase` tables (read-only mappings) matching spec 7.4. Checks require exact enum types, because StrEnum members of different machines compare equal (`"EXPIRED"`). `check_permit_revocation` allows `REDEEMING -> REVOKED` only while the attempt is `RESERVED` (otherwise `revoke_too_late`). `check_attempt_outcome` lets `RESERVED` end only as `FAILED`.
- **Duplicates:** `admission_for(pending_approval, active_permit)` returns the existing approval, redeems an `ISSUED` permit, reports `operation_in_progress` for `REDEEMING`, or requires a new approval when nothing is active. Terminal permits are never active; pending-plus-active is an invariant violation.
- **Deferred:** `FailureCode` gains the new public codes in M4.4 together with the code that raises them; M4.0 uses its own closed `PermitDomainFailure`.

## ADR-039 — Production source must not bypass security-domain validators (M4.0.1)
- **Date/status:** 2026-12-12; accepted and implemented in M4.0.1 after the independent M4.0 audit.
- **Context:** Pydantic frozen models prevent assignment, but the supported `model_copy(update=...)` and `model_construct()` APIs can produce replacement instances without running model validators. The audit demonstrated inconsistent intent resource/path-key, `BootState` tool-set, and `PermitBinding` expiry instances. This requires in-process access and is not remotely exploitable, but future storage or service code must not introduce such copies accidentally.
- **Decision:** production source under `src/` must not use `model_construct()` or `model_copy(update=...)`. A changed security-domain value must be built and validated as a replacement model instance. A zero-argument or `deep` copy that does not replace fields is not prohibited. Deliberate adversarial uses remain allowed in `tests/` because they document and probe Pydantic behavior. The rule is recorded as security invariant 11 in `AGENTS.md`; it does not weaken the existing strict/frozen model configuration.
- **Enforcement:** `tests/unit/test_security_model_copy_guard.py` parses every production Python file with `ast` and fails on prohibited attribute calls. This is a regression guard for accidental production use, not a claim that reflection can stop deliberately malicious in-process code.
- **Consequences:** no production helper or abstraction is introduced because current production source has no use case. Existing negative tests remain test-only. The audit's hardening of `tagged_sha256` is covered by requiring an exact runtime `str` type before closed-set membership so wrong or unhashable runtime types raise the sanitized `CanonicalError("digest_invalid")` rather than a native `TypeError`.
- **Amendment (2026-12-12, M4.0.2): conservative syntactic reference enforcement.** The guard no longer inspects only direct call keywords. Every AST attribute reference to `model_construct` is prohibited. Every AST attribute reference to `model_copy` is prohibited except when that exact attribute is the function object of a direct safe-copy call in one of three forms: `obj.model_copy()`, `obj.model_copy(deep=True)`, or `obj.model_copy(deep=False)`.
  - Aliases, `functools.partial`, dynamic `**kwargs`, and method references passed as values are prohibited because they carry the unvalidated update or construction capability away from the syntactically visible call site; a later indirect call cannot be distinguished safely by this lightweight guard.
  - Safe direct copies remain permitted because they do not replace fields. Copying an already validated immutable object without `update` cannot introduce a new validator-inconsistent field value.
  - The guard remains a conservative syntactic regression control, not a complete Python sandbox. Deliberate reflection, dynamically constructed attribute access, or other in-process evasion may bypass static inspection. Trusted in-process code remains inside Miku's trust boundary; the guard catches accidental production use and common indirect forms, not malicious code execution.


## ADR-040: M4.1 durable store implementation clarifications

Status: accepted (M4.1 implementation)

Implementation discoveries that clarify, without changing, the approved M4 design:

1. **Approval `decided_at` invariant.** The schema invariant is
   `(state IN ('APPROVED','REJECTED')) = (decided_at IS NOT NULL)`: operator decisions
   carry `decided_at`; `EXPIRED`/`CANCELLED` are system transitions and never do.
2. **Refusal audits commit independently.** `permit_unavailable` and `revoke_too_late`
   are not rolled back when the refused operation fails: no state transition was
   attempted, so the refusal event is itself the committed, auditable outcome. The
   atomicity rule (state transition and its audit commit or roll back together) is
   unaffected: it governs actual transitions, not refusals.
3. **Truncated-chain detection.** A truncated tail still verifies as a valid prefix;
   detection comes from comparing the verified head hash with the last recorded head
   (startup compares the chain head against state the chain itself must cover).
   Startup verification therefore reports the head hash to the caller.
4. **Migration hashing.** Script SHA-256 is computed over LF-normalized bytes so CRLF
   checkouts cannot cause false schema-mismatch refusals; content changes still fail.
5. **Enum payload verification.** MJ1 stores closed enums as plain strings, so chain
   verification validates payloads by value and then requires exact canonical
   round-trip bytes; any type drift fails closed as `payload_invalid`.
6. **DPAPI pending-content protection** uses the Windows DPAPI user-scope helper in
   `miku.storage.protection` with per-store entropy; wrong entropy fails closed. The
   owner-only ACL is verified fail-closed at startup in addition (defense in depth).
7. **Single-instance locking** uses a named mutex derived from the state directory
   path; `open_store` on a held store fails `store_locked` deterministically.

## ADR-041: Foreign-key embedding in MJ1 and the workspace-instance identity schema (M4.2)

Status: accepted (M4.2 implementation)

M4.2 implementation uncovered one genuine specification contradiction and one
underspecified schema. Both are resolved here without weakening any approved invariant.

1. **Contradiction: MJ1 key grammar vs. advertised/enforced contract content.**
   Section 11 of `MILESTONE_4_SPEC.md` requires each tool-contract document to embed
   the complete advertised MCP Tool serialization and the Pydantic argument-model
   JSON schema. Those structures contain camelCase keys (`additionalProperties`,
   `inputSchema`, `title`, `$defs`-style fragments) that the approved MJ1 key grammar
   (`^[a-z][a-z0-9_]{0,63}$`, ADR-037) rejects, so the contract document literally
   cannot be MJ1-serialized as written. Alternatives considered: (a) relaxing the MJ1
   key grammar — rejected, it would weaken canonicalization for intents, bindings and
   permits; (b) dropping or hashing the foreign subtrees opaquely — rejected, the spec
   requires the content present in the document so any field mutation moves the
   fingerprint. **Resolution:** foreign subtrees (the `advertised` dump and the
   argument-model JSON schema) are embedded under a deterministic, injective key
   encoding: each foreign key is prefixed `k`, lowercase letters and digits pass
   through unchanged, `_` is doubled (`__`), and each uppercase ASCII letter becomes
   `_` plus its lowercase form; keys containing any other character fail closed at
   startup rather than being silently canonicalized. Values are recursively
   constrained to MJ1-legal scalars, arrays and objects; any float,
   non-finite number, or non-MJ1 scalar fails closed at startup. The encoding is
   injective (proven by a round-trip property test over realistic foreign keys),
   deterministic across restarts and machines, and reversible, so reviewers can
   audit exactly which advertised field changed. MJ1 itself is unchanged; the embedding lives entirely inside
   `integrity/fingerprints.py` and is applied only to the two foreign subtrees, never
   to Miku-native documents. If a future MCP/Pydantic schema value cannot embed
   (e.g. a float), startup fails closed rather than canonicalizing silently.
2. **Workspace-instance identity document schema.** The spec binds workspace ID,
   canonical root path and root-handle identity but does not fix the field layout.
   The closed, versioned schema is:
   `{"v": "miku-workspace-instance/1", "workspace_id": <id>, "root_path": <canonical>,
   "root_identity": {"volume_serial": <int>, "index_high": <int>, "index_low": <int>}}`, fingerprinted with `H("miku-workspace-instance/1",
   MJ1(doc))`. The canonical root path is the absolute, separator-normalized,
   case-folded (Windows) long-path form produced by the existing workspace path
   canonicalization; no timestamps, random values or directory-content data are
   included. The digest therefore changes exactly when the trusted workspace ID, the
   canonical path, or the underlying NTFS root-directory identity changes — which is
   what makes recreated (new file index, same path) and moved (same file index, new
   path) workspaces distinguishable as `identity_mismatch` vs `path_mismatch` before
   the registry comparison.


## ADR-042: M4.3 operator credentials, sessions and content protection

**Decision.** Operator credentials use the ``op1_`` grammar (``op1_`` + 43 URL-safe
characters from ``secrets.token_urlsafe(32)``, 256 bits) and are stored only as
``H("miku-operator-credential/1", credential)``; session tokens are 256-bit random
values stored only as ``H("miku-operator-session/1", token)``. Both tags are
domain-separated additions to the closed digest-tag set. The credential is printed
exactly once by ``miku-operator add``; no plaintext handoff file exists and
provisioning holds the state-directory single-instance lock, so the gateway must
be stopped. Provisioning writes no audit event because it happens outside any boot;
disable is a local CLI operation for the same reason. Sessions bind to ``boot_id``;
idle expiry is 15 minutes, absolute lifetime 8 hours, login failures are limited
to 5 per rolling minute per listener. Pending content is DPAPI-protected
(user-scope, ``CRYPTPROTECT_UI_FORBIDDEN``) with per-row entropy derived from the
approval id, so a blob copied to another row cannot be unprotected; the approval
TTL is 240 seconds per the approved decision table, overriding the spec's 300 s
default while remaining inside the approved range and below the MCP idle timeout.
Expired-session revocation commits in its own transaction before the
authentication failure surfaces: expiry is legitimate state, not part of the
denied operation.

## ADR-043: Rejection echo interpretation

**Decision.** The specification is internally inconsistent: the general echo-binding
rule and the A3 transition description require both digests, while the endpoint
table lists only ``intent_hash`` plus ``reason_code``. M4.3 implements the stricter
reading: rejection requires both ``intent_hash`` and ``content_sha256`` echoes plus
a closed ``reason_code`` from ``RejectReason`` (``content_unsafe``, ``path_unsafe``,
``intent_suspicious``, ``no_longer_needed``, ``other``). A wrong echo returns 409
without mutation exactly as approval does. Rationale: an operator who cannot echo
both digests has not demonstrably reviewed the exact bytes under decision, and the
cost of strictness is one extra field.

## ADR-044: Control-plane audit additions

**Decision.** The closed audit vocabulary gained exactly two event types through
migration ``0002_control_read_events.sql`` (a verbatim rebuild of the
append-only table on a foreign-key-disabled migration connection, validated by
``foreign_key_check`` before commit — see ADR-045; no event is mutated,
re-sequenced or dropped, so the hash chain is preserved): ``control_read`` — successful-read summaries carrying only a closed
``ControlResource`` and a result count, because the spec requires every control
endpoint to be audited and the original catalog had no typed read event — and
``audit_verify_failed``, completing the verify pair. Echo-mismatch decision
attempts are audited as ``operator_access_denied`` with capability
``decide_approval``: the operator's decision was refused because the echoes did
not prove review. Login-failure auditing commits even when the login itself is
denied, consistent with spec 12.5.

## ADR-045: Audit-remediation corrections (M4.3, pre-sign-off)

**Context.** The independent M4.3 security audit returned FAIL with one High and
three lower-severity findings. This ADR records the four corrections and their
rationale; no scope was added.

**F1 — pending-content lifecycle.** ``approve_approval`` deleted review content
during A2, before inserting the permit, exploiting the deletion trigger's
evaluation instant: at commit a live ``ISSUED`` permit existed whose content was
gone — exactly the state spec 8.3 exists to prevent, since content must remain
available for forensic comparison while a permit is live. The deletion is removed
from A2 entirely. Content is now deleted only at permit-terminal transitions —
``expire_permit``, ``revoke_permit``, the lazy/sweep expiry loops and the restart
revocation sweep — after the permit state update inside the same transaction, so
the ``pending_content_delete_guard`` trigger (unchanged, unweakened) observes the
terminal state. A3/A4/A5 deletion behavior is unchanged: a pending approval never
has a permit, so decision-time deletion there always satisfied the guard.

**F2 — migration 0002 foreign-key safety.** ``PRAGMA defer_foreign_keys`` inside
the transaction does not defer the implicit-delete enforcement of ``DROP TABLE``;
the rebuild therefore failed on any store containing ``permit_transitions`` rows.
The runner now carries explicit closed metadata — ``MigrationSpec(version, name,
fk_disabled_rebuild)`` — and for rebuild migrations disables foreign-key
enforcement on the migration connection *before* ``BEGIN IMMEDIATE`` (the pragma
is a no-op inside a transaction), verifies ``PRAGMA foreign_key_check`` inside the
transaction before commit, rolls back atomically on any failure, and restores
enforcement afterwards. Migration 0002's SQL dropped the ineffective pragma and
corrected its comment; immutability is not violated because the script has only
ever been applied to ephemeral test databases — the milestone is uncommitted and
no persistent store exists. ``StoreError`` gained a closed internal detail enum
(``migration_checksum_mismatch``, ``migration_execution_failed``,
``migration_fk_violation``, schema-object variants) for diagnostics only; clients
still receive only the closed public codes.

**F3 — admission-time lazy expiry.** Overdue rows still holding
``PENDING_APPROVAL`` counted toward the pending caps, permanently wedging a full
session. ``create_approval`` now expires every overdue pending approval inside the
admission write transaction — audited ``approval_expired`` events and guard-
compliant content deletion included — before computing counts. The sweep is
global rather than session-scoped because the global cap would otherwise remain
saturable by other sessions' stale rows; this is a strict superset of the
required behavior, never weaker.

**F4 — streaming body cap.** ``_json_body`` previously enforced 64 KiB only after
``await request.body()`` had buffered the entire body. It now consumes the ASGI
stream incrementally and aborts with closed 413 the moment accumulated bytes
cross the cap; the content-length pre-check is retained. A chunked oversize
request provably stops being consumed mid-stream (ASGI-instrumented test).

**Consequences.** No endpoint, role, or event-vocabulary changes. All transitions
remain single-transaction with audit. Production composition is untouched.


## ADR-046: M4.4 permit-gate execution architecture

**Context.** M4.4 wires the execution authorization boundary: the point at
which a human-approved write may actually reach the filesystem. The approved
specification (spec 9.1 option C) fixes the shape — reservation before any
I/O, a durable commit gate immediately before the rename — and this ADR
records the implementation-level decisions that the spec leaves open.

**The executor depends on a protocol, not storage.** ``ToolExecutor`` gains the
keyword-only ``permits: PermitGate | None = None``. ``None`` denies every write
with ``permit_unavailable`` after Cedar #1 — structurally, for every
composition including tests, so "Cedar Allow alone writes" no longer exists
anywhere (I2). ``PermitService`` is the only implementation; there is no
auto-approving class under ``src/`` and production injects nothing.

**Three Cedar evaluations, one revision.** Evaluation happens at the initial
request, again on the redemption call, and in the pre-I/O ``authorize()``
callback. The revision binding is composition-fixed: verified boot state now
carries the revision of the policy engine the composition actually runs (see
ADR-048), the intent binds it, the permit row repeats it, and the redemption
path re-verifies it before any store mutation. A live evaluation disagreeing
with the boot revision is a composition-level anomaly and maps to the closed
``policy_error`` — consistent with the pre-existing pre-I/O drift check —
rather than ``permit_unavailable``, because the failure is in the policy
plane, not the permit plane. Within one consistent composition a mid-flight
revision change can therefore never reach the filesystem.

**The secret is popped before the reservation transaction and never restored.**
Spec 5.3 makes the pop-then-reserve order mandatory: if reservation fails for
any reason — including an injected audit failure that rolls the whole
transaction back — the permit is dead even though its durable state still
reads ``ISSUED``. This is deliberate: the alternative (restore on failure)
reintroduces replay windows and retry ambiguity. The cost — a permit burned
without any filesystem effect, requiring re-approval — is the documented and
accepted at-most-once semantics of spec 9.4.

**Timeout honesty.** Writes are never abandoned at the dispatcher while their
outcome may still commit: the worker is allowed to finish and the client is
answered only with the truthful outcome — which is ``execution_outcome_unknown``
exactly when the outcome cannot be proven. Executor-raised ``execution_timeout``
can only originate before the rename (no deadline check exists after it), so
it always denotes a write that never committed and maps honestly. The
commit-gate deadline refusal happens before its transaction begins, so a
post-deadline rename is impossible by construction. The documented residual —
a native syscall already in progress, e.g. the rename itself stalling — is
unchanged and belongs to M4.5 reconciliation.

## ADR-047: M4.3 latent secret-minting defect, found and fixed in M4.4

**Context.** While bringing up the first end-to-end redemption, the M4.4
implementation surfaced a latent defect in the M4.3 issuance path — one that
M4.3's scope could not have caught because redemption did not yet exist.

**Defect.** ``ApprovalService.approve`` generated a secret locally, computed
the durable ``secret_hash`` from it, and committed the transaction — and then
``SecretRegistry.issue`` generated a *second, different* secret and registered
that. The registry bytes and the hashed bytes were never the same value, so
every permit ever issued under that code was unredeemable: the redemption-time
recomputation could never match. The defect was invisible in M4.3 because no
redemption path existed to compare them; it is exactly the class of defect the
M4.4 adversarial program exists to catch, and it was caught by the first
real-flow smoke probe before any adversarial test ran.

**Correction.** Exactly one secret exists per permit: minted once in
``approve`` (a CSPRNG either way), hashed once into the durable row, and the
*same bytes* handed to the registry, which now takes custody rather than
minting. ``SecretRegistry.issue`` validates length/format and refuses
duplicates; it no longer generates anything. The plaintext never leaves the
issuance frame except into its one domain-separated hash, and the redemption
path deletes its local copy in a ``finally`` whether verification succeeds or
not.

**Regression evidence.** ``test_regression_registry_secret_matches_durable_hash``
recomputes the durable hash from the live registry bytes and fails under the
old two-secret behavior every time; the CANARY adversarial tests additionally
scan durable rows, audit payloads and database files for secret material.

## ADR-048: Composition-fixed policy revision binding

**Context.** M4.2/M4.3 boot state hardcoded the deny-all revision because
production — the only composition then existing — is deny-all. M4.4 test
compositions run real permitting Cedar engines, whose revisions are content
digests of their bundles; the boot hardcode made every such composition
internally inconsistent.

**Decision.** ``verify_startup_integrity`` accepts a keyword-only
``policy_revision`` defaulting to the deny-all revision. The composition binds
the revision of the policy engine it actually fixes at startup, exactly as
production binds deny-all. The default is never silently used by a permitting
composition: every permit-enabled test composition passes its engine's real
revision explicitly (``tests/permit_support.py`` and the ``gateway_case``
fixture do this), and the fixture policy's constant revision is bound the same
way.

**Why not bind permits to evaluation-time revisions instead.** The approved
M4.0 intent schema already carries ``policy_revision`` from trusted boot state;
introducing a second, evaluation-sourced revision would create two sources of
truth for one field. The composition-fixed model is the spec's intent: one
composition, one policy engine, one revision, verified at startup and enforced
at all three evaluation points. A revision change is a composition change —
a new boot — and permits are boot-bound, so cross-revision redemption is
impossible even before the revision check itself runs.

**Tests.** REV group: a flipped evaluation revision mid-flight produces
``policy_error`` and a FAILED permit with no filesystem effect; a mismatched
revision at gate entry fails closed before any store work; restart sweep
revocation covers the cross-boot case.

## ADR-049: Spec 13.4 `FailureCode` deviation — four literals intentionally omitted (M4.4)

**Status.** Documented M4.4 specification deviation, retained intentionally.
Raised as condition (2) of the M4.4 independent audit.

**Context.** Spec 13.4 lists twelve codes to add to `FailureCode` in M4.4. The
implementation (`src/miku/workspace/errors.py`) adds eight of them —
`approval_required`, `approval_queue_full`, `permit_unavailable`,
`operation_in_progress`, `revoke_too_late`, `store_unavailable`,
`audit_unavailable`, `execution_outcome_unknown` — and omits four:
`permit_mismatch`, `revision_mismatch`, `tool_fingerprint_mismatch` and
`workspace_instance_mismatch`. The same section imposes two further rules that
constrain the list: public MCP responses must not distinguish "no permit" from
"wrong secret" from "expired" beyond `permit_unavailable`, and codes are added
"together with the executor wiring that can raise them, so the gateway never
exposes an unused code". The four literals cannot satisfy both rules in the
current design: each is either a forbidden public distinction or unreachable
from the executor.

**Two separate layers.** Internal classification and public response codes
are separate concerns. Internally, the permit gate raises
`PermitGateError(PermitFailure)` (`src/miku/authorization/permits.py`), whose
closed enum includes the internal value `PermitFailure.REVISION_MISMATCH`
(string `"revision_mismatch"`). The executor converts every `PermitFailure`
to a public `FailureCode` only through `_PERMIT_FAILURE_MAP`
(`src/miku/authorization/service.py`); the gateway (`GatewayDispatcher.execute`
in `src/miku/gateway/server.py`) returns `WorkspaceError.code` verbatim, plus
the approval UUID for `approval_required` only. No other path turns an
internal permit reason into a response.

**Actual behavior for each omitted literal.**

- **`permit_mismatch` — collapsed into `permit_unavailable`.** In
  `PermitService._redeem`, these cases all raise
  `PermitFailure.PERMIT_UNAVAILABLE`, which maps to public
  `permit_unavailable`: a missing registry entry, monotonic expiry, a
  missing or non-`ISSUED` row, binding-digest mismatch, secret-hash mismatch,
  intent-hash mismatch, and row revision/boot mismatch. A refused conditional
  update in `repositories.reserve_permit` (`StoreFailure.PERMIT_UNAVAILABLE`)
  maps to the same code. A distinct "mismatch" code would tell the caller
  that a permit exists but differs — exactly the distinction spec 13.4
  forbids. On the normal path it would also be unreachable: a changed request
  produces a different `intent_hash`, so `decide_admission` never finds the
  original permit and the caller gets a new `approval_required`, not a
  mismatch (BIND group). Every one of these refusals is durably audited
  with its exact closed reason (see "Refusal auditing" below); only the
  public code is collapsed.
- **`revision_mismatch` — internal only; public `policy_error`.**
  `lookup_and_reserve` raises `PermitFailure.REVISION_MISMATCH` when the
  Cedar #1 revision differs from the boot-fixed revision, and
  `_PERMIT_FAILURE_MAP` maps it to `policy_error`. The pre-existing pre-I/O
  `authorize()` callback in `ToolExecutor.execute` also raises `policy_error`
  when Cedar #2 disagrees with Cedar #1. A revision mismatch found inside
  `_redeem` (stored row revision ≠ evaluated revision) is a permit-binding
  failure and returns `permit_unavailable`. On the control plane, A2 cancels a
  stale approval with `CancelReason.POLICY_REVISION_CHANGED`. That is an
  operator-facing approval outcome, not an MCP code. Rationale: within one
  composition the revision is fixed at boot (ADR-048), so a live disagreement
  means the policy plane is inconsistent, which is what `policy_error`
  already means. A separate public code would reveal policy-revision churn
  without letting the caller do anything different.
- **`tool_fingerprint_mismatch` — no executor wiring; startup/A2 only.** Per
  spec 11.3, the executor never compares a live fingerprint. It reads the
  boot-verified fingerprints from `BootState`, and `build_intent` places them
  in the intent. A fingerprint change therefore cannot reach the executor as
  a comparison failure. At startup, `verify_startup_integrity`
  (`src/miku/integrity/boot.py`) audits the mismatch
  (`audit_tool_fingerprint_mismatch`) and raises
  `IntegrityError(StoreFailure.TOOL_CONTRACT_MISMATCH)`, and no listener
  starts, so no MCP response exists. At A2, `_pending_or_fail` cancels the
  approval with `CancelReason.TOOL_FINGERPRINT_CHANGED`. A permit from another
  boot's fingerprints cannot match the intent hash. Since the refusal-audit
  remediation, `_redeem` also checks the permit row's stored
  `tool_fingerprint`/`tool_set_fingerprint` columns against the
  boot-derived intent as defense in depth against a tampered row. A
  disagreement there is a permit-binding refusal: public
  `permit_unavailable`, audit reason `fingerprint_mismatch`, not a new public
  code. The public literal would still never be raised, and spec 13.4
  forbids adding it unused.
- **`workspace_instance_mismatch` — no executor wiring; startup/A2 only;
  existing codes cover per-call cases.** At startup, a registry mismatch is
  audited (`audit_workspace_mismatch`) and raises
  `IntegrityError(StoreFailure.WORKSPACE_MISMATCH)`; serving never begins. At
  A2, a stale instance cancels with `CancelReason.WORKSPACE_INSTANCE_CHANGED`.
  The instance id comes from `BootState` into the intent. During a call, the
  pre-existing checks still apply and still return their existing codes: a
  request workspace id that differs from the executor's workspace returns
  `workspace_mismatch`; a pinned-root identity change found by
  `RestrictedWorkspace._execute` returns `unsafe_entry`. A tampered permit
  row whose stored `workspace_instance_id` disagrees with the boot-derived
  intent is refused in `_redeem` with public `permit_unavailable` and audit
  reason `workspace_instance_mismatch`. The public literal would be
  unreachable.

**Decision.** Keep the eight implemented codes; do not add the four omitted
literals. No public code distinguishes permit-redemption causes, and no unused
runtime code is added only to match the specification table. Revisit this if
a future milestone adds executor wiring that can raise one of these as an
honest, non-leaking public outcome.

**Refusal auditing (gap found after the independent audit; remediated in
M4.4).** As first written, the verification failures in
`PermitService._redeem` raised before any store write and recorded nothing.
The only audited refusal was the P1 conditional-update miss, always with
reason `no_active_permit`. The `PermitUnavailableReason` values were otherwise
unused, and the `_PERMIT_FAILURE_MAP` docstring claimed more than the code
did. The final implementation:

- *Every refusal after the registry pop is audited before the denial.*
  `PermitService._refuse` calls `repositories.refuse_redemption`: one
  `BEGIN IMMEDIATE` transaction appending a `permit_unavailable` event
  (actor `executor`, `permit_id`, redeeming `request_id`, payload = closed
  reason only). Then it raises `PermitFailure.PERMIT_UNAVAILABLE`, public
  `permit_unavailable`, unchanged.
- *Reasons are the verified cause, checked in this order:* registry entry
  absent → `secret_unavailable`; monotonic expiry → `expired`; row absent
  or not `ISSUED` → `no_active_permit`; `boot_id` → `boot_mismatch`;
  `binding_digest` → `binding_mismatch`; recomputed secret hash →
  `secret_mismatch`; `intent_hash` → `intent_mismatch`; `policy_revision` →
  `revision_mismatch`; `tool_fingerprint`/`tool_set_fingerprint` →
  `fingerprint_mismatch`; `workspace_instance_id` →
  `workspace_instance_mismatch`. Three values were added to the closed enum
  because they are real, distinct categories: `secret_unavailable` (a missing
  memory entry is not a verified wrong secret: replay, restart survivor and
  forged row are indistinguishable), `binding_mismatch` (spec 6.5 binding
  document, distinct from the 6.4 intent) and `workspace_instance_mismatch`.
- *P1 misses are classified inside the P1 transaction.*
  `reserve_permit` re-reads the row under the same write lock and reports
  the predicate the update refused on (`no_active_permit`, `boot_mismatch`,
  `expired`, `secret_mismatch`, `intent_mismatch`). If every predicate
  matches on re-read, it records the generic `no_active_permit`; nothing more
  specific is provable. The former `unavailable_reason` parameter, which
  only ever took its default, is removed.
- *Expiry is a real P2, never a contradiction.* The refusal transaction
  first runs the shared `_expire_permit_tx`. If the permit is `ISSUED` and its
  wall-clock deadline has passed, this records `ISSUED → EXPIRED`,
  `permit_expired`, the transition row and the terminal content deletion in
  the same commit as the refusal. If only the monotonic registry deadline has
  passed, P2's precondition is false. The permit then stays `ISSUED` with its
  secret burned, and a later sweep or admission check expires it. The same
  helper now backs `expire_permit` and admission-time lazy expiry, with
  equivalent statements (same writes, events and transition row).
- *Audit failure is fail-closed.* If the refusal transaction cannot commit,
  everything in it, including any P2 it began, rolls back. The request is
  denied with `audit_unavailable` (spec 12.5), or `store_unavailable` for
  other store failures. The popped secret stays consumed; nothing ever puts
  an entry back into the registry.
- *Admission-stage store failures are closed too.* `decide_admission` and
  approval creation previously let a `StoreError` escape `lookup_and_reserve`
  unmapped. The gateway then reported `filesystem_unavailable`, and direct
  executor callers saw a raw store error. They now map to `audit_unavailable`
  or `store_unavailable` through the same `_gate_store_error` helper.
- *No new pre-pop failure point.* `_redeem` prepares path parts, attempt id
  and staging name before the pop, so no unaudited failure can occur between
  consuming the secret and the reservation.

The two pre-admission refusals that this remediation initially left
unaudited are now covered by ADR-051. They are the gate-entry revision check
(`policy_revision_mismatch`) and `build_intent` failures
(`request_rejected(stage=intent)`).

Tests: `tests/security/test_permit_refusal_audit.py` (21 tests: one per
reason, both P1-miss classifications, audit-failure injection with and
without a P2, repeated and concurrent refusals, approval-flow and honest
redemption controls). A source mutation that removes the refusal audit fails
17 of them; one that collapses every reason to `no_active_permit` fails 15.
`tests/storage/test_transitions.py::test_reserve_expired_permit_refused` now
asserts the P2 result (`EXPIRED`, `permit_expired` then `permit_unavailable`,
one transition row) instead of the former unchanged `ISSUED`.

## ADR-050: Accepted residual — asynchronous-exception window after a successful rename (M4.4)

**Status.** Accepted residual risk; not a proven impossibility. Raised as
Finding 3 (Low) of the M4.4 independent audit. No filesystem code changed.

**Scope.** In `RestrictedWorkspace._write_file`
(`src/miku/workspace/sandbox.py`), the call to `_windows.rename_created` is
inside the `try` block whose `except BaseException` handler calls
`discard_created(created)`. After `NtSetInformationFile` returns
`STATUS_SUCCESS`, the rename is done and `created` refers to the committed
target. A few bytecode instructions still run before the `try` block exits:
the `status != 0` comparison, the return from `rename_created`, and the jump
past the handler. If an asynchronous exception arrives in exactly that window,
the handler runs `discard_created`. That sets `FileDispositionInfo`
delete-on-close on the **committed target**. The target is removed when the
handle closes, and for a replacing write the previous content is already gone.
A `BaseException` is not caught by the executor's `except Exception` paths, so
no finalization runs: the attempt stays `REDEEMING/COMMIT_ISSUED`, and neither
name carries the recorded identity. That is the spec 9.3 / P8 `INDETERMINATE`
class, which M4.5 reconciliation handles. It is never retried automatically.

**Why it is considered low risk under the current threat model.**
- The only sources of such an exception are asynchronous: signal-driven
  `KeyboardInterrupt`, or `PyThreadState_SetAsyncExc` from trusted in-process
  code. CPython runs signal handlers only in the main thread, and gateway
  writes run on an anyio worker thread, so `KeyboardInterrupt` cannot be
  delivered there. Injection by in-process code is already inside the trust
  boundary (AGENTS.md invariant 11).
- The window is a fixed handful of bytecodes. Neither the MCP client nor the
  model can influence it.
- Ordinary exceptions cannot arise there: after the status check,
  `rename_created` performs no further fallible Python operations.
- The structure predates M4.4. M4.4 adds the commit gate *before* this window
  and post-rename verification *after* it; it does not widen the window.

**Not claimed.** Not that the window is unreachable. A main-thread caller
(for example a direct, non-gateway use of the executor) can receive
`KeyboardInterrupt` there, and a process kill at any point is already covered
by spec 9.3. A minimal future fix keeps the native rename's success outside
the discard scope (for example, a "renamed" flag set right after the status
check and tested in the handler). That fix changes tripwire-protected
filesystem code and needs its own reviewed change.

## ADR-051: Executor-path audit events — receipt, rejection, policy decisions, revision mismatch (M4.4)

**Status.** Implemented and tested in M4.4, before checkpointing. Closes the
two coverage gaps ADR-049 left open.

**Context.** Spec 12.2 lists `request_received`, `request_rejected`,
`policy_decided` (effect, reason, revision, phase `initial|redeem|pre_io`) and
`policy_revision_mismatch`. Spec 12.8 requires every 12.2 event on the paths
that exist. Spec 13.3 places the executor events in permit-capable
compositions. None of the four had a payload model, so none could be appended.

**Payload models** (`src/miku/audit/chain.py`, frozen `StrictModel`s, closed
enums, registered in `PAYLOAD_MODELS`):

- `RequestReceivedPayload`: `tool` (`list_files|read_file|write_file`),
  `gateway_id`, `agent_id`, `session_id`, `workspace_id` (validated
  `Identifier`s from the gateway-built trusted context).
- `RequestRejectedPayload`: `stage` (`RequestRejectStage`: `request`,
  `validation`, `intent`) and `code` (`RequestRejectCode`, the closed
  `FailureCode` subset `invalid_request`, `invalid_path`, `invalid_content`,
  `limit_exceeded`, `workspace_mismatch`, `execution_timeout`).
- `PolicyDecidedPayload`: `phase` (`PolicyPhase`), `effect`, `reason`
  (the engine's own closed `DecisionEffect`/`DecisionReason`) and
  `policy_revision`, plus `intent_hash` (`Digest`) and `resource`
  (`IntentResource`) on initial read/list decisions with a constructed
  intent. Absent fields are omitted rather than serialized as null.
- `PolicyRevisionMismatchPayload`: `phase`, `reason`
  (`RevisionMismatchReason`: `boot_revision_mismatch`,
  `evaluation_revision_drift`), `expected_revision`, `observed_revision`.

The request id, permit id and boot id travel in the event's own columns, never
duplicated in payloads. **No nulls:** the audit hash format (`miku-audit/1`
over MJ1, spec 12.3) admits no `null`. Deny-all and fail-closed engine errors
return decisions *without* a revision, so `policy_revision` takes either a real
`sha256:<64 hex>` revision or the closed marker `"absent"`, which can never be
mistaken for one. Rejections before revalidation omit the request-id column
instead of inventing one. `RequestRejectedPayload` deliberately carries no
tool: when a request id exists, its `request_received` event names the tool.

**Exact emission conditions** (`ToolExecutor.execute`, `PermitService`):

1. Invalid deadline argument, deadline already spent, or a request that
   fails revalidation → `request_rejected(stage=request)` with no request id
   and no receipt, because no validated request exists.
2. Revalidation succeeds → `request_received`.
3. Workspace mismatch, path, content encoding, size or deadline failure
   before Cedar → `request_rejected(stage=validation, code)`. Cedar never
   ran, so no `policy_decided` is written.
4. Request-entry evaluation returns a decision:
   - a write Deny or any read/list decision → `policy_decided(initial)`.
     Reads/listings bind the boot intent as described below;
   - a write Allow → the permit gate records it exactly once. At gate entry
     with a revision ≠ the boot revision, one transaction holds
     `policy_decided(initial)` + `policy_revision_mismatch(initial,
     boot_revision_mismatch)`; public code unchanged: `policy_error`. On an
     intent-construction failure, one transaction holds
     `policy_decided(initial)` + `request_rejected(stage=intent,
     invalid_request)`; public `invalid_request`. Otherwise
     `decide_admission` appends it **in the admission transaction**, with
     phase `redeem` exactly when that transaction decides to redeem an issued
     permit and `initial` otherwise. If the deadline expires between Cedar
     and the gate, the executor records it as `initial` (the call did not
     redeem).
   - An engine *failure* returns no decision and records none (public
     `policy_error`).
5. Pre-I/O `authorize()` evaluation returns a decision → `policy_decided(pre_io)`,
   with `permit_id` for a reserved write. If its revision differs from the
   request-entry revision → `policy_revision_mismatch(pre_io,
   evaluation_revision_drift)`, then public `policy_error` as before.

The permit-row revision comparison inside `_redeem` stays a permit-binding
refusal, audited once as `permit_unavailable(revision_mismatch)` (ADR-049). It
is not duplicated as a policy event.

**Transactions.** Events with no state change are appended through
event-specific repository functions (`audit_request_received`,
`audit_request_rejected`, `audit_policy_decided`,
`audit_policy_revision_mismatch`, `audit_intent_rejected`). Each runs one
`BEGIN IMMEDIATE`; there is no generic event or payload setter, and each
function rejects any other payload type. The two-event refusals (decision plus
mismatch, decision plus intent rejection) share one transaction. The redeem
/initial entry decision shares the admission transaction, so the phase and the
decision cannot diverge. `audit_policy_decided` refuses `redeem`.

**Failure behavior** (spec 12.5, fail closed):

- **Receipt fails:** `audit_unavailable`; Cedar and the workspace are never
  reached.
- **Rejection fails:** `audit_unavailable` replaces the validation code.
- **Initial decision fails:** `audit_unavailable` before any workspace call.
- **Redeem-phase decision fails:** the whole admission rolls back, including
  lazy expiry. This happens *before* the registry pop, so the permit stays
  `ISSUED` and its secret is untouched.
- **Pre-I/O decision or drift append fails:** stop before staging and return
  `audit_unavailable`. The failed append transaction rolls back; an earlier
  committed decision is not undone by a later drift append failure. Classify
  Deny or revision drift **before** appending. Independent P7 then records
  `FAILED` / `DONE` with `policy_error` on the attempt and `execution_failed`
  event. An otherwise valid Allow whose audit fails still records
  `store_unavailable`. If P7 also fails to commit, no terminal event or
  outcome is claimed: absent concurrent revocation, `REDEEMING` / `RESERVED`
  remains. The original audit failure stays public; the secret stays consumed.
- **Gate-entry mismatch fails:** neither the decision nor the mismatch survives.

Non-audit store failures map to `store_unavailable`. Public mappings for every
non-failure path are unchanged, and none became more revealing.

**Composition scope.** The events go through the injected `PermitGate`, so
every permit-capable composition audits. Production (`server_cli`: no gate,
deny-all) is byte-unchanged and emits no executor events. Requests that fail
`ToolRequest` construction inside `GatewayDispatcher` never reach the
executor and are not audited, matching the existing spec 12.8 M6 item for
transport-level failures. `invalid_content` is in the closed code set, but
the strict request model already rejects unencodable strings before the
executor, so that executor branch is defensive.

**Read/list binding (spec 6.4, 13.3).** Use `build_intent(request, boot)`
and its `digest` (`H("miku-intent/1", MJ1(document))`). Bind trusted gateway,
agent, session, workspace ID and instance, tool server, tool/action, tool and
tool-set fingerprints, boot policy revision, canonical arguments and resource.
Files and directories bind exact path and `path_key`; root binds argument
`.` and only `kind=workspace` in the resource. The request ID correlates the
receipt, initial decision and any pre-I/O decision but is not hashed.
The initial decision records `intent.digest` and `intent.resource` from
the same `build_intent` result, not raw arguments. This identifies the
requested target without reconstructing it from a digest. It does not prove
that access succeeded. The strict, frozen `IntentResource` union uses `kind`
to select `IntentFileResource`, `IntentDirectoryResource` (both validate
canonical spelling and the derived `path_key`) or `IntentWorkspaceResource`
(kind only). The resource requires an initial decision and a digest. Never
record unvalidated paths, read bytes, returned entry names, credentials,
tokens, permit secrets, secret hashes or native error messages.
The decision revision remains the engine's own, even on Deny. An Allow at
a different boot revision records the decision and mismatch atomically and
fails with `policy_error`. Construction failure records the decision without
either field and `request_rejected(intent, invalid_request)` atomically. Neither
failure enters the workspace. No read/list enters permit admission.

**Compatibility and review.** Legacy decisions with or without `intent_hash`
round-trip byte-for-byte without `resource`. No rewrite or migration is
needed. Receipt, pre-I/O and write events are unchanged. The eight-file
source tripwire now includes `audit/chain.py` to flag changes to the event
vocabulary, payload contracts, redaction, serialization and verification.

**Tests.** `tests/security/test_executor_audit.py`: 47 cases, including
mixed legacy/new chains, distinct requested resources, invalid resource shapes,
terminal rollback, exact read/list MJ1 and digest, identity and boot changes,
redaction, and failed decision appends. Original 24-case mutation evidence:

| Source mutation | Tests failing |
|---|---|
| Receipt removed | 15 |
| Rejection unaudited | 8 |
| Pre-I/O phase mislabeled | 4 |
| Redeem phase never assigned | 2 |
| Gate-entry mismatch audit skipped | 2 |

Three existing audit-failure tests now inject at their own target event, not
by breaking every append. A global break now fails at the earlier receipt
event and would never reach the code under test. Retargeted:
`test_audit_failure_in_reservation_rolls_back_everything` (`permit_reserved`)
and the two refusal-audit-failure tests (`permit_unavailable`, and every
append after the pop). Their assertions are unchanged or stricter: they now
also prove that only the call's receipt and redeem decision exist.

## ADR-052: Startup crash recovery, identity reconciliation and recovery annotations (M4.5)

**Status.** Implemented on the M4.5 branch, pending independent review. This decision
supersedes the M4.0 shorthand that a `RESERVED` attempt can end only `FAILED` in one
narrow circumstance required by spec 14.3; it does not permit live execution to use
that outcome.

**Context.** M4.4 made the write protocol durable up to the commit gate but left
process crashes as operator reconstruction work. Spec 14 requires recovery after the
store, workspace-instance and fingerprint checks and before any listener accepts
connections. Recovery must never re-execute a write, never rename, and never delete
an entry merely because its name looks like Miku staging.

**NTFS identity basis.** Before using identity for classification, the behavior in
spec 14.4 was tested on real Windows/local NTFS through the existing primitives, not
through mocks. In both `FileRenameInformation` modes — no replacement and permitted
replacement — the exact `(volume serial, file index high, file index low)` tuple was
unchanged by the same-directory rename and the post-rename name was the recorded
target. The regression test is `tests/security/test_ntfs_rename_identity.py`. This is
strong evidence for the journaled rename in the supported local-NTFS configuration,
not cryptographic proof: file-reference sequence behavior, power loss and filter
drivers remain outside the proof.

**Boot cleanup.** A prior boot with `ended_at IS NULL` is unclean. Recovery records
`recovery_started`, cancels that boot's surviving `PENDING_APPROVAL` rows and revokes
its surviving `ISSUED` permits with `boot_changed`, then reconciles attempts. Terminal
approval and permit rows are never changed. In-memory permit secrets are dropped as a
whole-registry restart action where a registry exists; production has no permit
registry. A clean boot is not reconciled.

**Attempt reconciliation.** Every attempt is finalized in its own `BEGIN IMMEDIATE`
transaction. The transaction contains the attempt update, permit transition row,
audit events and pending-content deletion; an audit failure rolls all of them back
and recovery fails closed. `RECOVERY` is the actor and `recovery` the outcome source.
No generic state setter exists.

- `RESERVED`: no committed commit gate existed, so the live write is `FAILED` with
  `recovery_no_rename`. If the exact recorded staging entry is present and passes the
  handle inspection, it is deleted by handle in the same recovery flow and the
  deletion is audited in the same finalization transaction.
- `COMMIT_ISSUED`: the recorded staging identity is compared with the target first.
  A target match finalizes `COMMITTED` without re-execution. Otherwise a staging
  match proves the rename did not happen; the verified staging entry is deleted by
  handle and the outcome is `FAILED`. If neither entry has the recorded identity, the
  outcome is terminal `INDETERMINATE`.
- If the workspace itself cannot be inspected, spec 14.3 requires every unfinished
  `REDEEMING` attempt to become `INDETERMINATE`, including a `RESERVED` attempt, and
  startup fails. This is the sole expansion of the M4.0 outcome table. The live
  `finalize_attempt` repository path explicitly refuses `RESERVED` plus
  `INDETERMINATE`; only the recovery finalization path may use it. This is not a
  claim that a Miku rename might have occurred without `COMMIT_ISSUED`; it is the
  specification's fail-closed classification when even the workspace evidence needed
  for reconciliation is unavailable.

**Inspection and deletion boundary.** `RestrictedWorkspace` exposes only three narrow
recovery operations: verify the pinned root, inspect one recorded file relative to a
validated workspace-relative parent, delete one recorded staging file by handle after
re-validating exact name, regular-file type, non-reparse status, one link and exact
identity, and enumerate staging-like names recursively without following reparse
points. No host path is reconstructed for `os` operations. Recovery never writes file
content and never calls `rename_created`.

**Reporting instead of unsafe deletion.** If a recorded staging entry cannot be
inspected safely or a verified cleanup cannot complete, recovery does not invent a
deletion event. It appends an `attempt_annotated` event in the same transaction as
the attempt outcome with a closed reason (`unsafe_staging_entry`,
`staging_cleanup_failed`, `target_uninspected` or `staging_uninspected`). Unknown
`.miku-stage-*` entries are audited as `staging_orphan_found` with only
workspace-relative parent, exact name, size and NTFS identity. They are not deleted,
renamed or treated as owned merely because of their name. Known-record matching uses
`(parent_path, staging_name)`, not the name alone.

**Unclean-boot committed verification.** For D-10, every live `COMMITTED` attempt
from the unclean boot has its target identity checked again. A mismatch does not
rewrite terminal history: the permit and attempt remain `COMMITTED`, one
`execution_indeterminate` recovery annotation is appended, and diagnostics receive
the closed `committed_identity_mismatch` alert. Re-running recovery does not duplicate
the annotation. Content hash comparison remains a possible future strengthening; the
current check is identity-based and cannot detect in-place modification that preserves
the file index.

**Startup and production boundary.** `server_cli` still composes
`ToolExecutor(workspace)` with no policy engine, no `PermitGate`, no Cedar selection
and no environment-variable bypass. Recovery runs after verified boot registration
and before `create_starlette_app` is passed to uvicorn; a recovery exception exits
before either listener can accept connections. The concrete Cedar import was removed
from the fingerprint module's dependency path: the protected tool catalog is already
adapter-neutral there, so production startup verification does not import cedarpy.
Because recovery is a reviewed security-relevant implementation change,
`implementation.version` is now 2 and the static tool manifest was regenerated in the
same change. The source tripwire now also covers `authorization/recovery.py`.

**Idempotence.** `recovery_completed` is the durable marker for a reconciled prior
boot. A successful rerun has no attempt rows left to finalize, does not change
terminal states, does not duplicate orphan reports or committed-mismatch annotations,
and does not repeat filesystem effects. An interrupted recovery may honestly have a
second `recovery_started` event when it is retried; state transitions themselves are
conditional and terminal.

**Rejected alternatives.** Re-executing the write, renaming leftover staging into the
target, deleting all `.miku-stage-*` names, silently skipping an uninspectable
attempt, treating an audit failure as successful recovery, or moving recovery after
listener startup were all rejected as violations of spec 14/15.

**Amendment — independent-audit remediation (M4.5-001, M4.5-002).** Status: implemented,
pending independent re-review. The independent audit returned PASS WITH CONDITIONS
with two findings; both are remediated without changing any recovery classification.

*M4.5-001, post-migration chain verification.* `open_store` previously verified the
chain read-only and then applied missing migrations without verifying again, yet
migration 0002 rebuilds `audit_events` by copying every row. Startup order is now:
lock → `quick_check` and migration-row verification → full chain verification
(pre-write; nothing is written to a store that fails it) → transactional migration →
**full chain verification again on a fresh read-only connection** → schema-object
verification → return. The second verification runs only when a migration was
applied; with no migration the database bytes did not change under the instance
lock, so repeating it would add nothing. A post-migration failure is reported only
through diagnostics as `audit_chain_invalid`, raises `StoreError`, and no boot row,
recovery write or listener follows. *(Superseded in part by the RA-1 amendment
below: the post-migration verification now also runs inside the migration
transaction and must reproduce the pre-migration chain identity before COMMIT, so a
history-changing migration never commits; a durable checkpoint covers the
post-commit window.)*

*M4.5-002, write-ahead staging deletion.* Recovery previously deleted a verified
staging file before the finalization transaction that carried
`staging_orphan_deleted`; an audit failure rolled back the record but not the
deletion. The protocol is now:

1. verify the exact recorded staging object by handle (unchanged checks: exact name,
   regular file, not a reparse point, one link, identity, pinned-root parent chain);
2. commit `record_staging_deletion_intent`: an `attempt_annotated` event with the
   closed reason `staging_deletion_intended`, and the verified identity bound to the
   attempt's dedicated, write-once `cleanup_staging_file_id` (RA-2 amendment below;
   the first remediation draft reused `staging_file_id` and was replaced). If this
   transaction fails, nothing is deleted and startup fails closed;
3. delete by handle through the unchanged `delete_recorded_staging`;
4. commit the attempt finalization with `staging_orphan_deleted` only if step 3 was
   observed to succeed. If this transaction fails, startup fails closed and the
   durable intent remains.

An unfinished attempt carrying an intent is reconciled before identity
classification, because the intent already proves that the recorded staging
object existed with the recorded identity after the writer died, i.e. no Miku rename
happened: the write outcome stays `FAILED` (`recovery_no_rename`). Only the staging
disposition is reconciled: the same object still present is deleted now under the
existing intent (no second intent) and completion recorded; an absent name records
`staging_deletion_unconfirmed` and **no** `staging_orphan_deleted` (absence is not
attributed to Miku); a different, uninspectable, reparse or multi-link object
records `staging_deletion_unresolved` and is never deleted. If the workspace is
unavailable, the spec 14.3 `INDETERMINATE` rule is unchanged and the attempt also
receives `staging_deletion_unresolved`.

No new audit event type or table was introduced: the three closed reasons extend
`AttemptAnnotationReason`, which is payload vocabulary inside the existing
`attempt_annotated` event. (RA-2 later added one column through migration 0003.) Rejected alternatives: a new event type (needs
another `audit_events` rebuild migration for its CHECK constraint); a new
reconciliation table (a migration for state the attempt row already models); and
treating a later absence as a confirmed deletion (dishonest).

*Remaining limit.* NTFS and SQLite cannot commit atomically together. The protocol
guarantees that no deletion happens without a prior durable intent and that no
deletion is claimed that was not observed, but a crash or audit failure between
the delete and the completion record leaves the deletion recorded only as
`staging_deletion_unconfirmed`. `implementation.version` stays 2: this remediation
is part of the same, not yet checkpointed, M4.5 security change; the tripwire
baselines were updated for the changed reviewed sources.

**Amendment — re-audit conditions RA-1, RA-2, RA-3.** Status: implemented, pending
genuinely independent review. The re-audit returned PASS WITH CONDITIONS.

*RA-1, audit-chain identity across migration.* `verify_chain` proves only that the
rows present form a valid chain from the genesis value; a migration that removed
the newest events, or all of them, left a valid shorter chain that the
post-migration verification accepted. The audit-chain identity is now the pair
(verified event count, head event hash) from the full pre-migration verification:

1. before any write, full read-only `verify_chain` establishes the expected identity;
2. the migration transaction (`BEGIN IMMEDIATE`) first re-reads count and head hash
   and requires them to equal the expected identity, then writes the durable
   checkpoint `store_meta['migration_audit_identity'] = "<count>:<head>"`;
3. all pending migrations apply;
4. full `verify_chain` runs **inside the same transaction** on the migrated view and
   must reproduce exactly the expected identity — otherwise ROLLBACK: a migration
   that alters, inserts, removes or truncates audit history never commits;
5. after COMMIT, full read-only `verify_chain` of the committed store must again
   equal the expected identity;
6. only then is the checkpoint deleted (conditional on its exact value).

While a checkpoint exists, every start requires the full pre-write verification to
equal it before anything else happens; a mismatch or malformed value refuses the
store (`audit_chain_invalid/migration_audit_identity_changed`, diagnostics only).
A crash between COMMIT and step 6, or a post-commit verification failure, therefore
cannot be forgotten: later starts stay offline until the recorded identity is
proven again, and nothing is repaired automatically. With no pending migration and
no checkpoint the single pre-write verification is unchanged. Future migrations that
legitimately need to change audit history must introduce an explicit, reviewed
mechanism; none exists.

*RA-2, separate cleanup identity.* `staging_file_id` again has exactly its specified
meaning: the commit-gate identity F (spec P5), written only by `commit_gate`.
Migration 0003 adds `execution_attempts.cleanup_staging_file_id`, written only by
`record_staging_deletion_intent` in the same transaction as the
`staging_deletion_intended` annotation, for the exact staging object recovery
verified. Invariants, enforced in the repository and by four new required triggers:

- NULL on insert (`attempts_cleanup_id_initial`);
- write-once, including no reset to NULL (`attempts_cleanup_id_write_once`);
- can be established only while the attempt is `RESERVED` or `COMMIT_ISSUED`
  (`attempts_cleanup_id_unfinished_only`);
- whenever both identities exist they are equal, in either write order
  (`attempts_cleanup_id_matches_commit_gate`).

A `RESERVED` intent records the cleanup identity and leaves `staging_file_id` NULL,
so a non-null `staging_file_id` again implies the commit gate was issued.
`COMMITTED` classification, the `COMMIT_ISSUED` target/staging comparison and D-10
use only `staging_file_id`; intent reconciliation uses only
`cleanup_staging_file_id`. Migration 0003 is `ADD COLUMN` plus triggers: no table
rebuild, existing rows receive NULL, and the RA-1 batch proves the audit chain's
identity unchanged. A working-tree store created by the superseded first
remediation draft (identity in `staging_file_id`, cleanup column NULL) fails closed
on reconciliation (`invalid_input`); no released or checkpointed store contains one.

*RA-3.* Regression tests now cover workspace unavailability with a pending intent,
directory and junction substitution under an intent, a real `os._exit` crash inside
the uncommitted intent transaction, and `staging_cleanup_failed` reached on a later
startup (fault-injected; a real deny-DELETE ACE in this environment makes the object
uninspectable and yields `staging_deletion_unresolved`, also tested). Existing
semantics are kept: a cleanup failure is annotated and the attempt finalized
`FAILED`, and startup continues because spec 14.3 requires reporting, not refusal,
for an object that cannot be cleaned; unsafe entries still fail the scan closed.

*Proposed specification amendment (reported, not applied to MILESTONE_4_SPEC.md).*
(1) §8 schema: add `cleanup_staging_file_id TEXT -- 'vol:index' hex, recovery
deletion-intent identity` to `execution_attempts`, with the four triggers above;
`staging_file_id` remains "recorded at the commit gate". (2) §12.6/§14.1: the
migration step preserves audit-chain identity and uses the `store_meta`
checkpoint described above. (3) §12.2: `attempt_annotated` reasons include
`staging_deletion_intended`, `staging_deletion_unconfirmed` and
`staging_deletion_unresolved`. These require explicit approval before the
specification text is changed.

## ADR-053: Strengthened cleanup-identity trigger via additive migration 0004 (M4.5 IF-1)

**Status.** Implemented on the M4.5 branch, pending independent review. Resolves
implementation finding IF-1 of the Revision-2 specification amendment review.

**Context.** The Revision-2 review's adversarial SQL probes demonstrated that
migration 0003's `attempts_cleanup_id_unfinished_only` trigger evaluates only
`OLD.phase`. Because SQLite triggers observe the pre-statement row, one UPDATE
could perform the terminal phase transition (`RESERVED`/`COMMIT_ISSUED` to
`DONE`) and the first cleanup-identity assignment in the same statement, leaving
a finished row carrying a cleanup identity. Production repository code never
performs such a combined write — every `UPDATE execution_attempts` site is
single-purpose — and recovery never reads a finished row's cleanup identity, so
this was a defense-in-depth gap rather than a reachable vulnerability. The owner
chose to strengthen the schema-level invariant instead of accepting the
limitation.

**Migration strategy.** Applied migration scripts are hash-verified immutable at
startup: editing 0003 in place would make every database that already applied it
fail permanently closed with `migration_checksum_mismatch`, and no mechanism
exists to re-apply a corrected script. Because such databases cannot be proven
nonexistent (the uncheckpointed working tree has been exercised extensively),
the correction is the additive migration `0004_strengthen_cleanup_identity.sql`:
it drops the trigger and recreates it with the strengthened condition
(`OLD.phase` AND `NEW.phase` must both be unfinished for a first assignment).
The migration touches no table and no row — one trigger definition only — so the
RA-1 audit-chain identity is trivially preserved, existing stores converge to
the identical final schema by applying only 0004, and fresh stores apply 0003
and 0004 in one batch. `REQUIRED_TRIGGERS` is unchanged because the trigger name
is unchanged.

**Decision.** The strengthened invariant is: a cleanup identity may be
established only while the attempt is unfinished both before and after the
statement. Write-once, no-reset-to-NULL, initial-NULL, both-identities-match and
the existing phase state machine are unchanged. `implementation.version` stays
2: this is still the same uncheckpointed M4.5 change, consistent with the RA
remediation precedent; the tripwire baseline for `storage/database.py` is
updated in the same reviewed change.

**Consequences.** The combined-statement probes are now rejected with
`illegal_attempt_transition` for both phases, proven by direct-SQL adversarial
tests in `tests/security/test_cleanup_identity_trigger.py`. Fault-injection test
migrations in the storage test suite are renumbered 4 to 5 because version 4 is
now a real migration. A schema-level limitation worth noting honestly: startup
trigger verification checks presence by name, not definition text — a same-user
writer with raw file access could substitute a weaker body, but that actor is
already inside the documented trust boundary (THREAT_MODEL: the store triggers
exist to catch implementation bugs on Miku's own write paths, not to defend
against writers with file access).

## ADR-054 — Foreign-key integrity is verified before migration writes (F-01)

**Status.** Accepted — independent-audit remediation inside the uncheckpointed
M4.5 change.

**Context.** The independent M4.5 audit found that `PRAGMA foreign_key_check`
ran only inside the post-migration schema-object verification — after migration
transactions had already committed. A legacy store carrying referential
corruption would therefore be migrated first and refused afterward: still
fail-closed, but migration writes committed against a corrupt base, contrary to
the intended ordering (and to `open_store`'s own documentation).

**Decision.** `_check_foreign_keys` is extracted as a shared helper and now runs
in the read-only pre-write verification phase — after `quick_check` and
migration-row verification, before the audit-chain verification and any write.
Violations refuse startup with the established
`state_invariant_violated/schema_fk_violation`; no migration applies, no
checkpoint is created, no audit or state write commits. The post-migration
foreign-key check inside schema-object verification is preserved unchanged as an
additional integrity check. `implementation.version` stays 2 (same
uncheckpointed M4.5 change); the tripwire baseline for `storage/database.py` is
updated in the same reviewed change.

**Consequences.** `tests/storage/test_startup_integrity_regressions.py` proves
with a realistically corrupted version-2 fixture that startup refuses and
versions remain `[1, 2]` with no checkpoint and a byte-identical chain, and
that a healthy version-2 store still upgrades. The canonical §14.1 startup
ordering is corrected in the same change (F-02): state-directory validation and
owner-only ACL verification occur in `_prepare_location` **before** the
instance lock (the lock file itself is created inside that directory), and the
database-file ACL is revalidated after checkpoint finalization before the store
is returned.


## ADR-055 — Production Cedar authorization composition with mandatory audit gate (M4.6.2)

- **Date/status:** 2026-12-20; accepted for Milestone 4.6.2. Supersedes the production-restriction portion of ADR-022, which is preserved unchanged for the historical record.
- **Decision:** Production may compose `CedarPolicyEngine` — **only** together with the full durable-audit `PermitGate` (via the set-once `DeferredPermitGate` adapter), and only when the operator explicitly configures a policy bundle. There is no configuration, environment variable, CLI flag, or fallback that selects Cedar without the gate, and no intermediate Cedar-only state exists.
- **Invariant amendments:**
  - I12 ("production never injects a permit gate") is **retired** — the production composition now injects the gate precisely because audit coverage is mandatory. The sentence in the `PermitGate` protocol docstring is updated in the same change.
  - Invariants newly pinned in place of the old restriction:
    1. Absent policy configuration composes exactly the pre-M4.6 deny-all startup — `DenyAllPolicyEngine`, no gate, sentinel boot revision.
    2. Invalid, unreadable, oversized, mis-typed, reparse-backed, weak-ACL or substitution-divergent policy input refuses startup closed before any listener.
    3. Cedar evaluation failure, missing/invalid identity context, revision drift, and audit failure each deny the request.
    4. A policy Allow never bypasses write approval — `_admit_write` admits only through the gate (unchanged executor structure).
    5. Cedar composition always includes the full durable-audit gate — the two are inseparable in the composition code path.
    6. No hot reload: revision is boot-fixed; policy change requires restart.
    7. Single-agent authentication only; no multi-agent bypass.
- **Composition:** the 15-step startup sequence of `docs/MILESTONE_4_6_DECISIONS.md` Part 3, implemented in `src/miku/server_cli.py`. The serving MCP server is constructed exactly once and is the instance tool-fingerprint verification uses; no probe server exists. Policy content is read once by `miku.policy.bundle_files` and never re-opened (U2).
- **Enforcement:** `tests/security/test_production_composition.py` successor tests assert: deny-all branch exactness, configured-Cedar composition correctness (engine type, gate presence, revision in boot row), invalid-policy startup refusal, absence of control listener, absence of environment/CLI bypass, and that policy paths alone (unconfigured wiring) change nothing.
- **Consequences:** writes remain impossible without operator approval, and the operator surface remains future work (control API not composed); policy-authorized reads and lists can now execute in production — with durable audit written before the side effect, satisfying ADR-022's original enablement bar.

## ADR-056 — Production operator control-plane composition and operator annotation (M4.7)

- **Date/status:** 2026-12-20; accepted for Milestone 4.7 (composition proven in M4.7.1, cross-plane redemption in M4.7.2, annotation in M4.7.3). Supersedes the control-plane-absence portion of ADR-055 — specifically the "absence of control listener" enforcement pin and the "operator surface remains future work" consequence note — which are preserved unchanged in the ADR-055 text for the historical record, exactly as ADR-055 preserved ADR-022.
- **Decision:** Production composes the operator control plane as a second loopback-only listener inside the same `miku-server` process, **exactly when — and only when — the Cedar engine and the complete durable-audit `PermitGate` composition exist** (the only configuration in which an approval can ever exist). There is no configuration switch, environment variable, or CLI flag that independently enables, disables, or re-binds the control plane.
- **Composition invariants:**
  1. Deny-all startup composes no control application and no control listener; invalid policy input refuses startup closed before either listener starts (ADR-055 pins 1–2 carry forward unchanged).
  2. The MCP and control planes are structurally separate listeners on separate loopback ports in one process: no shared middleware, no shared credential acceptance, no shared routes. The control plane binds strictly to `127.0.0.1` on the fixed port 8766 — never configurable, never external.
  3. Exactly one `SecretRegistry` instance exists per boot and the identical object is passed to the gateway's `PermitService` (through `DeferredPermitGate.initialize`) and to the control application's `ApprovalService`. `ControlContext.boot` receives the identical verified `BootState` the gateway composition uses. Divergence here would make every approval un-redeemable; object identity is regression-tested.
  4. Startup ordering: interrupted-boot recovery completes before the control listener binds; the control listener binds with confirmed startup before the MCP listener may accept requests. A control bind failure (e.g. port 8766 occupied) is fatal before the MCP listener starts — never a degraded half-composition. Startup is never reported successful merely because a thread was created.
  5. Shutdown ordering: MCP stops first; the control server is then asked to exit and joined with a bounded 10-second timeout; a thread that fails to terminate is detected and reported through the closed operational event `control_plane_shutdown_incomplete`, never silently ignored.
  6. Mid-run control-plane death is an operational degradation, not a gateway-fatal event: it is recorded through the closed operational log event `control_plane_terminated`; the MCP gateway continues serving. Security cannot weaken — approvals fail closed naturally while the plane is down, and already-issued permits remain redeemable because redemption never touches the control plane. No new audit event vocabulary exists for this behavior.
- **Carried forward unchanged:** operator provisioning remains exclusively the stopped-gateway `miku-operator` CLI holding the instance lock — no endpoint creates operators or credentials. Operator sessions remain boot-bound: a restart invalidates every session. Approval TTL (240 s), permit TTL, lazy expiry, restart cancellation, and permit revocation semantics are exactly as specified in M4.3–M4.6. No MCP client credential is accepted by the control plane and no control capability exists on the MCP surface — credential namespaces and verifier tables are disjoint, so MCP-client self-approval is structurally impossible (D7); the one-human-demo residual is acknowledged honestly and two-person rules remain future work.
- **Operator annotation:** `POST /control/v1/attempts/{id}/annotate` allows an approver — and only an approver — to attach an audit-only annotation to an attempt whose outcome is `INDETERMINATE`. The annotation is a single `attempt_annotated` audit event with actor OPERATOR, carrying a reason from the new closed `OperatorAnnotationReason` vocabulary (`target_verified_correct`, `target_verified_incorrect`, `target_restored_manually`, `investigated_no_action`). It is strictly additive: the transition contains no UPDATE at all, so attempt state, permit state, and all filesystem state are byte-identical before and after. Repeated annotations are permitted, additive, and ordered — each is independent operator evidence. Recovery annotations remain actor RECOVERY with the disjoint recovery vocabulary; an exact-type runtime check makes cross-vocabulary smuggling a closed failure. Non-INDETERMINATE attempts are refused (409), unknown attempts 404, unknown or recovery reason values 400, wrong role 403 with an audited `annotate_attempt` capability denial. U1 is resolved: no schema migration was required, because no CHECK constraint embeds annotation reason values — the evidence is recorded in `docs/MILESTONE_4_7_DECISIONS.md`.
- **Enforcement:** `tests/integration/test_control_plane_composition.py` (composition, identity, ordering, bind-failure, shutdown, mid-run death), `tests/integration/test_cross_plane_lifecycle.py` (end-to-end approval redemption and the negative security matrix against production-composed listeners), and `tests/control/test_attempt_annotation.py` (annotation positive/negative/immutability/failure proofs). The retired absence pin `test_control_api_listener_remains_absent` is replaced by the positive composition suite, the same succession pattern as I12.
- **Consequences:** a real operator can approve and annotate through the production system end-to-end; the approval surface is live wherever approvals can exist and absent everywhere else. The fixed loopback port means exactly one Miku instance per machine can expose the control plane at a time — acceptable for the single-workspace local-first product shape. Remote operation, a TUI, and multi-agent authentication remain future milestones.

## ADR-057 — Security-audit remediation for M0–M4.7 (control-plane failure closure, bounded login audit, owner-verified ACLs)

- **Date/status:** 2026-12-20; accepted as the remediation record of the independent M0–M4.7 security audit (`docs/SECURITY_AUDIT_M0_TO_M4_7_REPORT.md`). Amends, without superseding, ADR-042/ADR-044 (control-plane audit), the M4.1 store-location rule and ADR-056.
- **Decisions:**
  1. **Closed failure boundary (AUD-01).** The control application is served behind `ClosedFailureBoundary` inside `HostOriginGuard`. Any exception no endpoint anticipated yields the closed `internal_error`, is consumed before uvicorn's logger can format a traceback or exception text, and produces exactly one allowlisted `control_request_failed` log event. `_audit` now maps every driver failure to a closed `StoreError`, and a malformed approval identifier on the content endpoint is `not_found`.
  2. **Bounded login audit (AUD-02).** A rate-limited login rejection is audited once per saturation episode instead of once per request. Spec 10.3 ("login failures are rate-limited and audited") still holds: every counted failure is audited, and each episode of limiting leaves one durable marker. The listener-wide limiter itself is unchanged.
  3. **Owner-verified ACLs (AUD-03).** `acl_is_owner_only` additionally requires the object's owner to be the current user, SYSTEM or Administrators. This applies to the state directory and to externally configured policy files.
  4. **Caller errors are 400 (AUD-05).** Invalid `state`/`after` query values on the approval and permit listings return `invalid_request`, not `store_unavailable`.
  5. **Echo-binding claim corrected (AUD-04).** Documentation no longer states that the echo forces content review. No behavior changed.
- **Decisions deliberately not taken here (owner: project lead):**
  - *Read-before-decide.* Options: (a) keep review procedural (current); (b) refuse approve/reject unless the same operator session has a `control_read` of `approval_content` for that approval; (c) remove `content_sha256` from metadata so the digest is obtainable only with the content. Recommended: (b) — it is checkable from the existing audit rows, needs no schema change, and turns the runbook duty into an enforced precondition.
  - *Configuration-file permissions (AUD-06).* The TOML file holds the MCP bearer token but, unlike policy files, is not permission-checked. Options: (a) document the requirement (current); (b) refuse `miku-server` startup when the file fails `acl_is_owner_only`. Recommended: (b), announced as a breaking operational change because existing demo layouts may keep the file in a shared project directory.
  - *Per-source login limiting.* Not meaningful on loopback, where every caller is `127.0.0.1`; the listener-wide limiter stays.
- **Tripwire:** `control_api/app.py`, `control_api/auth.py` and `logging.py` are re-baselined; `storage/_win32.py` joins the reviewed set as the ACL enforcement point. `implementation.version` stays 2 — no tool contract, permit, approval, execution or audit-chain semantics changed.
- **Enforcement:** `tests/control/test_security_audit_remediation.py`, `tests/storage/test_acl_owner_verification.py`.

## ADR-058 — Audit-condition remediation: configuration-file ACL enforcement (AUD-06) and content-retrieval-before-approval

- **Date/status:** 2026-12-20; accepted. Resolves the two open recommended decisions of ADR-057 (both times adopting the recommended option (b)) and records the CI verification workflow. Amends, without superseding, ADR-057, ADR-044 and the M4.1 store-location rule.
- **Decisions:**
  1. **Configuration files are owner-only or the server does not start (AUD-06, adopted option (b)).** `miku-server` loads its TOML exclusively through `load_private_settings`, which validates before parsing: the path as given — never a resolved target — must name a regular file; any reparse point is refused; the owner must be the current user, SYSTEM or Administrators; every DACL entry must be limited to those principals (the `acl_is_owner_only` rule already enforced for the state directory and policy files, including the AUD-03 owner verification); the file is read once, bounded at 64 KiB; and while the handle is still open the opened object is compared against the validated object by device/inode, the path is re-checked, and the permission check is repeated — mirroring the established `policy/bundle_files.py` sequence, so check/read substitution inside the sequence fails closed. Failures raise `ConfigurationError` carrying only a closed reason code (`config_file_missing`, `config_file_type`, `config_file_reparse`, `config_file_permissions`, `config_file_size`, `config_file_substituted`, `config_file_unreadable`); the message never contains the path, the token or file content, and `server_cli` logs the code through the allowlisted `configuration_rejected` event. There is no environment variable, CLI flag or fallback that skips validation. The residual race is shared with policy files and documented: the permission check is by path, so a same-user process can still tamper before the sequence runs — the identity comparison closes substitution *inside* the sequence only. The check binds the server's trust decision; clients (operator CLI, demo client) only ever read a file the server already accepted, so they gain nothing from re-checking and keep using `load_settings`. **Compatibility:** this is a breaking operational change — configurations kept in shared or project directories that grant access to other principals now fail startup. Migration: store the file in an operator-private directory or tighten it in place (`icacls` sequence in the demo runbook), then restart.
  2. **Approval requires recorded content retrieval by the deciding operator (read-before-decide, adopted option (b)).** The approve transition in `repositories.approve_approval` — the authoritative layer, inside the deciding transaction — refuses with the closed `content_not_retrieved` unless durable audit already contains a `control_read` event whose canonical payload is exactly the approval-content retrieval payload, whose `approval_id` is this approval, whose `actor_id` is this operator, and whose boot is the approval's own boot. The evidence is written by `ApprovalService.retrieve_content_for_review` in the order: digest-verified unprotect first, durable retrieval record second, content bytes last — a record that cannot be written returns no bytes, and a failed read leaves no record, so a record exists exactly when the content was produced for that operator. The binding separates content retrieval from metadata views (different resource in the payload, and metadata reads carry no approval id), one approval from another (`approval_id` column), one operator from another (`actor_id` column), and current from stale content (boot binding plus content immutability per approval: pending content cannot change, so a retrieval of this approval is a retrieval of the content being decided). No schema migration: the evidence uses the existing `control_read` event type, actor/approval columns and payload validation. **Deliberate narrowing:** the requirement applies to approval only, not rejection — rejection can never authorize execution, so demanding retrieval there would add friction with no security benefit. **Limitation, recorded honestly:** the record proves the exact content bytes were produced for this operator's session; it cannot prove a human read or understood them. The HTTP layer maps the refusal to `409 content_not_retrieved` and audits the denial like any other failed decision.
  3. **Windows CI is a verification gate, pinned like a dependency.** `.github/workflows/ci.yml` runs on push, pull request and manual dispatch on a Windows runner: `uv lock --check`, `uv sync --frozen --all-groups`, the full pytest suite, ruff format check, ruff lint, strict mypy, the integrity tripwire, and pip-audit over the locked runtime dependency closure (exported from the frozen lockfile; pip-audit itself pinned and run ephemerally, never added as a project dependency). Third-party actions are pinned to full commit SHAs verified against their tags (`actions/checkout` v7.0.1, `astral-sh/setup-uv` v10.4.2, both stable well over seven days), uv itself is pinned, token permissions are limited to `contents: read`, no secrets are used, no step may continue on error, and a symlink-privilege probe makes platform-dependent test coverage visible without failing the job.
- **Tripwire:** `config.py` joins the reviewed set as the configuration enforcement point; `server_cli.py`, `storage/repositories.py`, `authorization/permits.py` and `control_api/app.py` are re-baselined. `implementation.version` stays 2: the fingerprinted tool contract (catalog, schemas, approval-required mapping) is unchanged, no executor, workspace, permit-redemption or audit-chain behavior changed, and spec 11.5 scopes the version to the execution implementation — the retrieval requirement is an operator-workflow precondition invisible to the MCP contract, so a bump would invalidate pending permits against fingerprints whose security meaning did not change.
- **Enforcement:** `tests/security/test_config_file_security.py` (22 tests), `tests/control/test_content_retrieval_before_approval.py`, updated existing approval lifecycle suites, and the CI workflow itself.
