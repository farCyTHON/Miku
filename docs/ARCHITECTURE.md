# Architecture

## Implementation status - Milestone 4.5 (startup recovery)

Production composition is unchanged: `server_cli.py` still constructs
`ToolExecutor(workspace)` with deny-all policy behavior and no `PermitGate` or Cedar
selection. Startup now performs recovery after the verified store, workspace-instance
and tool-fingerprint checks and before uvicorn can accept a connection. Recovery uses
only pinned-root, handle-relative workspace operations. It revokes prior-boot issued
permits, cancels prior-boot pending approvals, reconciles interrupted attempts as
`COMMITTED`, `FAILED` or terminal `INDETERMINATE` from durable phase plus NTFS file
identity, audits unknown staging-like files without deleting them, and fails startup
closed if recovery cannot complete honestly. It never writes file content, never
renames and never re-executes the protected operation. Details are in ADR-052 and
`MILESTONE_4_5.md`.

Audit remediation (M4.5-001/002 and RA-1/2/3, pending independent review):
`open_store` verifies the audit chain read-only before any migration write and
binds its identity (event count and head hash) into the migration transaction; the
migrated chain must reproduce that identity inside the transaction before COMMIT and
again read-only after COMMIT, and a durable `store_meta` checkpoint keeps later
starts fail-closed until that identity is proven, so workspace verification, boot
creation, recovery and the listener only ever follow a verified, unshortened
post-migration chain. Recovery staging deletion is write-ahead: a durable
`staging_deletion_intended` annotation (binding the verified identity to the
attempt's dedicated write-once `cleanup_staging_file_id`; `staging_file_id` stays
the commit-gate identity) commits before the delete-by-handle, and `staging_orphan_deleted` commits with the
attempt outcome only after the delete was observed to succeed. A later recovery
reconciles an unresolved intent as deleted-now, `staging_deletion_unconfirmed`
(absent; not attributed) or `staging_deletion_unresolved` (different or
uninspectable object; never deleted).

## Implementation status - Milestone 3.3 (pre-Milestone 4 hardening)

No component boundary changed. `ToolExecutor` is still the only execution path and
production still composes `DenyAllPolicyEngine`.

- **Policy revision (ADR-031).** Bundle text is canonicalized before it is parsed
  or hashed: CRLF and then bare CR become LF, nothing else changes. File-loaded,
  packaged and in-memory text all go through `canonical_bundle_text`, the engine
  parses the same canonical text it hashes, and the revision payload records the
  canonicalization version `miku-text-lf/1`.
- **Bearer tokens (ADR-032).** Configured and presented tokens must match
  `[A-Za-z0-9_-]{32,512}` (the `secrets.token_urlsafe` alphabet). Candidates
  outside it are rejected before `hmac.compare_digest`, so malformed or non-ASCII
  input is HTTP 401, never HTTP 500. Valid candidates are compared as ASCII bytes.
- **Session ID (ADR-033).** `sdk_transport_session_id()` is the single SDK-private
  access point; an end-to-end canary ties it to the server-issued `Mcp-Session-Id`
  under the pinned `mcp==2.3.0`.
- **Dependencies (ADR-034).** `anyio`, `starlette`, `uvicorn` and `httpx2` are
  direct runtime dependencies.

**Milestone 4 requirement (ADR-035).** With a permitting test composition, a
policy Allow alone currently executes `write_file`. Before anything but deny-all
ships, writes must also require atomic consumption of a valid one-time permit.
See `MILESTONE_3_3.md`.

## Implementation status - Milestone 3.1 (audit remediation)

The architecture and the resource model are unchanged. The model is now
canonical (ADR-026): `WorkspaceResource` is the root, `DirectoryResource` is a
subdirectory, and `FileResource` is a file. The changes are inside the Cedar
adapter:

- File and Directory entities carry the original `path` and a case-insensitive
  `pathKey` from `miku.workspace.paths.path_key()`. Entity IDs use the key, and
  the filesystem layer still uses only the original spelling (ADR-023).
- Policies that would match paths case-sensitively are rejected at load
  (`policy_not_case_normalized`).
- The revision also hashes the cedarpy and Cedar core versions, and both are
  verified against the installed wheel (ADR-024).
- The schema-binding check validates every action's context and resource
  attributes, and evaluates every resource shape at load (ADR-025).

Production still composes `DenyAllPolicyEngine`. See `MILESTONE_3_1.md`.

## Implementation status - Milestone 3

`src/miku/policy/cedar.py` implements `CedarPolicyEngine`, a validated Cedar
adapter behind the `PolicyEngine` protocol, using the packaged schema
`miku/policy/miku.cedarschema`. `ToolExecutor` remains the single execution
boundary. It derives the authorization resource with `domain.models.resource_for()`:
`WorkspaceResource` for a root listing, `DirectoryResource` for a subdirectory
listing, and `FileResource` for file tools. The adapter builds Cedar entities only
from that resource and the revalidated trusted `RequestContext`. It rejects any
resource it would not have derived itself, and denies on anything but an
error-free Allow. The policy revision is a SHA-256 over the schema, the policies,
and the binding version, fixed at construction (since 3.1 it also covers the
engine versions).

**Production is unchanged:** `miku.app` and `server_cli.py` still compose
`DenyAllPolicyEngine`, and no configuration can select Cedar (ADR-022). Cedar is
exercised only by tests and by explicit test compositions. See `MILESTONE_3.md`.

## Implementation status - Milestone 2

The package contains the Milestone 1 filesystem execution boundary plus an
authenticated local MCP gateway and deterministic demo client. `miku` remains a
status command. `miku-server` starts the gateway only from an explicit TOML
configuration; `miku-demo-client` runs a fixed, non-autonomous scenario.

The MCP transport is not an authorization boundary. `server_cli.py` always
constructs `ToolExecutor` without a permitting policy, so the shipped gateway
continues to deny every filesystem request. Successful MCP filesystem calls are
exercised only in isolated tests that explicitly inject a policy fixture into
the same executor. No automatic approval, alternate authorization path, shell
execution, remote proxy, TUI, Cedar adapter, or externally reachable listener
exists.

`authorization/service.py` exposes `ToolExecutor.execute(ToolRequest)`, dispatching
exactly `list_files`, `read_file`, and `write_file`. `workspace/sandbox.py` owns
the pinned workspace; `_windows.py` contains private native operations.
`PolicyEngine` is unchanged and the default engine still denies everything.
Permitting engines exist only as test fixtures passed through the same boundary.
There is no configuration or CLI authorization bypass.

The selected runtime engine cannot be changed through configuration. Typed requests
do not prove authentication, path confinement, or approval. `AuthorizationDecision`
defaults to denial, rejects contradictory allow states, and never serves as an
execution permit. The executor rejects engine exceptions, malformed decisions, and
policy-revision changes before data I/O.

Diagnostic logging is separate from durable audit. Miku sanitizes records before its
handlers receive them and emits only closed event/reason values and UUID correlation
IDs. Arbitrary messages, extras, exceptions, and stack traces are suppressed.
MCP SDK transport logging is configured at error level in the gateway. Root and
other third-party loggers remain outside Miku's formatting guarantee.

Control state must be disjoint from the tool workspace. The config check prevents
obvious/resolved overlap but does not protect against subsequent filesystem changes.
Configuration loading does not create directories. The server command provisions
only the configured workspace directory before opening it through the native
workspace boundary. Configured paths retain their components: resolving a junction
away before the workspace opener sees it would bypass root-link rejection.

### Milestone 2 gateway path

1. Uvicorn binds the Starlette/Streamable HTTP application only to `127.0.0.1`.
   `localhost`, other hostnames, and external interfaces are not valid listener
   configuration or accepted Host names in the shipped configuration model.
2. The official MCP Python SDK v2.3.0 provides the protocol transport, session
   manager, bearer authentication middleware, session ownership binding,
   Host/Origin validation, and body-size enforcement.
3. A static local bearer token must be explicitly configured for MCP startup.
   It must be 32 to 512 URL-safe characters (`[A-Za-z0-9_-]`, as produced by
   `secrets.token_urlsafe(32)`) with at least 16 distinct characters; these are
   format checks, not proof of entropy. The verifier rejects any presented value
   outside that grammar before comparison (HTTP 401), compares well-formed values
   with `hmac.compare_digest` over ASCII bytes, and returns only server-controlled
   principal data (ADR-032). The token is never accepted as
   an identity claim inside tool arguments.
4. Host validation accepts only the exact configured `127.0.0.1:port` authority.
   An invalid Origin is rejected with HTTP 403; invalid Host receives the SDK's
   HTTP 421 response. POST content type and body size are checked before dispatch.
   The default body cap is 1,200,000 bytes; tests also exercise a smaller cap.
5. Stateful sessions are server-generated and ownership-checked by the SDK. The
   gateway uses the SDK connection's session ID rather than a caller-supplied
   session or client field. A fabricated session ID is rejected before dispatch.
   The SDK exposes no public accessor, so the private read is isolated in
   `sdk_transport_session_id()` and pinned by an end-to-end canary (ADR-033).
6. Gateway middleware strictly validates raw `tools/call` parameters before the
   SDK's permissive generated models run. Only `list_files`, `read_file`, and
   `write_file` and their exact narrow argument keys are accepted. Extra identity,
   workspace, task, input-response, or request-state fields are rejected.
7. Each tool constructs a fresh immutable `ToolRequest` from server-controlled
   gateway/agent/session/workspace context and passes it to `ToolExecutor` with
   a configured execution deadline (default five seconds). The executor alone
   performs authorization and protected filesystem preparation/execution.
8. Tool responses contain closed structured success/error objects. Failure text
   does not include native exception messages, absolute paths, bearer tokens,
   write payloads, or arbitrary client input. Read content is returned only as
   the intended result of an authorized read.

The transport uses MCP Streamable HTTP JSON responses rather than long-lived SSE
responses for the deterministic local demo. This is still the SDK's Streamable
HTTP transport. Stateful sessions remain enabled. At most 16 sessions are accepted
and the SDK session idle timeout is 300 seconds.

Execution deadlines are checked before validation, authorization phases, and the
protected filesystem operation. An outer async response deadline can abandon a
worker-thread wait, but Python cannot preempt or reliably cancel a native filesystem
syscall already running in that thread. A timed-out response is therefore an
ambiguity boundary, not proof that no authorized syscall later completed. Small
bounded local files reduce but do not eliminate this residual risk.

### Internal execution sequence

1. Revalidate the frozen request, including nested models. Check its workspace ID.
2. Reject ambiguous paths and oversized UTF-8 write payloads before native I/O.
3. Derive the resource from trusted workspace state and the validated request.
4. Evaluate `PolicyEngine`; a denial never enters the filesystem runner.
5. Prepare directory/file handles and inspect the actual opened objects.
6. Re-evaluate policy and require the same revision. Recheck file/link metadata.
7. Enumerate or read using the inspected handle, or stage and commit a write.
8. Close per-operation handles and return typed results or a sanitized failure code.

Native operations are serialized per workspace object. The workspace context
manager owns all root/ancestor handles; it must be closed explicitly.
This internal boundary lacks durable audit, tool fingerprints, and write permits,
so its current permitting use is restricted to tests. Those controls are required
before exposing successful calls through a transport.

### Windows handle boundary

The initial backend supports Windows 64-bit native ABI on a local fixed NTFS
volume; actual testing is on Windows 11 x64. Other platforms/filesystems fail
closed with no path-based fallback. Native ABI sizes are checked at import.

The trusted absolute root is opened from its drive root one component at a time.
Each child is opened using `NtCreateFile` with `RootDirectory` set to the held
parent handle and `FILE_OPEN_REPARSE_POINT` set. No untrusted multi-component path
is handed to the native API. Inspection rejects every reparse-point attribute,
non-disk files, multiply linked regular files, and case-sensitive directories.
File metadata and exact stored names are checked through handles.

Directories share reads/writes but exclude delete sharing, preventing ordinary
rename/deletion while held. File data handles exclude all sharing. **Exclusive
file sharing does not prevent Windows hard-link creation.** Handle anchoring and
sharing are useful controls, not a complete local-attacker isolation mechanism.

`list_files` enumerates the directory handle, checks every returned child, and
returns a sorted, nonrecursive tuple of names/types. Unsafe entries or overflow
fail the entire listing. `read_file` reads at most the configured byte limit plus
one, requires a complete read matching inspected size, and decodes strict UTF-8.

Paths use `/`, at most 16 components, at most 255 ASCII characters per component,
and at most 1024 characters overall. `.` is allowed only for listing the root.
Absolute/drive/UNC/device paths, traversal, empty components, backslashes, ADS
colons, reserved DOS devices, wildcards, control characters, percent encodings,
short-name tildes, and trailing-dot/space aliases are rejected. Unicode filenames
are intentionally unsupported; Unicode content is preserved exactly. Windows
requests must match the stored spelling, including case. `.miku-*` names are
reserved for internal staging.

Default limits are 1 MiB per file and 1000 entries per listing. File limits count
UTF-8 bytes, not characters. Existing oversized files cannot be read or replaced.
The tool does not create parent directories.

### Write commit and cleanup

Writes never mutate the requested existing file's data stream. After preparation
and authorization, Miku creates a random 256-bit `.miku-stage-*.tmp` name in the
held parent directory using `FILE_CREATE`. It writes and flushes that private
handle, verifies its type/link count/size, and closes the old target handle.
`NtSetInformationFile(FileRenameInformation)` then commits the staging handle to
one destination name relative to the still-held parent.

If the destination was initially missing, rename must not replace an intervening
file. If it existed, rename replaces that directory entry; it never writes
through a substituted destination symlink/hard link. Target namespace changes
are not a compare-and-swap on the original file identity.

Failures before commit preserve the old target. Cleanup marks the staging file
for deletion by its handle, never by a potentially substituted pathname.
An abrupt process crash or failed cleanup can leave an orphan staging file.
Tools reject its reserved name; a listing containing one fails closed. Cleanup
after a crash is a trusted operator task, not a fourth filesystem tool.

Replacement creates a new file object with parent-inherited security/metadata.
It does not preserve the old file's explicit ACL, alternate streams, encryption,
or other metadata. Use only dedicated synthetic workspaces with controlled
parent permissions. Flush-before-rename is not a guarantee of crash-durable
directory updates or exactly-once execution; a crash after commit can precede
the success response.

### Limits of the boundary

The tests cover concrete rename/substitution races, including a hard link added
after initial checks. They do not prove complete race-safe filesystem isolation.
The workspace must be exclusively managed by Miku under the trusted-host model.
A hostile same-user process can still inspect the directory and race hard-link
creation against staging files; Windows sharing does not provide an atomic
link-count-and-write operation. Existing writable mappings, ACL changes, kernel
filters, hostile volume mappings, and privileged local attackers are not covered.
OS isolation/ACL hardening is required before making stronger claims.

## High-level view

```mermaid
flowchart TD
    A[Deterministic Demo Client / MCP Host] -->|MCP Streamable HTTP| G[Miku MCP Gateway]
    G --> N[Normalize and Validate Request]
    N --> P[Cedar Policy Adapter]
    P -->|Allow| R[Restricted Tool Runner]
    P -->|Review required by Miku workflow| Q[Pending Approval Store]
    P -->|Deny or evaluation error| D[Reject]
    T[Miku Textual TUI] <-->|Local authenticated control API| Q
    T -->|Approve exact request| Q
    Q --> B[One-time Permit Broker]
    B --> R
    R --> W[Disposable Workspace]
    G --> L[SQLite Audit Log]
    B --> L
    R --> L
```

## Process model

Miku has two user-facing processes:

1. **Gateway service:** serves MCP over local Streamable HTTP and exposes a separate, authenticated operator/control interface for the TUI. It is bound only to `127.0.0.1` in the MVP.
2. **Operator TUI:** a separate Textual process that connects to the local control interface to inspect requests, approve/reject pending operations, inspect policies, and view audit events.

The deterministic demo client is a third process. It connects as an MCP client and runs fixed scenarios.

### Why not stdio for the first TUI demo?
MCP stdio transport uses the process's standard input/output for protocol messages. A full-screen TUI also needs terminal input/output. They must not compete for the same streams. A local Streamable HTTP gateway allows the TUI and demo client to connect independently. A future headless stdio mode can be considered separately.

## Request lifecycle

1. Receive MCP call; authenticate/identify the local client/session context as supported by the MVP transport.
2. Resolve the tool from Miku's registered catalog; reject unknown tools.
3. Validate arguments against the tool's typed schema.
4. Normalize arguments deterministically. Reject unsupported values and ambiguous paths.
5. Compute the tool-definition fingerprint and compare it with the reviewed/pinned fingerprint.
6. Build Cedar principal/action/resource/context values from trusted gateway state, not from model-supplied claims.
7. Evaluate Cedar. Any evaluation or configuration error fails closed.
8. Apply Miku's review workflow for the action class requiring approval. Cedar's result remains Allow/Deny; `REVIEW` is a gateway workflow state, not a Cedar decision.
9. For review-required calls, store the exact normalized request and display a safe preview in the TUI.
10. On approval, create a one-time permit tied to the request context. Approval does not execute the tool by itself.
11. Immediately before the side effect, revalidate policy and request binding, atomically consume the permit if required, and invoke the restricted runner.
12. Record decision and outcome in SQLite. Return a minimal result to the MCP client.

## Main modules (suggested)

```text
src/miku/
  app.py                 # composition and lifecycle
  config.py              # validated settings
  domain/
    models.py            # request, decision, permit, audit types
  mcp_server/
    server.py            # official MCP SDK integration
    tools.py             # MCP tool registration
  policy/
    interface.py         # PolicyEngine protocol
    deny.py              # DenyAllPolicyEngine (production)
    cedar.py             # isolated cedarpy adapter (implemented, test-composed only)
    miku.cedarschema     # Cedar entity/action schema (implemented)
    policies.cedar       # production policy set (future; tests use tests/fixtures/cedar)
  authorization/
    service.py           # orchestration of policy decisions
    permits.py           # approval and single-use permit lifecycle
  workspace/
    sandbox.py           # workspace path validation and file operations
  integrity/
    fingerprints.py      # tool definition/schema fingerprinting
  storage/
    database.py          # SQLite setup and migrations
    repositories.py      # persistence operations
  control_api/
    app.py               # local operator API
    auth.py              # local operator authentication
  tui/
    app.py                # Textual application
    screens/              # dashboard, requests, approvals, policies, audit
  demo/
    client.py              # deterministic MCP client scenarios
    scenarios.py

tests/
  unit/
  integration/
  security/
```

The exact structure may evolve, but keep policy, permit, workspace, and protocol concerns separated.

## TUI views
- **Overview:** service status, counters, active sessions, recent decisions.
- **Requests:** chronological request stream with tool, agent/session, resource, policy result, and reason.
- **Approvals:** pending request details; explicit approve/reject actions; exact arguments displayed with safe redaction.
- **Policies:** list active Cedar policy files, schema validation status, policy revision/fingerprint. Editing policies is out of MVP unless validation and atomic activation are implemented.
- **Audit:** filterable events for requests, decisions, approvals, permit issuance/consumption, execution, and errors.
- **Tools:** registered tools, input schemas, current fingerprints, and integrity status.

## Local service security
- Bind to `127.0.0.1`, never `0.0.0.0`, in the MVP.
- Generate a random operator token at startup or through a secure local setup flow; do not hardcode it.
- Keep the token out of logs and TUI output. Prefer OS-protected local storage or process-environment handoff; document the MVP limitations.
- Validate Host and Origin; do not enable wildcard CORS.
- Protect the operator/control API separately from MCP tool requests.
- Use request size/time limits and strict input models.
- Do not expose remote access or assume loopback alone is authentication.

## Failure behavior
Any unavailable database, invalid policy bundle, unrecognized tool fingerprint, malformed arguments, path-validation error, permit mismatch, or internal policy exception blocks the protected side effect and produces a sanitized audit event.

Before any milestone enables successful protected calls, it must supply the minimal
integrity and durable audit controls required above. Milestone 6 expands and hardens
those controls; it is not permission to postpone them while enabling execution.
