# Implementation Plan

Build one milestone at a time. Each milestone has an exit gate; do not move forward merely because code compiles.

## Milestone 0 — Repository and design validation
- Inspect environment and OS; verify Python 3.11+ and package manager.
- Verify current MCP Python SDK v2 API and Textual compatibility.
- Smoke-test `cedarpy` on the actual platform/Python version; record version and Cedar engine version.
- Confirm local Streamable HTTP and separate TUI/control interface design.
- Create package skeleton, quality tooling, and decision log.

**Exit gate:** clean install in a new virtual environment; architecture and dependency choices documented; no application features falsely claimed complete.

**Implemented foundation (2026-12-03):** package/dependency setup, configuration,
structured diagnostics, typed request/resource/decision models, `PolicyEngine`,
and tested deny-by-default composition. Upstream dependency probes do not constitute
Cedar, MCP, or TUI integration. See `MILESTONE_0.md` for verification and limitations.

## Milestone 1 — Workspace and tool execution boundary
- Create disposable demo workspace with seeded synthetic files.
- Implement strict path validation and safe filesystem operations.
- Implement only `list_files`, `read_file`, and `write_file`.
- Reject absolute paths, traversal, symlinks, and workspace escapes.
- Add unit and adversarial tests.
- Keep the shipped application deny-by-default until the required authorization,
  integrity, audit, and approval controls are available. Exercise successful
  filesystem behavior through explicitly scoped test fixtures; do not introduce
  a runtime allow-all switch.
- On Windows, cover junctions/reparse points, hard links, drive-relative and UNC
  paths, device names, alternate data streams, and trailing-dot/space aliases.
  Define and test concurrency assumptions; path resolution alone is not atomic
  protection against external filesystem mutation.

**Exit gate:** tests prove no path escape for traversal, symlink, absolute path, and malformed inputs; tools can only touch the demo workspace.

**Milestone 1 implementation (2026-12-03):** the internal execution boundary and
three operations are implemented for Windows 64-bit/local NTFS. Tests seed
disposable synthetic workspaces through the same authorization boundary.
Application composition remains deny-by-default. See `MILESTONE_1.md` for exact
verification and limitations. Actual symlink cases could not run on this account;
they remain an explicit gap, not a passed security check. Complete isolation
against a hostile concurrent local filesystem mutator has not been established.

## Milestone 2 — MCP server and deterministic client
- Implement the protected MCP server using the current official Python SDK v2.
- Run over local Streamable HTTP bound to `127.0.0.1`.
- Add registered client identity/session handling appropriate to local MVP.
- Add deterministic demo MCP client and fixed scenarios.

**Exit gate:** standard MCP tooling can discover and call all three tools; all calls pass through one execution boundary.

**Milestone 2 implementation (2026-12-03):** the official MCP Python SDK v2.3.0
gateway runs Streamable HTTP on exact `127.0.0.1:port` configuration with bearer
authentication, server-owned session identity, strict raw `tools/call` validation,
Host/Origin checks, body-size limits, session limits, and execution deadlines. The
fixed demo client discovers tools and runs list/read/write/unauthorized scenarios.
Production composition still uses `DenyAllPolicyEngine`; successful MCP filesystem
execution exists only in isolated injected-policy tests. MCP connectivity is not
authorization. See `MILESTONE_2.md` for exact verification, limitations, and the
inherited Milestone 1 filesystem caveats. Cedar integration has not begun.

## Milestone 3 — Cedar authorization
- Implement `PolicyEngine` protocol and Cedar adapter.
- Define Cedar schema, policies, fixture entities, and context construction.
- Validate the policy bundle at startup and before activation.
- Fail closed on policy error or missing attributes.
- Test allow and deny cases.

**Exit gate:** policies, not hardcoded Python conditionals, decide authorization; tests cover positive, negative, and malformed policy cases.

**Milestone 3 implementation (2026-12-03):** `CedarPolicyEngine` (cedarpy 4.12.2,
community binding) validates the schema, the adapter binding, and the policies
before it can be used. It builds entities only from trusted, validated state and
denies on Deny, NoDecision, any diagnostic error, or any exception. Its SHA-256
revision covers the schema, the policies, and the binding version. The missing
directory-aware `list_files` prerequisite was implemented locally (ADR-020).
Production still composes `DenyAllPolicyEngine` (ADR-022). See `MILESTONE_3.md`.

**Milestone 3.1 audit remediation (2026-12-03):** Cedar name matching is
case-insensitive through `pathKey`, and case-sensitive policies are rejected at
load (M3-01). The revision includes the cedarpy and Cedar engine versions (M3-03).
Incompatible schemas fail at load (M3-02). The resource model is canonical
(M3-10, ADR-026). Production is still deny-all. See `MILESTONE_3_1.md`.

**Milestone 3.2 (2026-12-03):** schema action hierarchies, unlinked templates and
malformed workspace literals are rejected at load; engine state is set once
(ADR-027 to ADR-030). See `MILESTONE_3_2.md`.

**Milestone 3.3 pre-Milestone 4 hardening (2026-12-12):** policy revisions are
line-ending canonical (ADR-031); bearer tokens follow a URL-safe ASCII grammar and
malformed input is HTTP 401 instead of 500 (ADR-032); the SDK-private session
accessor is isolated and pinned by a canary (ADR-033); direct runtime dependencies
are declared (ADR-034); ADR-026 now records the real merge history. The suite is
green again. Production is still deny-all. See `MILESTONE_3_3.md`.

## Milestone 4 — Approval queue and permits
- Add pending review state for writes.
- Implement canonical request serialization and request hash.
- Implement short-lived opaque permits, stored secret hashes, atomic consumption, revocation, and replay protection.
- Re-evaluate required context immediately before execution.
- **Prerequisite (ADR-035):** `write_file` must require a fresh policy Allow *and*
  atomic consumption of a valid permit inside `ToolExecutor`. A policy Allow alone
  must never execute a write. Production stays deny-all until permits, durable
  audit and tool fingerprints are all in place.
- Decide before coding: canonical request format and version; which resource
  identity a permit binds (exact spelling, `pathKey`, resource type); storage and
  redaction of pending write content; permit store, transactions and restart
  behavior; where consumption sits relative to the staged-write commit; operator
  authentication separate from the MCP bearer token.

**Exit gate:** exact approval succeeds; changed args, session, workspace, policy revision, tool fingerprint, expired permit, and replay all fail; concurrent consume test proves at most one winner.

## Milestone 5 — Textual TUI and local control plane
- Implement separate authenticated local operator/control API.
- Implement Overview, Requests, Approvals, Policies, Tools, and Audit screens.
- Show exact operation details safely; escape terminal control sequences in untrusted values.
- Bind service to loopback only; validate Host/Origin; no wildcard CORS.

**Exit gate:** live demo client requests appear in TUI; operator can approve/reject a pending write; no protocol/TUI stdio conflict.

## Milestone 6 — Integrity, audit, and hardening
- Fingerprint tool name, description, input schema, output schema, and version-relevant metadata.
- Block invocation on unexpected fingerprint drift.
- Add audit events for every request/decision/approval/permit/execute/error.
- Redact secrets and avoid logging file content.
- Add size/time limits and database migration strategy.

**Exit gate:** tool drift blocks; audit explains each decision; secret canary tests show no leaks.

**Sequencing constraint:** introduce the minimal integrity and durable audit
prerequisites before earlier milestones enable protected execution. This milestone
then expands coverage, presentation, migrations, and hardening. A diagnostic JSON
logger does not satisfy the durable-audit requirement.

## Milestone 7 — Evaluation and classroom demo
- Run all functional and security tests.
- Add a small benchmark for policy evaluation and end-to-end request overhead.
- Record baseline and protected-path latency separately.
- Run the exact demo script from a clean environment.
- Document limitations and reproducibility details.

**Exit gate:** repeatable demonstration, test report, benchmark methodology, and honest limitations.

## Priority rule
If time is limited, complete Milestones 1–5 with strong tests before adding optional polish. A simple, proven security boundary is better than a feature-rich but unverified TUI.
