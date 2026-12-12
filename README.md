# Miku

**A policy-enforcing MCP tool gateway with intent-bound, one-time execution approvals.**

Miku is being built to sit between an MCP client and a small set of protected tools. The planned gateway evaluates requests against deterministic Cedar authorization policies, requires human approval where appropriate, binds approvals to exact actions, and executes only inside a dedicated workspace.

**Current status: Milestone 3 Cedar policy engine.** Three restricted filesystem operations are exposed through authenticated loopback MCP transport. A validated, fail-closed Cedar adapter (`CedarPolicyEngine`) exists, but the shipped gateway still uses the deny-all policy: Cedar is exercised only by tests and explicit test compositions. MCP connectivity is not permission to execute filesystem operations. No approval permits, durable audit, tool fingerprints, TUI, or externally reachable listener is implemented.

> Miku is not an AI agent and does not try to detect every prompt injection. It limits the impact of unsafe or manipulated tool requests by enforcing permissions outside the model.

## Planned MVP at a glance

- **Protocol:** MCP, using the official Python SDK v2.
- **Policy language:** Cedar, accessed through an isolated adapter. `cedarpy` is a community binding and must be compatibility-tested before adoption.
- **Runtime:** Python 3.11+.
- **Terminal interface:** Textual TUI.
- **Storage:** SQLite for requests, approvals, permits, and audit records.
- **Protected tools:** `list_files`, `read_file`, and `write_file`, all restricted to a disposable workspace.
- **Demo client:** A deterministic MCP client that runs safe, review-required, and malicious scenarios. No LLM or autonomous agent is required.
- **Initial transport:** Streamable HTTP on `127.0.0.1` so the MCP client and separate TUI can use the local service without competing for stdio.

## What makes Miku distinctive?

Its central feature is an **intent-bound execution permit**. Human approval is not a blanket permission to use a tool. It authorizes one exact normalized call, tied to its tool identity, argument hash, client/session, workspace, policy version, and expiry. The permit is consumed atomically at most once. Changing the arguments or replaying the permit must fail.

## First successful demo

1. Start Miku in local mode.
2. Open the Miku TUI in another terminal.
3. Run the deterministic demo client.
4. Show a read request allowed by policy.
5. Show a write request waiting for human approval.
6. Approve the exact request in the TUI and show it execute.
7. Attempt an out-of-workspace read, modified-argument approval, and permit replay; show each denied.
8. Open the audit view and explain the decision trail.

See `docs/DEMO_RUNBOOK.md`.

## Start here with Codex

1. Open this repository in Codex.
2. Ensure `AGENTS.md` is at the repository root.
3. Ask Codex to read `AGENTS.md` and the source-of-truth documents listed there.
4. Use `BUILD_WITH_CODEX.md` as the initial task prompt.
5. Have Codex implement only the first milestone, run tests, and report results before proceeding.

## Project status

Milestone 0 provides an installable `src/miku` package, strict typed models, explicit TOML configuration, allowlisted JSON diagnostics, a `PolicyEngine` protocol, and a tested placeholder that always denies. The distribution name is `miku-gateway`; the Python package and status command are `miku`.

Milestone 1 adds `ToolExecutor` and a Windows/local NTFS workspace backend for
`list_files`, `read_file`, and `write_file`. Filesystem paths are opened
component-by-component relative to held native handles. Writes use private
staging files and a handle-relative rename.

Milestone 2 adds the official MCP Python SDK v2 Streamable HTTP gateway and a
fixed demo client. The gateway validates bearer authentication, exact loopback
Host/Origin values, request size, and strict raw tool arguments. It derives
identity and session context only from server-controlled authentication/SDK
state. Production composition still injects no permitting policy: every valid
filesystem request is denied. Successful MCP filesystem behavior is verified
only in isolated tests using an explicit policy fixture through `ToolExecutor`.

Milestone 3 adds `CedarPolicyEngine` (cedarpy 4.12.2), the packaged Cedar schema
(`Agent`, `Workspace`, `Directory`, `File`), directory-aware `list_files`
resources, and a SHA-256 policy revision. Production still composes
`DenyAllPolicyEngine`.

Milestone 3.1 remediates the independent Milestone 3 security audit. Cedar name
matching is now case-insensitive through a `pathKey` attribute, the policy revision
covers the Cedar engine version, and incompatible schemas fail at load. See
[Milestone 3.1](docs/MILESTONE_3_1.md). Milestone 3.2 rejects action hierarchies,
unlinked templates and malformed workspace literals ([Milestone 3.2](docs/MILESTONE_3_2.md)).

Milestone 3.3 hardens the gateway before Milestone 4: policy revisions no longer
depend on CRLF/LF checkouts, malformed or non-ASCII bearer tokens get HTTP 401
instead of HTTP 500, the SDK session-ID accessor has a compatibility canary, and
direct runtime dependencies are declared. Production is still deny-all. See
[Milestone 3.3](docs/MILESTONE_3_3.md).

Approvals/permits, durable audit, tool fingerprints, the operator control plane,
and the TUI remain future work. See
[Milestone 3.1 remediation](docs/MILESTONE_3_1.md), [Milestone 3 verification](docs/MILESTONE_3.md),
[Milestone 2 verification](docs/MILESTONE_2.md),
[Milestone 1 verification](docs/MILESTONE_1.md), [Milestone 0 verification](docs/MILESTONE_0.md),
[decisions](docs/DECISIONS.md), and the [implementation plan](docs/IMPLEMENTATION_PLAN.md).

## Development setup

The commands below were verified in Git Bash on Windows 11 x64 with CPython 3.14.6. Python 3.11+ is declared; other Python versions and operating systems have not yet been tested. Run these commands at the repository root. Paths containing spaces must remain quoted.

Bootstrap the pinned package manager locally; this avoids changing global Python packages:

```bash
python -m venv .miku-data/tooling
.miku-data/tooling/Scripts/python.exe -m pip install --disable-pip-version-check uv==0.13.12
.miku-data/tooling/Scripts/uv.exe sync --locked --group compatibility --python "C:/Python314/python.exe"
```

The interpreter path above is specific to the verified host. Select an installed supported interpreter on another host. On POSIX, virtual-environment executables live under `bin/` instead of `Scripts/`.

`uv.lock` records exact versions and artifact hashes. The `dev` group contains pytest, Ruff, and mypy. Runtime dependencies are Pydantic, the official `mcp==2.3.0` SDK, and `cedarpy==4.12.2` (a community, not official, Cedar binding imported only by `miku.policy.cedar`). The optional `compatibility` group contains Textual solely for upstream dependency probes.

## Foundation status command

```bash
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility miku
```

Expected stdout:

```json
{"status": "foundation_only", "policy": "deny_all", "execution_enabled": false}
```

Diagnostics are JSON lines on stderr. `python -m miku` provides the same behavior when using an installed environment. Neither command creates a workspace or state directory.

Configuration is optional and explicit: pass `miku --config path/to/config.toml`. The supported top-level fields are:

```toml
host = "127.0.0.1"
port = 8765
log_level = "INFO"
workspace_root = "workspace"
state_dir = "state"
# Required only for miku-server/miku-demo-client; use a unique random secret.
# mcp_bearer_token = "replace-with-at-least-32-nonrepetitive-characters"
# mcp_max_request_bytes = 1200000
# mcp_execution_timeout_seconds = 5
```

Relative directory settings resolve against the configuration file's parent. With no configuration, the defaults are `.miku-data/workspace` and `.miku-data/state` beneath the current directory. Missing explicit files, invalid TOML, unknown fields, non-loopback hosts, and overlapping workspace/state locations fail startup with exit code 2 and a sanitized diagnostic. There is no environment-variable configuration or authorization bypass setting.

Domain paths remain candidate strings until `ToolExecutor` validates them. The
internal backend requires a dedicated existing directory on local NTFS. It rejects
links, ambiguous Windows names, and unsupported platforms rather than falling back
to pathname checks. Its default file limit is 1 MiB of UTF-8 bytes and listing limit
is 1000 entries. See the architecture for exact path rules and handle lifetimes.

## Local MCP gateway and deterministic client

Create a unique random bearer token and place it in an explicit, operator-protected TOML file. Do not commit that file.
Tokens must be 32 to 512 URL-safe characters (`A-Z a-z 0-9 _ -`) with at least 16
distinct characters; generate one with
`python -c "import secrets; print(secrets.token_urlsafe(32))"`.
Then run:

```bash
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility miku-server --config path/to/server.toml
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility miku-demo-client --config path/to/server.toml
```

The server binds only `127.0.0.1` and serves `/mcp` using Streamable HTTP JSON
responses. The client is deterministic; it is not an autonomous agent. Under
the shipped composition it should display structured `policy_denied` results for
valid filesystem requests. That is the expected safe outcome, not a malfunction.
Do not edit application code or configuration to make the demo permissive.

## Quality checks

```bash
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility ruff format --check .
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility ruff check .
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility mypy src
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility mypy --platform win32 src
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility pytest tests -q
```

The explicit `tests` argument remains the full-tree quality gate. Plain pytest uses
the unit, integration, security, and compatibility directories, so it selects the
same test files without unintended collection outside `tests/`. Tests use synthetic
data and temporary directories. Actual Windows symlink tests require symlink
privilege or Developer Mode; skipped cases are reported as untested coverage.

`docs/MILESTONE_3.md` records current test results and security limitations. SQLite
audit, permits, production Cedar enablement, the operator control plane, and the TUI
are not implemented. The filesystem layer is not a hardened OS sandbox: hostile
local mutations, staging-file hard-link races, and complete crash isolation are
not covered. Replacement inherits parent metadata/permissions; use synthetic,
exclusively managed workspaces rather than sensitive existing files.

## Reference documentation

- Official MCP Python SDK: https://py.sdk.modelcontextprotocol.io/
- MCP Python SDK repository: https://github.com/modelcontextprotocol/python-sdk
- Cedar policy language: https://docs.cedarpolicy.com/
- Cedar engine repository: https://github.com/cedar-policy/cedar
- Community Cedar Python bindings (`cedarpy`): https://pypi.org/project/cedarpy/
- Textual documentation: https://textual.textualize.io/
- OWASP MCP Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html
