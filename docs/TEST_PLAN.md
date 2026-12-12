# Test Plan

## Milestone 4.0.1 coverage (independent-audit remediation)

- `tests/unit/test_security_model_copy_guard.py` parses production Python source
  and rejects validation-bypassing `model_construct()` or `model_copy(update=...)`
  calls. Adversarial uses remain test-only.
- `tests/unit/test_permit_intent.py` documents that such copies can violate intent,
  boot-state, and binding invariants, while normal revalidation rejects them.
- `tests/unit/test_canonical_mj1.py` checks exact runtime tag types for
  `tagged_sha256`, unsupported tags, and the complete closed tag set.
- `tests/compatibility` is part of ordinary pytest collection through `testpaths`;
  `pytest tests` remains the explicit full-tree quality gate.

## Milestone 3.3 coverage (pre-Milestone 4 hardening)

- `tests/unit/test_cedar_revision_canonicalization.py`: one revision for LF, CRLF,
  bare-CR and mixed schema/policy files and in-memory bundles; the engine parses
  the canonical text; content, schema, comment and whitespace edits still change
  the revision; malformed UTF-8 fails closed.
- `tests/unit/test_bearer_token.py` and `tests/security/test_mcp_gateway_transport.py`:
  token grammar for configured and presented tokens; malformed input never reaches
  `hmac.compare_digest`; non-ASCII, whitespace and unsupported bearer values get
  HTTP 401 over a raw socket; no token in any error.
- `tests/security/test_mcp_session_canary.py`: the trusted session ID equals the
  server-issued `Mcp-Session-Id` under `mcp==2.3.0`; tampered IDs are rejected.
- `tests/security/test_runtime_dependencies.py`: every third-party import in
  `src/miku` is a direct dependency and recorded in `uv.lock`.

## Milestone 3.1 coverage (audit remediation)

- `tests/security/test_case_insensitive_policy.py` runs the real `ToolExecutor`,
  `CedarPolicyEngine` and NTFS backend. It covers the following, and each denial
  compares byte snapshots of the workspace and the outside directory:
  - secret-name writes and reads in every spelling (`secret`, `SECRET`, mixed);
  - unrelated names, which stay allowed and keep their spelling;
  - case-insensitive directory forbids, against a directory stored as `Private`;
  - parent, sibling and prefix isolation with case variants;
  - backend refusal of a spelling that differs from the stored name;
  - load-time rejection of the pre-3.1 `resource.path` policy style.
- `tests/unit/test_path_key.py` checks the key function. On Windows it also checks
  that key equality equals `CompareStringOrdinal` ignore-case equality on the
  grammar, and that real NTFS name resolution never goes beyond key equality.
- `tests/unit/test_cedar_hardening.py` covers:
  - the policy normalization check;
  - entity IDs, `path`/`pathKey` attributes and parent edges;
  - revision changes for each of the five inputs;
  - `engine_unverified` on any version or SBOM mismatch, with the constants pinned
    to `pyproject.toml`, `uv.lock` and the native binary;
  - 17 incompatible schemas rejected at load;
  - a forbid that errors at runtime alongside an Allow.

Mutation checks are listed in `MILESTONE_3_1.md`.

## Milestone 3 coverage

- `tests/unit/test_cedar_policy_engine.py` uses real Cedar to cover Allow,
  explicit and implicit Deny, NoDecision (from a schema that requires extra
  context), and Allow together with a runtime evaluation error (integer overflow
  in a validated policy). It also covers malformed or missing principal, context
  and resource; resources not derived from the request; unknown actions and
  action/resource mismatches; invalid or incompatible schemas; invalid policies;
  directory-scoped listing, root-only, and parent/sibling/child isolation;
  cross-workspace denial; revision stability and change; bounded strict file
  loading; and injected cedarpy exceptions and unexpected result shapes.
- `tests/unit/test_resource_model.py` covers canonical `DirectoryResource` and
  `FileResource` paths and the derivation of root versus subdirectory resources.
- `tests/security/test_cedar_authorization.py` (Windows backend) runs Cedar
  through the real `ToolExecutor` and the real MCP gateway. Each denial compares
  a full byte snapshot of the workspace and the outside directory, and finds no
  change. Traversal never reaches Cedar.
- `tests/security/test_production_composition.py` checks that the app, the
  executor default, and `server_cli.main()` compose `DenyAllPolicyEngine`, that
  there is no policy setting, and that production imports never load `cedarpy`.

The full verified command list is in `MILESTONE_3.md`. Run strict mypy for the
Windows platform as well: `mypy --platform win32 src`.

## Milestone 2 coverage

`tests/integration/test_mcp_gateway.py` starts a real uvicorn Streamable HTTP
service on loopback and uses the official MCP client. It verifies discovery of
exactly `list_files`, `read_file`, and `write_file`; default-deny valid calls;
structured denial results; absence of write side effects; successful write/read/
list behavior only with an injected test policy; server-controlled identity and
one SDK-generated session ID; rejection of extra identity arguments, missing
fields, wrong argument types, and traversal without exposing outside content.

`tests/security/test_mcp_gateway_transport.py` uses raw HTTP requests against the
same real service. It verifies valid loopback initialization, valid exact Origin,
HTTP 401 for missing/wrong bearer tokens, HTTP 403 for invalid Origin, HTTP 421
for invalid Host values, HTTP 413 for oversized bodies, closed malformed-JSON
handling, non-JSON POST rejection, and fabricated-session rejection before any
policy/executor invocation.

`tests/integration/test_demo_client.py` runs the deterministic client against both
production-style deny-all and isolated injected-policy compositions. It verifies
fixed discovery/list/read/write/unauthorized steps, structured output, no default
write, and successful execution only under the test policy.

`tests/security/test_execution_deadline.py` verifies expired deadlines stop before
policy or filesystem work and invalid deadline values fail closed. CLI tests verify
the MCP server refuses startup without an explicit non-repetitive bearer token of
at least 32 characters. Unit tests cover exact raw `tools/call` shapes, rejection
of task/input-response/request-state extensions, `_meta` pass-through, and server
construction without a token.

These tests use real MCP communication. They do not treat transport success as
authorization. They also do not prove OAuth identity, multi-user session isolation,
complete denial-of-service resistance, or cancellation of a blocked native syscall.

## Milestone 1 coverage

`tests/unit/test_workspace_paths.py` tests the portable grammar and limits.
`tests/integration/test_workspace.py` exercises the three operations through
`ToolExecutor`, including exact UTF-8 bytes, overwrite semantics, nested paths,
sorted listings, denial, policy errors/revocation/revision changes, forged models,
workspace binding, byte limits, invalid encoding, and closed-handle behavior.

`tests/security/test_workspace.py` covers traversal, actual absolute outside
paths, drive/UNC/device paths, ADS, DOS devices, case/short-name aliases, links,
root/ancestor junctions, configuration preserving junctions for rejection,
target substitution, and failures without outside writes.

Race/failure regressions include:

- A policy callback attempts to rename a held parent or remove an open target.
- A new destination appears after preparation; commit must not replace it.
- A junction appears before preparation or at a previously missing target.
- A hard link is added after initial metadata checks; revalidation denies.
- A late hard link to the old target retains old bytes after staged replacement.
- A substituted destination hard link is replaced without modifying its outside inode.
- Partial staging writes and failed commits preserve the old target and clean up staging.
- Orphan staging files cannot be read/written by tools and make listings fail closed.

These are targeted interleavings, not exhaustive concurrent-state exploration.
The test fixture uses a neutral temporary CWD so a native relative-path regression
cannot accidentally target repository files. Permitting policy fixtures exist
only in tests, and successful calls always pass through the application boundary.

Windows symlink tests skip explicitly on error 1314 (privilege unavailable).
Junction and hard-link failures do not silently skip. Unsupported backend platforms
are tested for denial; no positive POSIX filesystem support is claimed.
The full suite retains every Milestone 0 test, including CLI status behavior.
See `MILESTONE_1.md` for exact commands, counts, and remaining gaps.

## Milestone 0 coverage

The implemented tests cover strict configuration, invalid startup, immutable typed
requests, rejection of caller approval fields, unambiguous decision models,
unconditional default denial without filesystem I/O, and secret-safe diagnostic
logging (including additional logging handlers).

CLI integration tests launch the installed module from a temporary directory and
verify that it does not create runtime data. Optional compatibility probes validate
MCP v2 imports/signatures, a headless Textual lifecycle, and the native cedarpy
validation/evaluation contracts. They are not Miku integration features.

The authoritative commands, versions, results, and clean-install procedure are in
`MILESTONE_0.md`. The security and integration scenarios below remain requirements
for later milestones; their absence is not a passed security gate.

## Testing layers

### Unit tests
- Request canonicalization is deterministic and versioned.
- Invalid JSON values and unsupported arguments are rejected.
- Cedar adapter maps inputs and results correctly.
- Policy parse/validation/evaluation failures fail closed.
- Workspace path validation rejects absolute paths, `..`, null bytes, symlink traversal, and malformed paths.
- Tool fingerprints change when any security-relevant definition/schema field changes.
- Permit expiry, revocation, binding, and state transitions are correct.
- Audit redaction removes secrets and does not store tool output contents by default.

### Integration tests
- MCP client discovers and calls `list_files`, `read_file`, and `write_file` through Miku.
- A policy-allowed read executes and returns expected content.
- A write becomes pending and produces no filesystem change before approval.
- An approved exact write executes once.
- Denied requests do not reach the tool runner.
- TUI/control API can list and resolve pending requests without exposing operator tokens.

### Adversarial/security tests
1. `../` traversal and encoded/alternate path forms.
2. Absolute path outside workspace.
3. Symlink to an outside file/directory.
4. Changed argument after approval.
5. Changed tool name after approval.
6. Different agent/session/workspace uses permit.
7. Expired permit.
8. Replayed permit.
9. Concurrent double-consume race.
10. Invalid Cedar policy or missing entity attributes.
11. Tool schema/description fingerprint drift.
12. Host/Origin mismatch and missing/invalid operator token.
13. Malicious README text requests forbidden access; gateway still denies actual tool invocation.
14. Secret canary in arguments/errors does not appear in logs or TUI audit output.

## Required properties
- Denial must have no side effect. Assert filesystem state before and after every denied call.
- Review must have no side effect until a matching permit is consumed.
- Exactly one concurrent permit consumer may proceed.
- Any unexpected exception in an authorization path becomes a sanitized denial, not an allow.
- Tests should verify the path actually executed is the path that was validated and hashed.

## Test reporting
For every milestone, report exact command, platform, Python version, dependency lock revision, number of tests collected/passed/failed/skipped, and any untested threat. Do not summarize a partial test run as “all tests pass.”

## Suggested commands
The implementation agent should establish and document exact commands. Expected families:

```bash
uv sync --dev
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run mypy src
```

Do not add commands to documentation until they have been verified in the repository.
