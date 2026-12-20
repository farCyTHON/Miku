# Milestone 3.3 — Pre-Milestone 4 Security Hardening

Date: 2026-12-12. Scope: resolve the findings of the independent pre-Milestone 4
readiness audit and restore a green suite. **Milestone 4 has not started.** No
permits, approvals, durable audit, tool fingerprints or operator control plane were
added. Production still composes `DenyAllPolicyEngine`.

## Baseline

| Item | Value |
|---|---|
| Branch | `main` (tracking `origin/main`, in sync) |
| HEAD | `d691d37c2dbc75596c27fe689a7aff4df9984407`, merge of PR #1 |
| Merge parents | `73b87be` (Milestone 2), `1bf4627` (Milestone 3.2) |
| Merge tree | identical to `1bf4627` |
| Working tree | clean |
| Suite at baseline | 647 collected: 640 passed, **1 failed**, 6 skipped |

The failure was `tests/unit/test_cedar_policy_engine.py::test_bundle_files_are_bounded_and_strict`
(file-loaded and in-memory revisions differed).

## Findings and resolutions

| Audit finding | Severity | Resolution | ADR |
|---|---|---|---|
| Revision depends on CRLF/LF checkout | Medium | Line-ending canonicalization before parse and hash | ADR-031 |
| Non-ASCII bearer token returns HTTP 500 | Medium | Token grammar; candidates rejected before `compare_digest` | ADR-032 |
| SDK-private session access has no canary | Low | Single accessor plus end-to-end canary | ADR-033 |
| Direct imports declared only transitively | Low | Declared in `pyproject.toml`, enforced by test | ADR-034 |
| ADR-026 contradicts Git history | Low | ADR-026 amended with the verified merge facts | ADR-026 |
| No permit gate when a policy allows | Critical for M4 | Documented as a Milestone 4 requirement; not implemented | ADR-035 |

### 1. Cedar revision canonicalization (ADR-031)

Root cause: with `core.autocrlf=true`, the fixture and schema are LF in Git and
CRLF in the worktree. `from_files` decoded bytes exactly, while
`default_schema_text()` used text mode, which translates newlines.

`src/miku/policy/cedar.py`:

- `canonical_bundle_text(text)`: CRLF becomes LF, then any remaining bare CR
  becomes LF. Nothing else changes.
- `_decode_bundle_bytes`: strict UTF-8 decode, then canonicalization. Both
  `from_files` and `default_schema_text()` (now read as bytes) use it.
- `CedarPolicyBundle.__post_init__` stores string fields in canonical form.
  Non-strings are left for the engine to reject, as before.
- `CedarPolicyEngine` parses, validates, checks literals and hashes one canonical
  text, so the revision describes exactly what is enforced.
- `compute_policy_revision` canonicalizes its inputs (idempotent) and adds
  `"text": "miku-text-lf/1"` (`TEXT_CANONICALIZATION`) to the payload.

The revision still covers the binding version, cedarpy version, Cedar engine
version, canonical schema and canonical policies. Revisions computed before M3.3
differ because the payload changed; none had been persisted.

### 2. Bearer-token validation (ADR-032)

Miku has no token generator. The tested and documented generation is
`secrets.token_urlsafe(32)` (43 characters of `[A-Za-z0-9_-]`), and the README
placeholder uses the same alphabet. The grammar is therefore
`[A-Za-z0-9_-]` with length 32 to 512, plus the existing 16-distinct-character
check for configured tokens.

- `miku.config.is_bearer_token_syntax` is the single grammar check.
- `Settings` rejects configured tokens outside it at load, without echoing them.
- `LocalBearerTokenVerifier` refuses a malformed configured token at construction,
  returns `None` (HTTP 401) for any candidate outside the grammar *before*
  comparison, and compares valid candidates as ASCII bytes with
  `hmac.compare_digest`.

### 3. MCP SDK session-ID canary (ADR-033)

- `miku.gateway.server.sdk_transport_session_id(ctx)` is the only SDK-private
  access, documented in place. Any unexpected shape returns `None`, and the call
  then fails closed with `policy_error`.
- `tests/security/test_mcp_session_canary.py` (under the default `testpaths`, so it
  always runs) uses the real SDK over raw HTTP: it initializes, reads the issued
  `Mcp-Session-Id`, calls `list_files`, and requires that both policy evaluations
  saw exactly that session ID. A tampered ID after a real session gets HTTP 404
  with no policy call. It also checks `mcp==2.3.0` in `pyproject.toml` and as the
  installed version.
- Mutation check (scratch pytest plugin outside the repository): replacing the
  accessor with "attribute missing" and with "returns a client-chosen value" each
  made the canary fail with an explicit message.

### 4. Direct dependencies (ADR-034)

AST scan of `src/miku` mapped every non-stdlib import to its distribution:
`pydantic`, `mcp` (including `mcp.types`, shipped by `mcp`), `cedarpy`, `anyio`,
`starlette`, `uvicorn`, `httpx2`. The last four were added:

```toml
"anyio>=4.16.0,<5", "starlette>=1.10.0,<2", "uvicorn>=0.55.0,<1", "httpx2>=2.17.0,<3"
```

`uv lock` changed only Miku's own metadata in `uv.lock`; no resolved package
version changed. `tests/security/test_runtime_dependencies.py` enforces the rule.

### 5. Documentation reconciliation

ADR-026 now records that PR #1 is in local merge history (`d691d37`, tree equal to
`1bf4627`), that the canonical model is `WorkspaceResource` / `DirectoryResource` /
`FileResource` (never `DirectoryResource(".")`), and that the three Milestone 2.1
items were absent at that commit and are ported by this milestone. The merge
commit itself is not treated as evidence of integration.

## Tests added

| File | Tests | Covers |
|---|---|---|
| `tests/unit/test_cedar_revision_canonicalization.py` | 24 | LF/CRLF/bare-CR/mixed schema and policy files; in-memory bundles; engine parses canonical text; content, schema, comment and whitespace changes still change the revision; malformed UTF-8 in policy and schema files |
| `tests/unit/test_bearer_token.py` | 55 | generated tokens accepted; non-ASCII, whitespace, unsupported characters, length bounds, non-strings rejected; no echo; malformed candidates never reach `compare_digest`; valid candidates compared as bytes |
| `tests/security/test_mcp_gateway_transport.py` | +3 | non-ASCII bearer over a raw socket is 401 (Latin-1 and UTF-8 bytes); whitespace and unsupported characters are 401; valid and missing tokens over a raw socket |
| `tests/security/test_mcp_session_canary.py` | 4 | session-ID canary, tampered session, accessor fail-closed shapes, SDK pin |
| `tests/security/test_runtime_dependencies.py` | 3 | direct-import declaration, audited packages, lockfile agreement |

No existing test was removed or weakened. The previously failing test passes
unchanged.

## Verification

Run from the repository root on Windows 11 x64, CPython 3.14.6, uv 0.13.12:

```bash
.miku-data/tooling/Scripts/uv.exe lock
.miku-data/tooling/Scripts/uv.exe lock --check
.miku-data/tooling/Scripts/uv.exe sync --locked --group compatibility --python .venv/Scripts/python.exe
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility ruff format --check .
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility ruff check .
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility mypy src
.miku-data/tooling/Scripts/uv.exe run --locked --group compatibility pytest tests -q -rs -p no:cacheprovider
```

| Gate | Result |
|---|---|
| `uv lock --check` | Resolved 51 packages; lockfile current |
| Ruff format | 71 files already formatted |
| Ruff lint | All checks passed |
| mypy (strict) | No issues in 24 source files |
| pytest | **736 collected: 730 passed, 0 failed, 6 skipped** |

The task anticipated 641 passed / 6 skipped for the original 647 tests. All 647
original tests now give 641 passed and 6 skipped; the extra 89 passes are the new
tests listed above.

**Skipped (not passed):** six Windows symlink cases in
`tests/security/test_workspace.py` (`WinError 1314`: the account lacks
`SeCreateSymbolicLinkPrivilege` and Developer Mode is off). Windows settings were
not changed. To verify manually, enable Developer Mode or grant the privilege and
rerun `pytest tests/security/test_workspace.py -rs`.

**Clean install** (scratch directory outside the repository): `uv build`
produced the wheel and sdist; a new venv received only `uv export --locked
--no-dev --no-emit-project` requirements and then the wheel with `--no-deps`.
`uv pip check` reported all packages compatible. The installed metadata lists all
seven direct requirements. `miku.gateway.server`, `miku.demo.client`,
`miku.server_cli` and `miku.policy.cedar` import; textual and pytest are absent.
`miku` exits 0 with `deny_all`; `miku-server` and `miku-demo-client` without
`--config` exit 2.

**Live production smoke test** (installed entry points, random
`token_urlsafe(32)` token, scratch config deleted afterward): discovery returned
the three tools; `list_files`, `read_file` and `write_file` returned
`policy_denied`; traversal returned `invalid_path`; a raw non-ASCII bearer
request returned `HTTP/1.1 401 Unauthorized`; the workspace stayed empty and the
server log had no traceback.

## Production remains deny-by-default

`miku.app.create_policy_engine()` returns `DenyAllPolicyEngine`;
`miku.server_cli` builds `ToolExecutor(workspace)` with no policy argument; no
setting selects a policy engine; production entry points import no Cedar module.
`tests/security/test_production_composition.py` passes unchanged.

## Remaining Milestone 4 prerequisites

1. **Permit gate in `ToolExecutor` (ADR-035).** A policy Allow alone currently
   executes writes in permitting test compositions.
2. Versioned canonical request format and hash (`EXECUTION_PERMITS.md`).
3. Decide which resource identity a permit binds: exact spelling, `pathKey`,
   resource type, or all of them.
4. Durable permit store: schema, transactions, atomic single-use consumption,
   expiry, revocation, restart behavior.
5. Placement of consumption relative to the staged-write commit.
6. Storage and redaction of pending write content.
7. Operator authentication separate from the MCP bearer token, and the
   Milestone 4/5 sequencing of the approval surface.
8. Tool-definition fingerprints and durable audit before any non-deny-all
   composition (implementation-plan sequencing constraint).
9. Manual run of the six symlink tests in a privileged Windows environment.

## Residual limits

- The session canary covers `mcp==2.3.0` only.
- The bearer token is a static local secret: no rotation, expiry or operator
  separation.
- All earlier Milestone 1 to 3.2 limitations still apply.
