# Milestone 4.2 — Integrity: Tool Fingerprints, Workspace Instance & Boot Record

Status: implemented, awaiting independent read-only security audit. Uncommitted on
`milestone/m4.2` together with the M3.3–M4.1 working tree.

M4.2 binds every boot to three verified facts: the exact tool contracts the MCP
server advertises and enforces, the exact NTFS workspace-instance pinned by the
workspace handle, and a boot record constructed only from those verified values.
Nothing in this milestone authorizes execution; production remains deny-all.

## 1. Tool contract documents (`miku-tool/1`)

`src/miku/integrity/fingerprints.py` builds one canonical contract document per tool
(`list_files`, `read_file`, `write_file`) containing:

- `v`: `miku-tool/1`;
- `server`: `{"name": "miku-gateway", "version": "0.1.0"}` from `gateway/server.py`;
- `sdk`: `{"package": "mcp", "version": <installed>}` from importlib metadata;
- `advertised`: the complete `Tool.model_dump(mode="json", by_alias=True,
  exclude_none=False)` from the real server's `await server.list_tools()` — all nine
  SDK fields including null-valued optional fields;
- `enforced`: required/allowed arguments (sorted, from `_TOOL_ARGUMENTS`), the
  Pydantic argument-model JSON schema, the Cedar action, the resource kinds derived
  by probing `resource_for` with root and nested shapes, `approval_required` per the
  D-1 decision (write only), and `max_content_bytes` (1048576);
- `implementation`: `{"id": "miku-filesystem", "version": 1}` — manually maintained,
  bumped only in a reviewed security-relevant behavior change.

**Foreign-key embedding (ADR-041).** The spec requires embedding the advertised dump
and the Pydantic schema, whose camelCase keys (`additionalProperties`, `inputSchema`,
…) violate the MJ1 key grammar — a genuine specification contradiction. Rather than
weakening MJ1, foreign subtrees are embedded under the injective, reversible encoding
specified in ADR-041 (`k` prefix, `_` doubling, `_x` for uppercase `X`); keys outside
that alphabet and any float or non-MJ1 scalar fail startup closed. The encoding never
applies to Miku-native documents.

## 2. Fingerprint calculation

- Per tool: `H("miku-tool/1", MJ1(contract))`.
- Set: `H("miku-tool-set/1", MJ1({tool: fingerprint, …}))` over exactly the three
  expected tools. Missing, duplicate or unexpected tools fail closed. Set-derived
  arrays are sorted; no runtime iteration order is depended on; output is
  deterministic across restarts and machines.

Mutation tests prove the fingerprint moves for changes to: description, advertised
input schema, other advertised fields, `_TOOL_ARGUMENTS` required/allowed sets, the
Pydantic model schema, approval flag, SDK version, server name/version,
implementation version, max content size, and resource-kind mapping.

## 3. Trusted manifest

`src/miku/integrity/tool_manifest.json` is static trusted package data holding the
expected per-tool and tool-set fingerprints (`"v": "miku-tool-manifest/1"`). It is
generated during development, never at runtime; runtime mismatch fails startup.
`verify_manifest` requires exact key-set equality per tool and for the whole set —
a subset of correct entries is rejected. A test recomputes the current contracts
from a real server and compares them against the committed manifest, so any contract
change without a reviewed manifest regeneration fails in CI. A packaging test loads
the manifest through `importlib.resources.files`, the installed-package resource
mechanism.

## 4. Startup verification

`integrity/boot.py` composition (`boot()`): after `create_mcp_server()`, call
`await server.list_tools()`, build the three contracts from the real advertised
definitions plus trusted internal descriptors, fingerprint, and compare with the
manifest. Match → `tool_fingerprints_verified` audited. Mismatch →
`tool_fingerprint_mismatch` audited in its own transaction, startup fails, no boot
row exists. If the mismatch cannot be durably audited, startup still fails closed.

## 5. Workspace-instance identity

`RestrictedWorkspace.root_identity` is a new read-only property returning the
immutable `(volume_serial, index_high, index_low)` tuple already maintained by the
pinned root handle — no new filesystem lookup, no `stat`, no path reopening; all
handle-relative confinement, reparse-point and hard-link protections unchanged.

`integrity/workspace_identity.py` builds the closed document (ADR-041):
`{"v": "miku-workspace-instance/1", "workspace_id", "root_path", "root_identity":
{"volume_serial", "index_high", "index_low"}}` where `root_path` is the
canonicalized absolute path (separator-normalized, case-folded on Windows) and the
identity fields are integers. `workspace_instance_id = H("miku-workspace-instance/1",
MJ1(doc))`. No timestamps, randomness or directory content participate.

Because path and identity are separate inputs, the verification distinguishes:

- **recreated/replaced** workspace (same path, new file index) → `identity_mismatch`;
- **moved** workspace (same NTFS identity — renames preserve it — new canonical path)
  → `path_mismatch`. NTFS rename semantics were verified empirically in testing.

## 6. Workspace registry

Reuses the M4.1 `workspace_registry` table inside one write transaction:

- unknown workspace ID → insert instance fingerprint, canonical root path,
  first/last-seen, audit `workspace_instance_registered`;
- matching instance **and** path → update `last_seen_at` (rowcount must be exactly 1);
- any mismatch → raise before any boot insert, audit `workspace_instance_mismatch`
  with the closed reason (`identity_mismatch` / `path_mismatch`) in a separate
  transaction so the diagnostic survives the rollback. No rebind workflow exists;
  the registry is never silently overwritten.

## 7. Boot record

Trusted state is built only from verified values: fresh UUID4 boot ID, trusted
gateway/workspace IDs, verified workspace-instance digest, verified per-tool and
tool-set fingerprints, and the DenyAll policy revision sentinel
`DENY_ALL_POLICY_REVISION` (`H("miku-policy/1", …)` over the fixed deny-all document;
the `miku-policy/1` tag is a deliberate, reviewed extension of the closed tag set).
`repositories.register_verified_boot` performs registry upsert + boot insert + three
`tool_fingerprints` rows + the `boot_started` audit event in **one** transaction;
injected audit failure inside the transaction is proven to roll back everything —
no boot row, no registry row, no tool rows — while the hash chain stays consistent.

## 8. Set-once verified-integrity holder

`VerifiedIntegrityHolder` exposes boot ID, workspace ID, workspace-instance
fingerprint, per-tool fingerprints, tool-set fingerprint and policy revision only
after initialization with a verified `BootState` produced by `boot()` (the state
type itself is the M4.0 frozen model; there is no constructor accepting loose
caller-supplied fields). Identical reinitialization is idempotent; conflicting
reinitialization raises `IntegrityError`; attribute mutation is impossible (frozen
Pydantic model — `ValidationError` on assignment); the M4.0.2 AST guard already
forbids `model_copy(update=…)`/`model_construct` bypasses repository-wide. The
holder is **not** wired into `ToolExecutor` — that binding is M4.4.

## 9. Implementation tripwire

`tests/integrity/test_tripwire.py` hashes the LF-normalized source of
`authorization/service.py`, `workspace/sandbox.py`, `workspace/_windows.py`,
`workspace/paths.py` and `gateway/server.py` against explicit reviewed baselines.
Any change fails the test until a reviewer updates the baseline and — for
security-relevant behavior — bumps `implementation.version` and regenerates the
manifest in the same change. The M4.2 `root_identity` property is included in the
sandbox baseline; it does not alter enforcement behavior, so the version stays 1.
No runtime hashing of installed files exists.

## 10. Audit events

Closed typed payloads only: `workspace_instance_registered`,
`workspace_instance_mismatch`, `tool_fingerprints_verified`,
`tool_fingerprint_mismatch`, `boot_started`. Unknown payload fields are rejected by
the closed models (tested). No secret, token, content or credential material appears
in any payload; external errors use closed codes only.

## 11. Known limitations

- **Startup invalidation incomplete by design.** Permits are boot-bound, but the
  invalidation of surviving state on a tool-contract change depends on the M4.5
  recovery lifecycle; M4.2 records the mismatch and refuses to boot, which is the
  fail-closed half. The recovery/reconciliation half is explicitly deferred.
- `implementation.version` is manual: the tripwire makes silent source change
  visible in review, but cannot prevent a reviewer from accepting a hash update
  without a version bump. That judgment is inherently human.
- Foreign keys outside the `a-z0-9_A-Z` alphabet (e.g. containing `-` or `$`) fail
  startup closed rather than being encoded. Current MCP/Pydantic output needs no
  such keys; if a future SDK emits one, startup will fail until the encoding is
  deliberately extended in a reviewed change (ADR-041).
- Workspace identity is Windows/NTFS-specific (volume serial + file index). A POSIX
  port needs its own reviewed identity document version.
- The moved-workspace test renames within one directory tree; cross-volume moves are
  copies (new identity) and classify as replacement, which is correct but untested
  as a distinct path.
- **Rename-after-open is not detected.** Workspace-instance verification binds the
  *configured* canonical path string to the pinned directory-handle identity; it
  performs no filesystem path resolution, per the approved design. If the workspace
  directory is renamed externally after the handle is opened while the configured
  path is left unchanged, startup verification cannot observe the relocation and
  will accept the instance. Operations remain confined to the directory referenced
  by the pinned handle — the verified instance itself — so no confinement escape
  results, but the audited canonical path may no longer reflect the directory's
  physical location. This mechanism does not provide physical-path reconciliation
  after an external rename; move detection covers only the coherent operator move
  in which the configured path is updated.

## 12. Deferrals (unchanged milestone boundaries)

- **M4.3**: approval creation, pending caps/persistence, DPAPI integration, operator
  control API/CLI, login/session/roles, human approve/reject, permit issuance.
- **M4.4**: PermitGate, permit redemption, ToolExecutor integration, filesystem
  commit gate, staging/rename protocol, write timeouts.
- **M4.5**: startup recovery/reconciliation, REDEEMING classification, staging
  cleanup, crash recovery, listener ordering, power-loss reconciliation.
- Production remains `DenyAllPolicyEngine` (`app.py` unchanged; verified by the
  production-composition test). No Cedar-enabled production composition, no
  execution authorization, no listener startup wiring was added.
