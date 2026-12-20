# Milestone 4 Architecture and Security Specification

**Status:** approved specification. The user approved the recommended defaults
with the refinements recorded in section 0 (2026-12-12). **M4.0 is implemented**
(canonical encoding, hashing, intent and permit domain models, state machines;
ADR-036 to ADR-038). M4.1 and later are not built. Production composition stays
`DenyAllPolicyEngine` throughout Milestone 4.

**Baseline inspected:** `main` at `d691d37` plus the uncommitted Milestone 3.3
working tree (13 modified files and 5 untracked files, see section 22). The suite on
that tree is 736 collected: 730 passed, 0 failed, 6 skipped. The six skips are Windows
symlink tests that cannot run without the symlink privilege.

## How to read this document

Each statement that matters for security carries a label:

| Label | Meaning |
|---|---|
| **[FACT]** | Verified by reading or running the current repository. File references are given. |
| **[REC]** | Architectural recommendation. Treat it as binding for the implementer unless the user overrides it. |
| **[DECISION]** | Needs user approval before the phase that depends on it starts. Each has a recommended default. |
| **[OPEN]** | Unresolved question that this specification cannot answer from the repository. |

Where two designs have materially different security properties, both are compared
and one is recommended. An implementer must not invent behavior that this document
leaves undefined. Stop and raise the gap instead.

---

## 0. Approved decisions (binding)

These decisions replace the "recommended default" column of section 21. They are
binding for every Milestone 4 phase (ADR-036).

| ID | Approved decision |
|---|---|
| D-1 | Only `write_file` requires human approval and a permit in M4. Reads and listings do not (they still produce intents for audit). |
| D-2 | After approval, the MCP client repeats the **identical** call to redeem. |
| D-3 | Approval TTL **240 s**; permit TTL **120 s**. Both are fixed constants, not configuration. |
| D-4 | Restart cancels every pending approval and revokes every outstanding permit. |
| D-5 | Operator credentials are handed off by **manual secure paste** in M4. Windows Credential Manager is revisited later. No credential file is written for the TUI. |
| D-6 | Pending content is encrypted with Windows **DPAPI user scope** if feasible; otherwise an owner-only ACL protects it and the limitation is documented. Neither protects against the same Windows user. |
| D-7 | Unkeyed append-only hash chain in M4. Startup is refused when verification fails. **Nothing is ever appended to a chain that failed verification**; the damaged store is preserved for investigation, listeners stay offline, and the incident is reported only through the separate diagnostic channel. |
| D-8 | Two-person approval is disabled for the initial demonstration. |
| D-9 | Audit is retained indefinitely; pending content is deleted at terminal states; backup is an operator-controlled `VACUUM INTO` procedure. |
| D-10 | After an unclean shutdown (including power loss), the filesystem identity of `COMMITTED` attempts from that boot is re-verified and mismatches raise an alert. |
| D-11 | The control plane uses a separate loopback listener. |

Mandatory refinements:

1. Approval expiry is 240 s, not 300 s.
2. Permit expiry is 120 s.
3. A failed audit-chain verification is never followed by an append to that chain (12.6).
4. A duplicate call while an approval is pending or an operation is redeeming never
   creates a competing approval or execution (7.6).
5. A completed or consumed permit can never authorize another operation.
6. A deliberate new execution of identical write content requires a new approval and
   a new permit.

## 1. Executive architecture overview

Today a Cedar Allow is execution authority. **[FACT]** `ToolExecutor.execute`
(`src/miku/authorization/service.py`) authorizes, reauthorizes inside
`RestrictedWorkspace._execute`, and then performs the operation. With a permitting
engine, `write_file` runs on a policy Allow alone. This was reproduced during the
Milestone 3.3 verification: a `CedarPolicyEngine` Allow wrote real bytes with no
approval. Production is safe only because it composes `DenyAllPolicyEngine`
(`src/miku/app.py`, `src/miku/server_cli.py`).

Milestone 4 adds an **execution authorization boundary** that sits between the
policy decision and the side effect:

```
Cedar Allow  ≠  permission to execute
write executes  ⇔  authenticated request
                 ∧ trusted context
                 ∧ fresh Cedar Allow (revision R)
                 ∧ R = active, approved revision
                 ∧ verified tool fingerprint
                 ∧ exact intent binding (tool, args, content digest, resource, identities)
                 ∧ human approval by an authorized operator
                 ∧ active, unexpired, unrevoked permit
                 ∧ atomic single-use reservation of that permit
                 ∧ durable audit of each transition, in the same transaction
```

The design has six parts:

1. **Canonical intent.** A versioned, deterministic byte encoding of the exact
   operation (`miku-intent/1`), hashed with domain separation.
2. **Approval requests.** Created by the executor when a write passes Cedar but has
   no permit. A human operator decides them through a separate, authenticated
   control API, never through the MCP token.
3. **Permits.** Issued in the same transaction as an approval. Each permit is bound
   to one intent, one session, one workspace instance, one policy revision, one set
   of tool fingerprints and one gateway boot. Its 256-bit secret lives only in
   gateway memory; the database stores a keyed hash of it.
4. **Two-phase redemption.** Phase one is a transactional reservation
   (`ISSUED → REDEEMING`), which is the point after which the permit can never be
   used again. Phase two is a transactional commit gate recorded immediately before
   the NTFS rename. Revocation and commit serialize on the SQLite write lock.
5. **Crash reconciliation.** It uses the NTFS file identity of the staging file,
   which is expected to survive the rename, to classify interrupted attempts as
   committed, failed or indeterminate. It never re-executes.
6. **Durable audit.** An append-only, hash-chained SQLite table written in the same
   transaction as every state change. Any audit write failure denies the operation.

Guarantee, stated honestly: **at-most-once permit consumption** and **at-most-once
filesystem effect per approval**, with effectively-once observability through
durable reconciliation. **Exactly-once is not claimed.** An outcome that cannot be
proven is recorded as `INDETERMINATE` and is never retried automatically.

---

## 2. Goals and non-goals

### Goals
- G1. No path where a Cedar Allow alone performs `write_file`, in any composition.
- G2. One permit authorizes exactly one approved intent, at most once.
- G3. The following must fail closed: any change to tool, arguments, content,
  resource spelling, session, agent, gateway, workspace instance, policy revision or
  tool fingerprint between approval and execution. So must expiry, revocation,
  replay and concurrent redemption.
- G4. Human approval through an operator identity that is separate from MCP client
  identity, and is role-checked.
- G5. Durable, transactional, tamper-evident audit of all security transitions.
- G6. Crash-safe behavior with a defined recovery result for every interruption point.
- G7. Keep the single trusted execution boundary. `ToolExecutor` stays the only entry
  point to the three operations.
- G8. Production remains `DenyAllPolicyEngine` until the release gates in section 20
  are met in a separate, later change.

### Non-goals (Milestone 4)
- The TUI: screens, layout, styling, components. That is Milestone 5 (see 10.8).
- Policy editing or hot activation of new policy bundles through any API.
- Exactly-once filesystem execution.
- OS-level isolation, sandboxing, or protection against a same-user or privileged
  local attacker (section 4.3).
- Approval of `read_file` and `list_files` (default, see D-1).
- Remote operators, multi-host deployment, network-exposed control APIs.
- Rich observability, dashboards, metrics and audit export. That is Milestone 6;
  section 12.8 lists the minimum Milestone 4 must still deliver.
- POSIX support. **[FACT]** `RestrictedWorkspace` raises `unsupported_platform`
  off Windows.

---

## 3. Trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted
        A[MCP client / model]
    end
    subgraph Operator[Human operator - trusted only via control auth]
        O[Future TUI / operator CLI]
    end
    subgraph GW[Miku gateway process - trusted]
        M[MCP endpoint :8765 /mcp<br/>bearer = agent]
        C[Control API :8766 /control/v1<br/>bearer = operator session]
        E[ToolExecutor<br/>single execution boundary]
        P[PolicyEngine]
        R[PermitService + in-memory secret registry]
        W[RestrictedWorkspace]
    end
    subgraph Disk[Local NTFS]
        S[(state_dir: SQLite permit/audit store)]
        WS[(dedicated workspace)]
    end
    A -->|untrusted args| M --> E
    O -->|operator actions| C --> R
    E --> P
    E --> R
    R --> S
    E --> W --> WS
```

| # | Boundary | Trusted? | Notes |
|---|---|---|---|
| B1 | MCP client → MCP endpoint | Untrusted input | **[FACT]** Bearer auth, strict `tools/call` shape, Host/Origin, size limits, SDK-owned session ID. |
| B2 | Operator → control API | Trusted only after operator authentication | New. Separate listener, separate credentials, role checks (section 10). |
| B3 | Executor → PolicyEngine | Trusted code, untrusted decision content | **[FACT]** Decisions revalidated; any exception means deny. |
| B4 | Executor / PermitService → SQLite | Trusted store, **not** tamper-proof | A same-user process can edit the file. The in-memory secret limits what such edits can achieve (section 8.6). |
| B5 | Executor → workspace | Trusted code; the workspace is a shared namespace | **[FACT]** Handle-relative operations, reparse and hard-link checks. Not an OS sandbox. |
| B6 | Process memory | Trusted | A same-user debugger or memory reader is out of scope (section 4.3). |

Invariant across boundaries: **no identity, approval, permit, revision or
fingerprint value is ever read from MCP tool arguments.** **[FACT]**
`GatewayDispatcher.trusted_context` derives identity only from the verified token
and SDK session state.

---

## 4. Threat model

### 4.1 Mitigated by this design

| Threat | Mitigation | Verified by (section 18) |
|---|---|---|
| Cedar Allow executes a write without approval | Executor denies `write_file` unless a reserved permit exists; no permit service means `permit_unavailable` | T-GATE-* |
| Replayed permit, same process | Secret removed from memory at reservation; conditional `ISSUED→REDEEMING` update with rowcount 1; DB triggers forbid leaving terminal states | T-REPLAY-* |
| Replay after restart | Permits bound to `boot_id`; startup revokes every `ISSUED` permit; secrets are not persisted | T-RESTART-* |
| Argument or content mutation | Intent hash covers canonical arguments and the content digest; recomputed from the live request at redemption | T-BIND-* |
| Path respelling (`Docs/A.md` vs `docs/a.md`) | Intent binds the exact spelling **and** `path_key` | T-BIND-path |
| Cross-session or cross-agent use | `session_id`, `agent_id` and `gateway_id` are in the intent and checked against trusted context | T-BIND-session |
| Cross-workspace or replaced workspace | `workspace_id` and `workspace_instance_id` are in the intent; startup refuses a changed instance | T-WS-* |
| Concurrent redemption | Conditional update under `BEGIN IMMEDIATE`; exactly one winner across threads **and processes** | T-CONC-* |
| Stale policy revision | Fresh Cedar at redemption and before I/O must equal the permit's revision; permits are boot-bound and policy is boot-fixed | T-REV-* |
| Tool contract drift | Startup refuses on manifest mismatch; the permit binds the fingerprint set | T-FP-* |
| Unauthorized approval (MCP token reused as operator) | Separate listener, separate credential table, role checks | T-OP-* |
| View/approve race (approving something other than what was shown) | Approve requires the operator to echo the `intent_hash` and `content_sha256` they reviewed | T-OP-echo |
| Revoke vs. commit race | Both are `BEGIN IMMEDIATE` transactions; the commit gate rechecks state | T-REVOKE-race |
| Process crash mid-write | Two-phase protocol plus identity-based reconciliation; no automatic retry | T-CRASH-* |
| Audit gaps | Audit row in the same transaction as the transition; audit failure aborts it | T-AUDIT-atomic |
| Client timeout misreported as "not executed" | Writes past reservation are never reported as `execution_timeout`; they use `execution_outcome_unknown` (13.5) | T-TIMEOUT-* |

### 4.2 Partially mitigated

| Threat | What is covered | What is not |
|---|---|---|
| Database tampering by another process | Triggers block illegal updates; the hash chain detects naive edits; a forged or altered permit row cannot be redeemed without the in-memory secret | A same-user attacker can drop triggers, rewrite the chain, or delete rows (denial of service or audit erasure) |
| Database corruption or power loss | WAL with `synchronous=FULL`, `quick_check` at startup, fail closed on corruption | Recovery after media corruption is manual; a lost NTFS rename after power loss is detected only on a recovery check (14.4) |
| Compromised pending content at rest | Digest binding means substituted content cannot execute; owner-only ACL on `state_dir`; deletion on terminal state | A same-user process can **read** pending content (confidentiality) unless DPAPI is chosen, and even DPAPI does not stop the same user (D-6) |
| Operator credential theft | Hashed at rest, short-lived sessions, boot-bound, audited logins, login rate limit; manual paste, no credential file (D-5) | A same-user process can observe the clipboard, terminal or process memory during the paste |
| Clock manipulation | Monotonic expiry inside a boot; wall clock is only a second check | A wall-clock rollback combined with a crash could extend a recorded `expires_at`; boot binding removes the effect |
| Local filesystem races on the workspace | **[FACT]** Existing handle-based protections | **[FACT]** Documented hard-link and namespace races (ARCHITECTURE "Limits of the boundary") |
| Denial of service by an approval flood | Per-session and global pending caps, deduplication by intent | A determined client can still fill the queue up to the cap |

### 4.3 Accepted residual risks (explicitly out of scope)
- A same-user, administrator or SYSTEM local process: it can read process memory,
  the database, credentials and the workspace. Miku is **not** an OS sandbox.
- Kernel filters, hostile volume mappings, or ACL changes on the workspace.
- A malicious operator who approves a harmful write. Approval is authorization, not
  a safety proof.
- Prompt injection inside file content. Miku constrains tools; it does not prevent
  injection.
- Exactly-once semantics. `INDETERMINATE` outcomes need human reconciliation.
- Six Windows symlink cases remain unexecuted on this account (**[FACT]**
  `WinError 1314`).

---

## 5. Permit data model

### 5.1 Entities

| Entity | Purpose | Cardinality |
|---|---|---|
| `Boot` | One gateway process lifetime. Records policy revision, tool manifest digest and workspace instance. | 1 per start |
| `ApprovalRequest` | The exact intent awaiting a human decision, plus its review material | 0..n per session |
| `PendingContent` | Write bytes kept for operator review | 0..1 per approval, deleted at a terminal state |
| `Permit` | The single-use execution credential | 0..1 per approval (`UNIQUE(approval_id)`) |
| `ExecutionAttempt` | The one redemption of a permit | 0..1 per permit (`UNIQUE(permit_id)`) |
| `PermitTransition` | History of permit state changes | n per permit |
| `AuditEvent` | Hash-chained, append-only record | n |
| `Operator`, `OperatorSession` | Human identities and their sessions | — |

### 5.2 Why approval and permit are separate entities
- An approval is a **human decision** about reviewed material. A permit is an
  **execution credential** with its own short expiry and secret.
- Separating them lets "approved but never redeemed" (`EXPIRED`) be distinguished
  from "rejected", and makes "issued exactly once" enforceable with
  `UNIQUE(approval_id)`.
- An approval can never be redeemed directly. Only a permit can.
- This refines `docs/EXECUTION_PERMITS.md`, whose single lifecycle was
  `PENDING → APPROVED → CONSUMED`. See section 21 for the needed reconciliation.

### 5.3 In-memory secret registry (gateway process only)

```
SecretRegistry: dict[permit_id, SecretEntry]   guarded by threading.Lock
SecretEntry = (secret: bytes[32], binding_digest: bytes[32],
               issued_monotonic: float, expires_monotonic: float)
```

- The secret is created with `secrets.token_bytes(32)` when the permit is issued.
- It is never written to disk, logs, audit, the API, or MCP responses.
- `secret_hash` is stored in the database:
  `SHA-256("miku-permit-secret/1\x00" ‖ secret ‖ binding_digest)`.
- It is removed (**popped**) from the registry before the reservation transaction.
  If that transaction then fails, the permit is unredeemable and expires. That
  outcome is the fail-closed one.
- The registry is lost on restart. That is intentional: permits are boot-bound.

**Comparison of secret placement**

| Option | Security property | Verdict |
|---|---|---|
| A. No secret; match by `(session, intent_hash)` only | Anyone who can write the database can mint an `ISSUED` row and the gateway would redeem it | Rejected |
| B. Secret returned to the MCP client, which presents it | The model sees and can leak the credential; violates `EXECUTION_PERMITS.md` | Rejected |
| **C. Server-held in-memory secret, keyed hash in the database** | A forged or altered row fails the hash check; replay needs both the DB state and the memory entry; secrets die at restart | **Recommended [REC]** |

Constraint that follows from C: issuance and redemption must happen in the same
gateway process. **[FACT]** `docs/ARCHITECTURE.md` allows the control surface to
share the gateway process ("logically separated, even if they share one local
service process"). A future out-of-process control plane would require a new,
reviewed handoff design.

---

## 6. Canonical request specification

### 6.1 Two digests, deliberately distinct

| Digest | Covers | Excludes | Used for |
|---|---|---|---|
| `intent_hash` | What a human approves: tool, action, arguments (content digest, not raw content), resource identity, agent, gateway, session, workspace and workspace instance, policy revision, tool fingerprint | Per-call `request_id`, timestamps, permit ID | Matching a redeeming call to an approval; deduplicating pending requests |
| `binding_digest` | `intent_hash` plus `approval_id`, `permit_id`, `boot_id`, `issued_at`, `expires_at`, and the originating `request_id` | — | Binding the secret hash; shown in audit |

Why the per-call `request_id` is not in `intent_hash`: **[FACT]**
`GatewayDispatcher.execute` assigns a fresh `uuid4()` to every MCP call, so the
redeeming call always has a different `request_id` from the call that created the
approval. The originating `request_id` is bound into `binding_digest` and audit
instead, and the redeeming `request_id` is recorded on the `ExecutionAttempt`.

### 6.2 JSON profile `miku-json/1` (MJ1)

MJ1 is a strict subset of RFC 8785 (JSON Canonicalization Scheme), restricted so
that it can be implemented and tested without floating-point concerns.

1. **Encoding:** UTF-8, no byte-order mark, strict (reject lone surrogates; encode
   with `errors="strict"`).
2. **Values allowed:** object, array, string, integer, `true`/`false`. `null` is
   allowed **only** where a schema says so. The intent schema allows none.
3. **Integers:** Python `int` that is not `bool` (check with `type(x) is int`),
   range `0 ≤ x ≤ 2^53 − 1`. Decimal form, no sign, no leading zeros.
   **Floats, NaN and Infinity are rejected.**
4. **Strings:** exact code points, **no Unicode normalization** (no NFC/NFKC).
   Escapes are exactly those of RFC 8785: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`,
   other code points below U+0020 as `\u00xx` with lowercase hex. Everything else is
   literal UTF-8, including U+007F, U+2028 and U+2029.
5. **Objects:** keys must match `^[a-z][a-z0-9_]{0,63}$`. ASCII-only keys make the
   RFC 8785 UTF-16 sort order equal to byte order. Keys are sorted ascending.
   **Duplicate keys are impossible on output and rejected on input.** Any parser of
   stored canonical bytes must use an `object_pairs_hook` that raises on a duplicate.
6. **Arrays:** order preserved. The intent schema has no arrays.
7. **Whitespace:** none. Separators are `,` and `:`.
8. **Missing vs. null:** every schema field is required; absent fields are rejected.
   A field that does not apply to a tool is **not present** in that tool's schema
   variant. It is never `null`.

**Implementation rule [REC]:** do not trust `json.dumps` alone. Implement
`canonical_mj1(value) -> bytes` as a validator followed by a serializer. `json.dumps(sort_keys=True,
ensure_ascii=False, separators=(",", ":"), allow_nan=False)` after validation is
acceptable **only if** golden test vectors prove it byte-identical to the rules
above. Required vectors: control characters, U+007F, U+2028, non-BMP, a lone
surrogate (rejected), `True` passed as an integer (rejected), `1.0` (rejected),
`2^53` (rejected), an unsorted dict, and nested objects.

### 6.3 Domain-separated hashing

`H(tag, bytes) = SHA-256(tag ‖ 0x00 ‖ bytes)`, rendered as `sha256:<64 lowercase hex>`.

| Tag | Input |
|---|---|
| `miku-content/1` | The exact UTF-8 bytes to be written |
| `miku-intent/1` | MJ1 bytes of the intent document |
| `miku-binding/1` | MJ1 bytes of the binding document |
| `miku-permit-secret/1` | `secret ‖ binding_digest` (raw bytes) |
| `miku-tool/1` | MJ1 bytes of a tool contract (section 11) |
| `miku-tool-set/1` | MJ1 bytes of the sorted per-tool fingerprint map |
| `miku-workspace-instance/1` | MJ1 bytes of the workspace identity document |
| `miku-audit/1` | `prev_hash ‖ MJ1(event)` |
| `miku-audit-genesis/1` | UTF-8 bytes of the store ID (first `prev_hash`, 12.3) |

**[FACT, M4.0]** Implemented once in `src/miku/domain/canonical.py`: `canonical_mj1`, `parse_mj1` (strict, canonical-form round trip), `tagged_sha256` and one named helper per tag. Golden vectors are frozen in `tests/unit/test_canonical_mj1.py`. The operator-credential hash (10.4) is added with M4.3, as another tag in the same closed set.

### 6.4 Intent document `miku-intent/1`

All fields are required. Field values are copied only from the validated
`ToolRequest`, the trusted `RequestContext`, the derived `Resource`, and boot state.

```json
{
  "v": "miku-intent/1",
  "gateway_id": "miku-local",
  "agent_id": "demo-agent",
  "session_id": "<SDK-issued Mcp-Session-Id>",
  "workspace_id": "demo-workspace",
  "workspace_instance": "sha256:…",
  "tool_server": "miku-gateway/0.1.0",
  "tool": "write_file",
  "action": "write_file",
  "tool_fingerprint": "sha256:…",
  "tool_set_fingerprint": "sha256:…",
  "policy_revision": "sha256:…",
  "resource": {
    "kind": "file",
    "path": "docs/Readme.md",
    "path_key": "docs/readme.md"
  },
  "arguments": {
    "path": "docs/Readme.md",
    "content_sha256": "sha256:…",
    "content_bytes": 1234
  }
}
```

Per-tool `arguments` and `resource` variants:

| Tool | `arguments` | `resource` |
|---|---|---|
| `write_file` | `path`, `content_sha256`, `content_bytes` | `{"kind":"file","path","path_key"}` |
| `read_file` | `path` | `{"kind":"file","path","path_key"}` |
| `list_files` root | `path` (`"."`) | `{"kind":"workspace"}` |
| `list_files` subdirectory | `path` | `{"kind":"directory","path","path_key"}` |

Rules:
- `arguments.path` is the **canonical validated spelling**, `"/".join(validate_path(...))`,
  not the raw client string. **[FACT]** `validate_path` accepts only the ASCII
  component grammar `[A-Za-z0-9_. -]` (`src/miku/workspace/paths.py`). A raw string
  that is not already canonical is rejected (`invalid_path`) before an approval is
  created, so the approved spelling, the hashed spelling and the executed spelling
  are the same string.
- `content_sha256` is computed over exactly the bytes that `ToolExecutor` writes.
  **[FACT]** It encodes with `content.encode("utf-8", errors="strict")` and the
  workspace writes those bytes unmodified. No newline or Unicode normalization of
  content is allowed anywhere.
- `tool_fingerprint` is the fingerprint of the invoked tool. `tool_set_fingerprint`
  covers the whole catalog (section 11), so a change to any tool invalidates
  outstanding permits.
- Reads and listings use this same document in audit (no approval, D-1).

### 6.5 Binding document `miku-binding/1`

```json
{
  "v": "miku-binding/1",
  "intent_hash": "sha256:…",
  "approval_id": "<uuid4>",
  "permit_id": "<uuid4>",
  "origin_request_id": "<uuid4>",
  "boot_id": "<uuid4>",
  "issued_at_ms": 1765500000000,
  "expires_at_ms": 1765500120000
}
```

Times are integer milliseconds since the Unix epoch, UTC.

---

## 7. Permit lifecycle and state machine

### 7.1 End-to-end request and approval flow

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client
    participant G as Gateway (MCP)
    participant E as ToolExecutor
    participant P as PolicyEngine
    participant S as PermitService/SQLite
    participant O as Operator (control API)
    participant W as RestrictedWorkspace

    C->>G: tools/call write_file(path, content) [call 1]
    G->>E: ToolRequest (trusted context)
    E->>E: validate, derive resource, compute intent
    E->>P: evaluate -1
    P-->>E: Allow (rev R)
    E->>S: find ISSUED permit (session, intent_hash)
    S-->>E: none
    E->>S: TX: insert ApprovalRequest + PendingContent + audit
    E-->>G: approval_required(approval_id)
    G-->>C: error code approval_required, approval_id

    O->>S: GET pending approvals / content (approver role)
    O->>S: POST approve(approval_id, intent_hash, content_sha256)
    S->>S: TX: recheck rev/fingerprint/boot/expiry, APPROVED, insert Permit ISSUED, audit
    S->>S: secret kept in in-memory registry only

    C->>G: tools/call write_file(same path, same content) [call 2]
    G->>E: ToolRequest (new request_id)
    E->>P: evaluate -1 → Allow rev R
    E->>S: find ISSUED permit (session, intent_hash) → permit
    E->>E: verify secret_hash, binding, R == permit.rev, fingerprints
    E->>S: TX reserve: ISSUED→REDEEMING (rowcount 1) + attempt RESERVED + audit
    E->>W: _execute(..., authorize, commit_gate)
    W->>P: authorize() → evaluate -2 == R
    W->>W: stage + flush (pre-recorded staging name)
    W->>S: commit_gate TX: still REDEEMING, deadline ok → COMMIT_ISSUED + audit
    W->>W: NtSetInformationFile(rename)
    E->>S: TX: REDEEMING→COMMITTED + attempt DONE + audit
    E-->>G: WriteReceipt
    G-->>C: ok
```

Redemption is a **second, identical call** (decision D-2; the alternative is compared
there). The client never handles the permit and does not echo an approval ID.
Matching is by `(session_id, intent_hash)`, so **any difference in arguments
produces a different intent and creates a new approval**. It can never redeem the
old permit.

### 7.2 State sets and rationale

**ApprovalRequest:** `PENDING_APPROVAL`, `APPROVED`, `REJECTED`, `EXPIRED`, `CANCELLED`.

**Permit:** `ISSUED`, `REDEEMING`, `COMMITTED`, `FAILED`, `INDETERMINATE`, `EXPIRED`, `REVOKED`.

**ExecutionAttempt phase:** `RESERVED`, `COMMIT_ISSUED`, `DONE`.

Rationale for the final model compared with the suggested list:
- `PENDING_APPROVAL`, `APPROVED` and `REJECTED` belong to the **approval**, not the
  permit. Mixing them would allow an approved-but-unissued permit row to exist.
- `ISSUED` is the only redeemable state.
- `REDEEMING` marks permanent consumption. **The permit is consumed when the
  `ISSUED → REDEEMING` transaction commits.** No transition ever leaves `REDEEMING`
  back to `ISSUED`.
- `COMMITTED`, `FAILED` and `INDETERMINATE` are outcomes. `INDETERMINATE` exists
  because the database and the NTFS rename cannot be one transaction (section 9).
- `CANCELLED` (approval) covers system-driven invalidation: restart, policy or
  fingerprint change, workspace change, or a dead session. It differs from
  `REJECTED`, which is a human decision, and from `EXPIRED`, which is a timeout.
- The attempt phase sits on a separate row. This keeps the permit state set small
  while letting recovery distinguish "rename never issued" from "rename may have
  happened".

### 7.3 Permit state diagram

```mermaid
stateDiagram-v2
    direction LR
    state "ApprovalRequest" as AR {
        [*] --> PENDING_APPROVAL
        PENDING_APPROVAL --> APPROVED: operator approve
        PENDING_APPROVAL --> REJECTED: operator reject
        PENDING_APPROVAL --> EXPIRED: TTL
        PENDING_APPROVAL --> CANCELLED: restart / rev / fp / ws change
    }
    state "Permit" as PM {
        [*] --> ISSUED: same TX as APPROVED
        ISSUED --> REDEEMING: reserve TX (consumed here)
        ISSUED --> EXPIRED: TTL
        ISSUED --> REVOKED: operator / restart / rev change
        REDEEMING --> REVOKED: operator, only while attempt RESERVED
        REDEEMING --> COMMITTED: rename ok + TX
        REDEEMING --> FAILED: pre-commit failure, or recovery proves no rename
        REDEEMING --> INDETERMINATE: recovery cannot prove outcome
        REDEEMING --> COMMITTED: recovery proves rename
        COMMITTED --> [*]
        FAILED --> [*]
        INDETERMINATE --> [*]
        EXPIRED --> [*]
        REVOKED --> [*]
    }
```

All non-listed transitions are illegal. Terminal states are never left.
`INDETERMINATE` accepts an operator *annotation* (an audit event), never a state change.

### 7.4 Transition table

Clock: `now_ms` is wall clock; `mono` is `time.monotonic()`. Every row is one
`BEGIN IMMEDIATE` transaction that also inserts its audit event and, for permits, a
`permit_transitions` row. If any statement fails, the whole transaction rolls back
and the triggering operation is denied.

| # | Transition | Actor | Preconditions (all checked inside the TX unless noted) | Data written | Audit event | Next | Failure behavior |
|---|---|---|---|---|---|---|---|
| A1 | ∅ → `PENDING_APPROVAL` | Executor (MCP call) | Write passed validation, fingerprint and workspace-instance checks and Cedar #1 Allow; no `ISSUED` permit for `(session, intent)`; caps not exceeded; boot is current | approval row, pending content (bytes and digest), `expires_at` | `approval_requested` | A2–A5 | Cap exceeded → `approval_queue_full`; DB error → `audit_unavailable`; no row is created |
| A1′ | duplicate while pending | Executor | A `PENDING_APPROVAL` exists for `(session, intent)` (partial unique index) | none | `approval_request_deduplicated` | — | Returns the existing `approval_id`; no new approval |
| A1″ | duplicate while redeeming | Executor | A permit for `(session, intent)` is `REDEEMING` | none | `permit_unavailable` (reason `operation_in_progress`) | — | Returns `operation_in_progress`; no approval, no attempt |
| A1‴ | call after a terminal permit | Executor | Only terminal permits exist for `(session, intent)` | as A1 | `approval_requested` | A2–A5 | A deliberate repeat needs a new approval and a new permit |
| A2 | `PENDING_APPROVAL → APPROVED` + permit `∅ → ISSUED` | Operator (approver role) | Session valid; role; echoed `intent_hash` and `content_sha256` equal the stored ones; `now_ms < approval.expires_at`; approval `boot_id`, `policy_revision`, `tool_set_fingerprint` and `workspace_instance` equal the current boot's values | approval `decided_by/at`; permit row with `secret_hash`, `binding_digest` and expiry; registry entry (memory, written **after** commit) | `approval_granted`, `permit_issued` | P1–P4 | Any mismatch → the approval becomes `CANCELLED` with a reason, and no permit is created; DB error → nothing changes |
| A3 | `PENDING_APPROVAL → REJECTED` | Operator (approver) | Same echo and expiry checks | `decided_by/at`, `reason_code` (closed enum); pending content deleted | `approval_rejected` | terminal | DB error → stays pending |
| A4 | `PENDING_APPROVAL → EXPIRED` | Sweeper or lazy check | `now_ms ≥ expires_at` | pending content deleted | `approval_expired` | terminal | Retry on the next sweep; expired approvals are never decidable |
| A5 | `PENDING_APPROVAL → CANCELLED` | System | Restart, revision or fingerprint change, workspace instance change | pending content deleted | `approval_cancelled` | terminal | — |
| P1 | `ISSUED → REDEEMING` | Executor (call 2) | Registry entry popped; `mono < expires_monotonic`; secret-hash recomputation equals the row; live `intent_hash` equals the row; Cedar #1 revision equals `permit.policy_revision`; `UPDATE … WHERE permit_id=? AND state='ISSUED' AND boot_id=? AND expires_at>? AND secret_hash=? AND intent_hash=?` changes exactly 1 row | attempt row (`RESERVED`, `staging_name`, `parent_path`, `target_name`, redeeming `request_id`) | `permit_reserved` | P5–P8 | rowcount ≠ 1 → `permit_unavailable` and no I/O. The secret is already popped, so the permit is dead and will expire |
| P2 | `ISSUED → EXPIRED` | Sweeper or lazy check | `now_ms ≥ expires_at` | — | `permit_expired` | terminal | — |
| P3 | `ISSUED → REVOKED` | Operator (approver) or system | Role, or a system reason | `terminal_reason` | `permit_revoked` | terminal | Registry entry removed |
| P4 | `REDEEMING → REVOKED` | Operator | Attempt `phase='RESERVED'` (checked in the TX) | attempt `outcome=FAILED`, `error=revoked` | `permit_revoked` | terminal | If phase is `COMMIT_ISSUED` → `revoke_too_late`, no change |
| P5 | attempt `RESERVED → COMMIT_ISSUED` (commit gate) | Executor, inside the workspace lock | Permit still `REDEEMING` and owned by this attempt; deadline not expired; boot current; staging file inspected (not a reparse point, 1 link, size = `content_bytes`) | `staging_file_id` | `commit_issued` | P6–P8 | Any failure → staging discarded by handle → P7 |
| P6 | `REDEEMING → COMMITTED` | Executor (after rename) or recovery | Live: rename returned NTSTATUS 0 and the renamed handle has identity `staging_file_id` and name `target_name`. Recovery: rules in section 14 | attempt `DONE`, `outcome=COMMITTED`, `outcome_source` | `execution_committed` | terminal | DB failure → state stays `REDEEMING/COMMIT_ISSUED`; recovery decides; the client gets `execution_outcome_unknown` |
| P7 | `REDEEMING → FAILED` | Executor or recovery | Live: any failure before rename, or rename returned a nonzero NTSTATUS. Recovery: phase `RESERVED`, or staging exists with `staging_file_id` | attempt `DONE`, `outcome=FAILED`, closed `error_code` | `execution_failed` | terminal | — |
| P8 | `REDEEMING → INDETERMINATE` | Recovery | Phase `COMMIT_ISSUED` and neither the target nor the staging entry carries `staging_file_id` | attempt `DONE`, `outcome=INDETERMINATE` | `execution_indeterminate` | terminal | Never retried; an operator must re-request |

### 7.5 Making illegal transitions impossible
1. **Application layer.** One repository function per legal transition. Every one
   uses a conditional `UPDATE … WHERE state = :expected …` and asserts `changes() == 1`.
   No generic `set_state()` exists.
2. **Storage layer.** A `BEFORE UPDATE OF state` trigger rejects any
   `(OLD.state, NEW.state)` pair not present in a static `permit_state_edges`
   (and `approval_state_edges`) table. `BEFORE UPDATE` triggers reject changes to
   immutable binding columns (`intent_hash`, `binding_digest`, `secret_hash`,
   `session_id`, `agent_id`, `gateway_id`, `workspace_id`, `workspace_instance_id`,
   `tool`, `tool_fingerprint`, `tool_set_fingerprint`, `policy_revision`, `boot_id`,
   `issued_at`, `expires_at`). `BEFORE DELETE` on permits, approvals, attempts and
   audit rows raises `ABORT`.
3. **Tests** attempt every illegal pair directly through SQL and through the
   repository (section 18).

Triggers are defense in depth only. A same-user process can drop them (section 4.2).

**[FACT, M4.0]** The legal edges, initial states, terminal sets, the revocation rule
and the phase-to-outcome rule are implemented in `src/miku/domain/permits.py`
(`APPROVAL_TRANSITIONS`, `PERMIT_TRANSITIONS`, `ATTEMPT_TRANSITIONS`,
`check_permit_revocation`, `check_attempt_outcome`). M4.1 must seed the
`*_state_edges` tables from these constants, not from a second hand-written list.

### 7.6 Duplicate calls and repeat operations

Every approval-required call for one `(session_id, intent_hash)` is admitted by
exactly one rule (`admission_for` in `src/miku/domain/permits.py`):

| Existing state for the pair | Result | Creates approval? | Creates attempt? |
|---|---|---|---|
| A `PENDING_APPROVAL` approval | Return the same `approval_id` (A1′) | No | No |
| An `ISSUED` permit | Redeem it (P1); concurrent duplicates race and exactly one wins | No | At most one |
| A `REDEEMING` permit | `operation_in_progress` (A1″) | No | No |
| Nothing active (no approval pending, no permit `ISSUED`/`REDEEMING`) | Create a new approval (A1, A1‴) | Yes, human review required | No |
| Pending approval **and** active permit | Invariant violation; deny | No | No |

Consequences:
- A duplicate while pending or redeeming never creates a competing approval or
  execution (refinement 4).
- `COMMITTED`, `FAILED`, `INDETERMINATE`, `EXPIRED` and `REVOKED` permits are never
  "active", so they authorize nothing; there is no transition back to `ISSUED`
  (refinement 5).
- Re-sending identical content after a terminal permit, including a client retrying
  after a lost response, creates a **new** approval that a human must decide, and
  then a new permit (refinement 6). No duplicate call can bypass approval or permit
  consumption.
- Storage enforcement (M4.1): the partial unique index on pending approvals, a
  partial unique index on permits in `ISSUED` **or** `REDEEMING`, and an
  approval-creation transaction that re-checks, under `BEGIN IMMEDIATE`, that no
  active permit exists for the pair.

---

## 8. Storage architecture

### 8.1 Options compared

| Criterion | **SQLite (stdlib `sqlite3`)** | Embedded KV such as LMDB | Local DB service (PostgreSQL) |
|---|---|---|---|
| ACID | Yes | Yes | Yes |
| Atomic conditional update | `UPDATE … WHERE` + `changes()` | Manual compare-and-set inside a write transaction | Yes |
| Multi-process concurrency | Single writer, serialized by the DB lock (`BEGIN IMMEDIATE`) | Single writer | Full MVCC |
| Durability | WAL + `synchronous=FULL` | Yes (sync mode) | Yes |
| Crash recovery | Automatic journal/WAL replay | Yes | Yes |
| Windows / local NTFS | Supported. **WAL requires a local disk, not a network share** | Supported | Supported, heavy |
| Migrations | Versioned SQL scripts | Hand-rolled | Mature tools |
| New dependency | **None.** **[FACT]** CPython 3.14.6 ships SQLite 3.50.4 (STRICT tables, partial indexes and triggers available) | Yes (native wheel) | Yes, plus a service |
| Operational complexity | One file in `state_dir` | One file | A service with its own credentials and port |
| Backup | Online backup API or `VACUUM INTO` | Copy while quiesced | `pg_dump` |
| Fit for the threat model | Good; constraints and triggers express the state machine | Constraints must all live in code | Overkill; a new network-listening attack surface |

**Recommendation [REC]: SQLite through the standard library.** It needs no new
dependency, gives transactional conditional updates across processes, and lets the
state machine be expressed as constraints.

### 8.2 Connection and pragma policy (mandatory)

- Database path: `<state_dir>/miku.sqlite3`. **[FACT]** `Settings.state_dir`
  exists, must be absolute, and must be disjoint from `workspace_root`
  (`src/miku/config.py`). No code creates or uses it yet. **[REC]** Startup must
  additionally reject UNC or other non-local paths for `state_dir` and require
  NTFS. **[FACT]** The workspace backend already checks for NTFS through
  `GetVolumeInformationByHandleW`.
- `sqlite3.connect(path, isolation_level=None, timeout=…)`. Use explicit
  `BEGIN IMMEDIATE` for every write transaction and `BEGIN` (deferred) for
  multi-statement reads. Do **not** rely on Python's implicit transactions; the
  project supports Python ≥ 3.11, where the `autocommit` attribute is unavailable.
- Pragmas on every connection: `journal_mode=WAL` (verify the returned value),
  `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=2000`, `secure_delete=ON`,
  `trusted_schema=OFF`, `recursive_triggers=OFF`.
- At startup: `PRAGMA quick_check` must return `ok`, or startup fails closed.
- One connection per unit of work, or per worker thread. Never share a connection
  across threads. **[FACT]** The executor runs in AnyIO worker threads
  (`anyio.to_thread.run_sync` in `GatewayDispatcher.execute`).
- **Single-instance lock [REC]:** open `<state_dir>/miku.lock` with
  `CreateFileW(..., dwShareMode=0)` and hold it for the life of the process. A
  second gateway on the same `state_dir` fails startup. This is required because
  permit secrets are process-local.
- `state_dir` DACL: owner-only (plus SYSTEM/Administrators where Windows requires
  it). Verify at startup; warn or fail per D-6.

### 8.3 Schema (migration `0001`)

All tables are `STRICT`. Identifier columns are `TEXT`; times are `INTEGER`
milliseconds UTC; digests are `TEXT` matching `^sha256:[0-9a-f]{64}$`, enforced
with `CHECK (… GLOB …)` or `length() = 71` plus prefix checks.

```sql
CREATE TABLE schema_migrations (
  version INTEGER PRIMARY KEY, name TEXT NOT NULL,
  script_sha256 TEXT NOT NULL, applied_at INTEGER NOT NULL) STRICT;

CREATE TABLE store_meta (
  key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;  -- store_id, created_at, audit_genesis

CREATE TABLE boots (
  boot_id TEXT PRIMARY KEY,
  started_at INTEGER NOT NULL, ended_at INTEGER,       -- NULL = running or crashed
  gateway_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
  workspace_instance_id TEXT NOT NULL,
  policy_revision TEXT NOT NULL,                       -- deny-all uses a fixed sentinel revision
  tool_set_fingerprint TEXT NOT NULL,
  miku_version TEXT NOT NULL, mcp_version TEXT NOT NULL) STRICT;

CREATE TABLE workspace_registry (
  workspace_id TEXT PRIMARY KEY,
  workspace_instance_id TEXT NOT NULL,
  root_path TEXT NOT NULL,
  first_seen_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL) STRICT;

CREATE TABLE tool_fingerprints (
  boot_id TEXT NOT NULL REFERENCES boots(boot_id),
  tool TEXT NOT NULL, fingerprint TEXT NOT NULL,
  PRIMARY KEY (boot_id, tool)) STRICT;

CREATE TABLE operators (
  operator_id TEXT PRIMARY KEY CHECK (operator_id GLOB 'op:*'),
  display_name TEXT NOT NULL,
  roles INTEGER NOT NULL CHECK (roles BETWEEN 1 AND 15),   -- bitmask, section 10.3
  credential_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL, disabled_at INTEGER) STRICT;

CREATE TABLE operator_sessions (
  session_hash TEXT PRIMARY KEY,
  operator_id TEXT NOT NULL REFERENCES operators(operator_id),
  boot_id TEXT NOT NULL REFERENCES boots(boot_id),
  created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, revoked_at INTEGER) STRICT;

CREATE TABLE approval_requests (
  approval_id TEXT PRIMARY KEY,
  boot_id TEXT NOT NULL REFERENCES boots(boot_id),
  origin_request_id TEXT NOT NULL UNIQUE,
  intent_hash TEXT NOT NULL,
  intent_mj1 BLOB NOT NULL,                     -- canonical bytes, for review and verification
  gateway_id TEXT NOT NULL, agent_id TEXT NOT NULL, session_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL, workspace_instance_id TEXT NOT NULL,
  tool TEXT NOT NULL CHECK (tool = 'write_file'),     -- M4: only writes need approval (D-1)
  resource_kind TEXT NOT NULL, resource_path TEXT NOT NULL, resource_path_key TEXT NOT NULL,
  policy_revision TEXT NOT NULL, tool_fingerprint TEXT NOT NULL, tool_set_fingerprint TEXT NOT NULL,
  content_sha256 TEXT NOT NULL, content_bytes INTEGER NOT NULL CHECK (content_bytes >= 0),
  state TEXT NOT NULL CHECK (state IN
    ('PENDING_APPROVAL','APPROVED','REJECTED','EXPIRED','CANCELLED')),
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  decided_at INTEGER, decided_by TEXT REFERENCES operators(operator_id),
  reason_code TEXT) STRICT;
CREATE UNIQUE INDEX one_pending_per_intent ON approval_requests(session_id, intent_hash)
  WHERE state = 'PENDING_APPROVAL';
CREATE INDEX approvals_by_state ON approval_requests(state, expires_at);

CREATE TABLE pending_contents (
  approval_id TEXT PRIMARY KEY REFERENCES approval_requests(approval_id),
  content BLOB NOT NULL,                        -- exact bytes (or DPAPI blob, D-6)
  content_sha256 TEXT NOT NULL) STRICT;         -- must equal the approval row

CREATE TABLE permits (
  permit_id TEXT PRIMARY KEY,
  approval_id TEXT NOT NULL UNIQUE REFERENCES approval_requests(approval_id),
  boot_id TEXT NOT NULL REFERENCES boots(boot_id),
  intent_hash TEXT NOT NULL, binding_digest TEXT NOT NULL UNIQUE,
  secret_hash TEXT NOT NULL UNIQUE,
  gateway_id TEXT NOT NULL, agent_id TEXT NOT NULL, session_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL, workspace_instance_id TEXT NOT NULL,
  tool TEXT NOT NULL, tool_fingerprint TEXT NOT NULL, tool_set_fingerprint TEXT NOT NULL,
  policy_revision TEXT NOT NULL,
  issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
  state TEXT NOT NULL CHECK (state IN
    ('ISSUED','REDEEMING','COMMITTED','FAILED','INDETERMINATE','EXPIRED','REVOKED')),
  state_changed_at INTEGER NOT NULL,
  terminal_reason TEXT) STRICT;
CREATE UNIQUE INDEX one_active_permit_per_intent ON permits(session_id, intent_hash)
  WHERE state IN ('ISSUED', 'REDEEMING');      -- refinement 4 (section 7.6)
CREATE INDEX permits_by_state ON permits(state, expires_at);

CREATE TABLE execution_attempts (
  attempt_id TEXT PRIMARY KEY,
  permit_id TEXT NOT NULL UNIQUE REFERENCES permits(permit_id),  -- one attempt per permit, ever
  request_id TEXT NOT NULL UNIQUE,              -- the redeeming MCP call
  phase TEXT NOT NULL CHECK (phase IN ('RESERVED','COMMIT_ISSUED','DONE')),
  parent_path TEXT NOT NULL,                    -- canonical components joined with '/'; '' = root
  target_name TEXT NOT NULL,
  staging_name TEXT NOT NULL UNIQUE,            -- recorded BEFORE the file is created
  staging_file_id TEXT,                         -- 'vol:index' hex, recorded at the commit gate
  cleanup_staging_file_id TEXT,                   -- 'vol:index' hex, recorded by recovery with a deletion intent (14.3)
  outcome TEXT CHECK (outcome IN ('COMMITTED','FAILED','INDETERMINATE')),
  outcome_source TEXT CHECK (outcome_source IN ('live','recovery')),
  error_code TEXT,
  started_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK ((phase = 'DONE') = (outcome IS NOT NULL))) STRICT;

CREATE TABLE permit_state_edges (from_state TEXT, to_state TEXT,
  PRIMARY KEY (from_state, to_state)) STRICT;    -- seeded with exactly the rows of section 7.4
CREATE TABLE approval_state_edges (from_state TEXT, to_state TEXT,
  PRIMARY KEY (from_state, to_state)) STRICT;

CREATE TABLE permit_transitions (
  seq INTEGER PRIMARY KEY,
  permit_id TEXT NOT NULL REFERENCES permits(permit_id),
  from_state TEXT, to_state TEXT NOT NULL,
  at INTEGER NOT NULL, actor_kind TEXT NOT NULL CHECK (actor_kind IN ('executor','operator','system','recovery')),
  actor_id TEXT, reason TEXT,
  audit_seq INTEGER NOT NULL UNIQUE REFERENCES audit_events(seq)) STRICT;

CREATE TABLE audit_events (
  seq INTEGER PRIMARY KEY,                      -- contiguous: the trigger enforces seq = max+1
  event_id TEXT NOT NULL UNIQUE,
  at INTEGER NOT NULL, boot_id TEXT NOT NULL,
  event_type TEXT NOT NULL,                     -- closed enum, section 12.2
  actor_kind TEXT NOT NULL, actor_id TEXT,
  approval_id TEXT, permit_id TEXT, request_id TEXT,
  payload_mj1 BLOB NOT NULL,                    -- redacted, typed, MJ1
  prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE) STRICT;
CREATE INDEX audit_by_permit ON audit_events(permit_id);
CREATE INDEX audit_by_approval ON audit_events(approval_id);
```

`staging_file_id` is written **only** by the commit gate (P5) and by nothing
else — in particular recovery never writes it. A non-null `staging_file_id`
therefore implies that the commit gate was issued. The recovery deletion-intent
protocol (14.3) binds the identity of the exact staging object it verified to
the separate `cleanup_staging_file_id` instead, so a `RESERVED` attempt can
carry a cleanup identity without implying that any commit was issued. Whenever
both columns are non-null in one row they are equal.

Triggers (sketch; the implementation must cover every case in section 7.5):

```sql
CREATE TRIGGER permits_state_guard BEFORE UPDATE OF state ON permits
WHEN NOT EXISTS (SELECT 1 FROM permit_state_edges
                 WHERE from_state = OLD.state AND to_state = NEW.state)
BEGIN SELECT RAISE(ABORT, 'illegal_permit_transition'); END;

CREATE TRIGGER permits_binding_immutable BEFORE UPDATE ON permits
WHEN NEW.intent_hash IS NOT OLD.intent_hash OR NEW.secret_hash IS NOT OLD.secret_hash
  OR NEW.binding_digest IS NOT OLD.binding_digest OR NEW.session_id IS NOT OLD.session_id
  /* … every immutable column … */
BEGIN SELECT RAISE(ABORT, 'immutable_permit_field'); END;

CREATE TRIGGER audit_append_only_u BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_append_only'); END;
CREATE TRIGGER audit_append_only_d BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_append_only'); END;
CREATE TRIGGER audit_contiguous BEFORE INSERT ON audit_events
WHEN NEW.seq IS NOT (SELECT coalesce(max(seq), 0) + 1 FROM audit_events)
BEGIN SELECT RAISE(ABORT, 'audit_gap'); END;

-- A new attempt never starts with a cleanup identity.
CREATE TRIGGER attempts_cleanup_id_initial BEFORE INSERT ON execution_attempts
WHEN NEW.cleanup_staging_file_id IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'illegal_attempt_insert'); END;

-- Write-once: once established it can never change, including back to NULL.
CREATE TRIGGER attempts_cleanup_id_write_once BEFORE UPDATE ON execution_attempts
WHEN OLD.cleanup_staging_file_id IS NOT NULL
  AND NEW.cleanup_staging_file_id IS NOT OLD.cleanup_staging_file_id
BEGIN SELECT RAISE(ABORT, 'immutable_attempt_field'); END;

-- It can be established only while the attempt is unfinished (RESERVED or
-- COMMIT_ISSUED) both before and after the statement; a finished attempt never
-- acquires a cleanup identity, and no single statement may combine the first
-- assignment with the terminal transition.
CREATE TRIGGER attempts_cleanup_id_unfinished_only BEFORE UPDATE ON execution_attempts
WHEN OLD.cleanup_staging_file_id IS NULL
  AND NEW.cleanup_staging_file_id IS NOT NULL
  AND (OLD.phase NOT IN ('RESERVED', 'COMMIT_ISSUED')
       OR NEW.phase NOT IN ('RESERVED', 'COMMIT_ISSUED'))
BEGIN SELECT RAISE(ABORT, 'illegal_attempt_transition'); END;

-- Whenever both identities exist they must be the same object.
CREATE TRIGGER attempts_cleanup_id_matches_commit_gate BEFORE UPDATE ON execution_attempts
WHEN NEW.cleanup_staging_file_id IS NOT NULL
  AND NEW.staging_file_id IS NOT NULL
  AND NEW.cleanup_staging_file_id IS NOT NEW.staging_file_id
BEGIN SELECT RAISE(ABORT, 'attempt_identity_conflict'); END;
```

Enforced cleanup-identity invariants, exactly as implemented:

- An inserted row never carries a cleanup identity.
- An established cleanup identity never changes and is never reset to NULL.
- The first assignment of a cleanup identity is permitted only while the row
  is unfinished (`RESERVED` or `COMMIT_ISSUED`) **both before and after the
  statement**. A finished attempt never acquires one — not in a later
  statement, and not in the same statement that performs the terminal
  transition.
- Whenever both identity columns are non-null in a row they are equal, in
  either write order.

These four triggers are part of the schema-object verification at startup: a
store missing any required trigger fails closed as `store_schema_mismatch`.
Migration `0003_cleanup_staging_identity.sql` adds the column and the
triggers; it is purely additive (`ADD COLUMN` plus `CREATE TRIGGER`), rebuilds
no table, and existing rows receive NULL — no attempt written before migration
3 carries a cleanup identity. Migration
`0004_strengthen_cleanup_identity.sql` drops and recreates
`attempts_cleanup_id_unfinished_only` with the strengthened two-sided phase
condition shown above; it touches no table and no row, so stores that already
applied migration 3 converge to the identical final schema and the audit-chain
identity is trivially preserved. (0003's original trigger evaluated only
`OLD.phase`; review found the combined-statement gap, and the owner chose
schema-level strengthening.)

`pending_contents` is the only table that allows `DELETE`. Its deletion is
permitted only when the referenced approval is terminal **and** any permit is
terminal (enforced by a trigger).

### 8.4 Transaction boundaries
- Every row of section 7.4 is exactly one `BEGIN IMMEDIATE … COMMIT`.
- **No transaction is held open across filesystem I/O.** The commit-gate transaction
  (P5) commits **before** the rename is issued. This keeps lock hold times bounded
  and makes "rename issued" durable before it can happen.
- Audit append (section 12.3) is part of the same transaction as the state change
  it describes.
- `busy_timeout` is 2 s. A lock timeout is a `store_unavailable` denial, never a retry
  loop that could extend past the execution deadline.

### 8.5 Migrations
- Ordered SQL scripts packaged under `src/miku/storage/migrations/NNNN_name.sql`.
  Each script's SHA-256 is recorded in `schema_migrations`.
- At startup, inside one `BEGIN IMMEDIATE`, apply missing scripts in order. If an
  applied script's recorded hash differs from the packaged script, fail closed
  (`store_schema_mismatch`).
- No down-migrations. A store with a higher version than the code knows causes
  startup to fail closed.
- Migrations must preserve audit history exactly. The audit-chain identity —
  the pair (event count, head event hash) established by the full pre-migration
  chain verification (12.6) — is an invariant of the migration step: inside the
  migration transaction, after all pending scripts have applied, the full chain
  is verified again and must have **exactly** the pre-migration identity.
  A migration that alters, inserts into, truncates or rebuilds history
  differently never commits; its failure rolls back the whole batch, including
  its `schema_migrations` rows. A migration that legitimately rebuilds
  `audit_events` by copying every row verbatim (as migration 0002 does)
  satisfies the identity unchanged.
- The expected identity is also written durably into
  `store_meta['migration_audit_identity']` as `"<count>:<head>"` **inside the
  same migration transaction**, before the scripts run. This checkpoint is the
  restart-surviving record of the verification that must still complete; its
  lifecycle and the fail-closed rules around it are specified in 12.6.
- No migration may introduce a path that silently alters audit history. A
  future migration that legitimately needs to change the chain's identity does
  not currently exist and would require an explicit, separately reviewed
  amendment of this section.

### 8.6 What database tampering can and cannot achieve

| Attack (same-user write access to the file) | Result |
|---|---|
| Insert a forged `ISSUED` permit | Not redeemable: no registry entry, and the secret-hash check fails |
| Edit `intent_hash` or `session_id` on a real permit | The trigger blocks it; if the trigger is dropped, the secret hash (covering `binding_digest`) no longer matches and the permit is unredeemable |
| Reset `COMMITTED → ISSUED` | The trigger blocks it; if dropped, the registry entry was already popped, so the permit is not redeemable |
| Delete audit rows or rewrite the chain | Naive edits are detected by chain verification; a full rewrite by the same user is **not** detected (D-7) |
| Delete or corrupt the DB | Denial of service; startup fails closed |

---

## 9. Atomic consumption protocol

### 9.1 Choice of consumption point

| Option | Description | Security property | Verdict |
|---|---|---|---|
| A. Consume after the rename | Mark consumed only after success | A crash between rename and record allows replay → **at-least-once** | Rejected |
| B. Stage first, consume at the commit point | Reserve just before rename | A staging file (a workspace side effect) is created before any permit is consumed; concurrent redeemers both stage | Rejected |
| **C. Reserve before any I/O, then a commit gate before the rename** | `ISSUED→REDEEMING` before handles are opened; `COMMIT_ISSUED` is recorded durably before the rename | At-most-once; a crash before the rename burns the permit with no effect; revocation is linearizable with commit | **Recommended [REC]** |

### 9.2 Protocol (write path)

```mermaid
sequenceDiagram
    autonumber
    participant E as ToolExecutor
    participant DB as SQLite
    participant W as RestrictedWorkspace
    participant FS as NTFS

    Note over E: P0 validate, fingerprint, ws instance, Cedar-1=R, compute intent
    E->>E: pop SecretEntry (registry lock), verify mono expiry, secret_hash, intent, R
    E->>DB: BEGIN IMMEDIATE, UPDATE permits ISSUED→REDEEMING WHERE … (rowcount=1),<br/>INSERT attempt(RESERVED, staging_name), audit, COMMIT
    Note over DB: permit consumed - can never be redeemed again
    E->>W: _execute(request, parts, content, authorize, commit_gate)
    W->>FS: open handles, inspect
    W->>E: authorize() → Cedar-2 == R (existing callback)
    W->>FS: create staging (pre-recorded name), write, FlushFileBuffers, inspect → file_id F
    W->>E: commit_gate(F)
    E->>DB: BEGIN IMMEDIATE, check permit REDEEMING & attempt RESERVED & deadline & boot,<br/>UPDATE attempt COMMIT_ISSUED, staging_file_id=F, audit, COMMIT
    alt gate refused (revoked / expired / DB error)
        W->>FS: discard_created (delete by handle)
        E->>DB: TX REDEEMING→FAILED (or stays REVOKED) + audit
    else gate passed
        W->>FS: NtSetInformationFile(FileRenameInformation)
        alt NTSTATUS != 0
            E->>DB: TX REDEEMING→FAILED + audit
        else success
            W->>FS: inspect renamed handle: identity == F, name == target
            E->>DB: TX REDEEMING→COMMITTED, attempt DONE + audit
            Note over E,DB: if this TX fails → client gets execution_outcome_unknown,<br/>recovery reconciles
        end
    end
```

### 9.3 Failure at each point

| Crash or failure point | Durable state | Filesystem state | Recovery classification | Client sees |
|---|---|---|---|---|
| Before reservation commits | `ISSUED` (secret maybe popped) | unchanged | Startup revokes (`boot_changed`) | error or nothing |
| After reservation, before staging | `REDEEMING/RESERVED` | unchanged | `FAILED` (no rename was ever issued) | connection lost |
| During staging | `REDEEMING/RESERVED` | orphan `staging_name` may exist | `FAILED`; the staging file is deleted by name **after** handle verification (14.3) | connection lost |
| Commit gate TX fails | `REDEEMING/RESERVED` | staging discarded by handle | Live `FAILED`; else recovery `FAILED` | `store_unavailable` |
| After `COMMIT_ISSUED`, before rename | `REDEEMING/COMMIT_ISSUED` | staging exists with id F | Staging has F → `FAILED`, staging deleted | lost or unknown |
| Immediately after rename | `REDEEMING/COMMIT_ISSUED` | target has id F | `COMMITTED (recovery)` | lost or unknown |
| Rename done, final TX fails | `REDEEMING/COMMIT_ISSUED` | target has id F | `COMMITTED (recovery)` | `execution_outcome_unknown` |
| Neither name has F (external deletion, power-loss rollback, file-ID reuse) | `REDEEMING/COMMIT_ISSUED` | ? | `INDETERMINATE` | — |
| Process killed at any point | as above | as above | as above | — |

### 9.4 What can be honestly guaranteed

| Property | Guaranteed? | Why |
|---|---|---|
| At-most-once permit consumption | **Yes** | A conditional update under the DB write lock, plus `UNIQUE(permit_id)` on attempts, plus a popped secret |
| At-most-once filesystem effect per approval | **Yes, within the threat model** | One attempt per permit; the rename is issued at most once; no automatic re-execution exists |
| Exactly-once | **No** | The DB commit and the NTFS rename cannot be coordinated atomically; a crash can lose the outcome |
| Effectively-once, observable | **Mostly** | Identity-based reconciliation resolves most interruptions; the remainder is `INDETERMINATE` and needs a human |
| Durable rename after power loss | **No** | **[FACT]** The workspace flushes the staging file's data (`FlushFileBuffers`), not the directory entry; ARCHITECTURE already notes that flush-before-rename does not guarantee a crash-durable directory update. See 14.4 |

**The permit becomes permanently consumed when the `ISSUED → REDEEMING` transaction
commits.** A retry after any failure needs a **new approval**.

### 9.5 Concurrency
- Two concurrent redeemers in one process: the first pops the registry entry, the
  second finds none → `permit_unavailable`, with no DB write and no I/O.
- Two processes: prevented by the single-instance lock. If the lock were bypassed,
  the second process has no secret, and the conditional update yields exactly one
  winner anyway.
- **[FACT]** `RestrictedWorkspace._execute` holds a process-local `RLock` for the
  operation. It serializes I/O inside one process but **is not relied on** for
  single use.

---

## 10. Human approval architecture

### 10.1 Separation from Cedar
- Cedar decides *whether the operation class is allowed*. Approval decides *whether
  this exact operation may run now*. Both are required for writes; neither implies
  the other.
- **A Cedar Deny never creates an approval request** (invariant 7: approval never
  overrides a hard deny).
- The decision "this tool requires approval" is a static Python table in the
  permits module, `APPROVAL_REQUIRED = frozenset({"write_file"})`. It is **not**
  configuration and **not** policy-controlled in Milestone 4 (D-1). Cedar cannot
  waive approval.

### 10.2 Control-plane surface

**[REC]** Run a second Starlette app on a **separate loopback listener**
(`127.0.0.1:<control_port>`, default 8766) in the same process. Compared with a
second path on the MCP port, a separate listener makes it structurally impossible
for MCP middleware, auth or session state to apply to control requests, and the
reverse.

- Host allowlist `127.0.0.1:<control_port>`. Origin must be absent or exactly
  `http://127.0.0.1:<control_port>`. No CORS. JSON only. Strict request models.
  Body limit 64 KiB.
- Authentication is `Authorization: Bearer <operator session token>`. No cookies,
  which removes the CSRF surface.
- **The MCP bearer token is never accepted.** The control verifier looks up only
  `operator_sessions` and `operators`.

Endpoints (`/control/v1`). Every one is audited (reads at the summary level), and
every response uses closed error codes.

| Method and path | Role | Purpose |
|---|---|---|
| `POST /session` | — (operator credential) | Exchange an operator credential for a session token |
| `DELETE /session` | any | Log out |
| `GET /status` | viewer | Boot ID, policy revision, tool-set fingerprint, workspace instance, store health |
| `GET /approvals?state=&after=` | viewer | Metadata: tool, resource path and path key, agent, session, sizes, digests, expiry |
| `GET /approvals/{id}` | viewer | Full metadata plus `intent_mj1` (canonical document) |
| `GET /approvals/{id}/content` | approver | Exact pending content (UTF-8 JSON string) and `content_sha256` |
| `POST /approvals/{id}/approve` | approver | Body `{"intent_hash","content_sha256"}`, both required and must match |
| `POST /approvals/{id}/reject` | approver | Body `{"intent_hash","reason_code"}` |
| `GET /permits?state=` | viewer | Permit metadata (never the secret, never `secret_hash`) |
| `POST /permits/{id}/revoke` | approver | P3/P4 |
| `GET /audit?after_seq=&limit≤500` | auditor | Redacted events |
| `GET /audit/verify` | auditor | Run chain verification; return head `seq` and hash |
| `POST /attempts/{id}/annotate` | approver | Annotate an `INDETERMINATE` outcome (audit only) |

There is **no endpoint that changes policy, tool manifests, workspace bindings or
operators** in Milestone 4. Operators are managed through a local CLI (10.4).

### 10.3 Roles and permissions (bitmask)

| Capability | viewer (1) | approver (2) | auditor (4) | admin (8) |
|---|---|---|---|---|
| View pending metadata | ✓ | ✓ | ✓ | ✓ |
| View pending **content** | | ✓ | | |
| Approve / reject | | ✓ | | |
| Revoke permits | | ✓ | | ✓ |
| Read audit / verify chain | | | ✓ | ✓ |
| Manage operators (CLI only) | | | | ✓ |
| Change policy bundles | — not available in M4 (restart with reviewed files only) — | | | |

Roles are independent bits. `admin` does **not** imply `approver`. A demo may give
one human `approver|auditor`.

### 10.4 Operator credentials and sessions
- **Provisioning:** `miku-operator add --name … --roles approver,auditor` runs
  against the store while the gateway is stopped (it needs the single-instance
  lock). It prints a credential (`op1_` + `secrets.token_urlsafe(32)`) **once**.
  Only `SHA-256("miku-operator-credential/1\0" ‖ credential)` is stored. Because the
  credential is 256-bit random, a slow KDF is unnecessary.
- **Credential grammar** is distinct from the MCP token grammar (the `op1_`
  prefix), so a token pasted into the wrong place is rejected syntactically.
  **[FACT]** The MCP grammar is `[A-Za-z0-9_-]{32,512}` (`miku.config.is_bearer_token_syntax`).
- **Handoff to the future TUI (D-5, approved):** manual secure paste. The
  operator copies the once-printed credential into the TUI login prompt. Miku
  writes no credential file. Windows Credential Manager is revisited later.
- **Session tokens:** 256-bit random, stored hashed, 15-minute idle and 8-hour
  absolute lifetime, bound to `boot_id` (all revoked at restart).
- **Login failures** are rate-limited (5 per minute per listener) and audited.
  Credential comparison is by hash lookup. Validate the grammar before hashing, as
  in ADR-032.
- **Disabling an operator** revokes all of its sessions in the same transaction.

### 10.5 Approval semantics
- **Echo binding:** approve and reject require the operator to submit the
  `intent_hash` and `content_sha256` that were displayed. This proves the decision
  applies to the reviewed bytes, closes a display/approve race, and makes a TUI bug
  that shows the wrong item fail closed.
- **Re-validation at approval** (A2): the approval must not be expired, must be for
  the current boot, and the current boot's policy revision, tool-set fingerprint and
  workspace instance must equal the approval's. Any mismatch → `CANCELLED`.
- **Separation of duties:** agent identities and operator identities live in
  disjoint namespaces (the `op:` prefix and separate tables). A single human holding
  `approver` cannot be prevented from approving their own agent's request in a
  one-person demo. A two-person rule is future work (D-8).
- **Expiry (D-3, approved):** approval TTL 240 s, permit TTL 120 s. These are
  fixed constants (`APPROVAL_TTL_SECONDS`, `PERMIT_TTL_SECONDS` in
  `miku.domain.permits`), not configuration. A permit binding whose lifetime is
  not exactly 120 s is rejected.

### 10.6 Pending caps
At most 8 `PENDING_APPROVAL` per session and 64 globally. Requests beyond that get
`approval_queue_full` and an audit event. Identical intents deduplicate (A1′).

### 10.7 Session liveness
**[FACT]** MCP sessions idle out after 300 s (`SESSION_IDLE_TIMEOUT_SECONDS`), and
the SDK owns session state in memory. A permit bound to a dead session is simply
unredeemable, because a new session has a new ID. The approval TTL should not exceed
the session idle timeout (D-3); the approved 240 s is below the 300 s idle timeout.
Detecting session termination early is **[OPEN]**:
the SDK exposes no termination hook that was verified here.

### 10.8 Relationship to the Milestone 5 TUI
This specification defines only the control API contract. **[OPEN]** The user
referenced an existing, user-selected TUI template. **No such template exists in this
repository**: `docs/`, `README.md`, `AGENTS.md` and `BUILD_WITH_CODEX.md` were
searched, and only generic Textual references and the suggested views in
`ARCHITECTURE.md` "TUI views" were found. That template must be located and reviewed
before Milestone 5 design. It must not be replaced with a generic design. Section 10.2
must not be shaped around assumed screens.

---

## 11. Tool-definition fingerprint design

### 11.1 Inputs (`miku-tool/1`)

**[FACT]** MCP SDK 2.3.0's `Tool` model has the fields `name`, `title`,
`description`, `input_schema`, `execution`, `output_schema`, `icons`, `annotations`
and `meta`. The live server advertises, for example, `write_file` with
`inputSchema = {"properties":{"content":{"title":"Content","type":"string"},"path":{"title":"Path","type":"string"}},"required":["path","content"],"title":"write_fileArguments","type":"object"}`
and nulls for the other optional fields.

**[FACT]** The advertised schema does **not** state `additionalProperties: false`.
Strictness is enforced separately by `strict_tool_call_parameters` (`_TOOL_ARGUMENTS`)
and the Pydantic domain models. The fingerprint must therefore cover both the
advertised contract and the enforced internal contract.

The per-tool contract document (MJ1; `null` allowed in this schema only):

```json
{
  "v": "miku-tool/1",
  "server": {"name": "miku-gateway", "version": "0.1.0"},
  "sdk": {"package": "mcp", "version": "2.3.0"},
  "advertised": { "…": "Tool.model_dump(mode='json', by_alias=True, exclude_none=False) — all 9 fields" },
  "enforced": {
    "required_arguments": ["content", "path"],
    "allowed_arguments": ["content", "path"],
    "argument_model_schema": { "…": "WriteFileArguments.model_json_schema()" },
    "cedar_action": "write_file",
    "resource_kinds": ["file"],
    "approval_required": true,
    "max_content_bytes": 1048576
  },
  "implementation": {"id": "miku-filesystem", "version": 1}
}
```

`tool_fingerprint = H("miku-tool/1", MJ1(doc))`. `tool_set_fingerprint` =
`H("miku-tool-set/1", MJ1({tool: fingerprint, …}))` over all three tools.

Arrays derived from sets are sorted. JSON schema output must pass MJ1 validation; a
float anywhere fails startup, which is fail-closed and deliberately noisy.

### 11.2 Trusted expected values
- **[REC]** Ship `src/miku/integrity/tool_manifest.json` (package data) containing
  the expected `tool_set_fingerprint` and per-tool fingerprints. It changes only in
  reviewed commits. A unit test recomputes the values and fails on drift, so changes
  are intentional.
- **Never** use client-provided tool definitions. Miku is the server, and the
  fingerprint is computed from the server's own `list_tools()` output and internal
  tables.

### 11.3 Verification points
1. **Startup:** after `create_mcp_server`, compute the fingerprints from
   `await server.list_tools()` plus the internal descriptors. If they differ from the
   manifest, startup fails (`tool_fingerprint_mismatch`, audited). Record them in
   `tool_fingerprints` for the boot.
2. **Per invocation:** the executor reads the boot-verified fingerprints from an
   immutable, set-once holder. They enter the intent, so a permit from a boot with
   different fingerprints cannot match.
3. **At approval:** the approval's `tool_set_fingerprint` must equal the current boot's.

### 11.4 Invalidation
Any change to the tool contract changes `tool_set_fingerprint`. That requires a code
change, which requires a restart. Startup cancels every pending approval and revokes
every `ISSUED` permit. Old permits also fail intent matching.

### 11.5 Limitation: implementation identity
`implementation.version` is a manually bumped constant. A behavior change in
`RestrictedWorkspace` without a bump is **not** detected. **[REC]** Add a tripwire
test that hashes the source of `authorization/service.py`, `workspace/sandbox.py`,
`workspace/_windows.py`, `workspace/paths.py` and `gateway/server.py`. The test must
be updated in the same commit as a version bump, which makes silent changes visible
in review. Runtime hashing of installed files (for example from wheel `RECORD`) is
possible but does not work for editable installs; this is **[OPEN]**.

---

## 12. Durable audit design

### 12.1 Audit vs. diagnostics
**[FACT]** `miku.logging` emits allowlisted JSON diagnostics to a stream, with closed
events only (`application_started`, `configuration_rejected`, `policy_decision`,
`unstructured_suppressed`). It is not durable, not transactional and not
tamper-evident. It stays as operational diagnostics. **Durable audit is the
`audit_events` table only.**

### 12.2 Event types (closed enum, `miku-audit/1`)

`boot_started`, `boot_stopped`, `recovery_started`, `recovery_completed`,
`workspace_instance_registered`, `workspace_instance_mismatch`,
`tool_fingerprints_verified`, `tool_fingerprint_mismatch`,
`request_received`, `request_rejected` (validation; closed code),
`policy_decided` (effect, reason, revision, and phase `initial|redeem|pre_io`),
`policy_revision_mismatch`,
`approval_requested`, `approval_request_deduplicated`, `approval_queue_full`,
`approval_granted`, `approval_rejected`, `approval_expired`, `approval_cancelled`,
`permit_issued`, `permit_reserved`, `permit_unavailable` (redeem miss; closed reason),
`permit_expired`, `permit_revoked`, `revoke_too_late`,
`commit_issued`, `execution_committed`, `execution_failed`, `execution_indeterminate`,
`attempt_annotated`, `staging_orphan_found`, `staging_orphan_deleted`,
`operator_login_succeeded`, `operator_login_failed`, `operator_logout`,
`operator_session_expired`, `operator_access_denied`, `audit_verified`.

`attempt_annotated` carries a closed reason: recovery annotations (actor RECOVERY)
use `AttemptAnnotationReason`; operator annotations of `INDETERMINATE` attempts
(actor OPERATOR, endpoint in 10.2) use the disjoint `OperatorAnnotationReason`
vocabulary — `target_verified_correct`, `target_verified_incorrect`,
`target_restored_manually`, `investigated_no_action` — and are strictly additive
audit evidence that never alters attempt, permit or filesystem state (ADR-056).
The recovery write-ahead deletion protocol (14.3) uses three of the recovery reasons:

| Reason | Meaning — none of these is a claim that Miku deleted a file |
|---|---|
| `staging_deletion_intended` | Recovery verified the exact recorded staging object and durably recorded its intent to delete it, binding the object's identity to the attempt's `cleanup_staging_file_id` in the same transaction. This event states an intent only; it is written **before** any deletion. |
| `staging_deletion_unconfirmed` | A later recovery found the recorded name absent while an intent was unfinished. The deletion may have happened (the process may have died after deleting), but it cannot be attributed to Miku, so **no deletion is claimed** and no `staging_orphan_deleted` is written. |
| `staging_deletion_unresolved` | A later recovery found a different object, a directory, a reparse point, a multiply-linked or an uninspectable entry at the recorded name — or the workspace could not be inspected at all. Nothing was or will be deleted by recovery; the disposition is unresolved and left to the operator. |

Annotations never alter a terminal outcome; they are audit evidence attached
to one attempt. `staging_orphan_deleted` remains the only deletion-completion
event and is written exclusively as specified in 14.3.

Store-integrity failures (`quick_check`, migration mismatch, chain verification) are
**not** durable audit events: they are reported only through diagnostics (12.6).

### 12.3 Record and chain

Each event payload is a typed, frozen Pydantic model, serialized with MJ1.
`event_hash = H("miku-audit/1", prev_hash_bytes ‖ MJ1({seq, event_id, at, boot_id,
event_type, actor_kind, actor_id, approval_id, permit_id, request_id, payload}))`.
The genesis `prev_hash` is `H("miku-audit-genesis/1", store_id)`.

Append procedure, inside the caller's `BEGIN IMMEDIATE`:
1. Read `(seq, event_hash)` of the last row.
2. Compute the new hash.
3. Insert with `seq = last + 1`.

The contiguity trigger rejects gaps. Because the transaction holds the write lock,
the chain is linear without any other lock.

### 12.4 Redaction rules

| Data | In audit? |
|---|---|
| Write content | **Never.** Only `content_sha256` and `content_bytes` |
| Read content, listing names | Never. Only counts and sizes |
| MCP bearer token, operator credentials or session tokens, permit secrets, `secret_hash` | **Never** |
| Resource `path` and `path_key` | Yes (ASCII grammar, needed for accountability) |
| Agent, session, gateway and workspace IDs, revisions, fingerprints, digests | Yes |
| Error details | Closed codes only, never native messages (consistent with `FailureCode`) |

A **secret-canary test** (section 18) writes known canary strings as content, tokens
and credentials, then scans the entire database file, WAL and diagnostics output for
them. The only permitted occurrence is the content inside `pending_contents` while
the approval is pending.

### 12.5 Failure behavior
If an audit append fails, the transaction aborts and the operation is denied
(`audit_unavailable`). This includes requests that would have been denied anyway:
the denial still happens, and the audit gap is visible in diagnostics.

### 12.6 Verification
- At startup: full chain verification. **On failure (D-7, refinement 3):**
  - **nothing is appended** to the chain, and no other write is made to the store.
    Verification and any integrity check open the database read-only
    (`file:…?mode=ro`), so a failed check cannot modify the file or its WAL;
  - the store files (`miku.sqlite3`, `-wal`, `-shm`) are preserved as-is for
    investigation. There is no automatic repair, truncation or re-genesis;
  - neither listener is started (the MCP and control ports stay offline) and the
    process exits with a non-zero status;
  - the incident is reported only through the separate diagnostic channel: a
    closed `miku.logging` event (for example `audit_chain_invalid`, with the
    failing `seq` and a closed reason, never payloads) on stderr.
  The same rules apply to `quick_check` failure and migration-hash mismatch.
  Recovery is a manual operator procedure (restore a `VACUUM INTO` backup or start
  a new store); it is documented in the M4.6 runbook.

#### 12.6.1 Audit-chain identity across migrations

Because migration scripts execute inside the store they must not be able to
rewrite history, startup verification is layered around the migration step:

1. **Pre-migration capture.** Before any write, the full chain verification
   runs read-only and its result — event count and head event hash — becomes
   the *expected identity*. Because the head hash recursively covers every
   event back to the genesis (which is bound to `store_id`), equal count and
   head hash mean the same history.
2. **In-transaction verification.** The migration transaction
   (`BEGIN IMMEDIATE`) first re-reads the current count and head and requires
   them to equal the expected identity, then records the checkpoint
   `store_meta['migration_audit_identity'] = "<count>:<head>"` in the same
   transaction, applies the pending scripts, and finally verifies the full
   chain **inside the transaction**. Any mismatch — altered, inserted, missing
   or truncated history — aborts before COMMIT: nothing of the batch persists,
   including migration version rows.
3. **Post-commit verification.** After COMMIT, the full chain is verified once
   more on a fresh read-only connection and must equal the same expected
   identity.
4. **Checkpoint finalization.** Only after step 3 succeeds is the checkpoint
   removed, by a conditional delete (`DELETE … WHERE key=? AND value=?`) that
   must affect exactly one row.

When no migration is pending and no checkpoint exists, the single pre-write
full verification is unchanged and is not repeated. **When a checkpoint does
exist — with or without pending migrations — the guard is fully active**: a
malformed or mismatching checkpoint fails startup closed exactly as in a
migration window (verified empirically in both configurations), and a
checkpoint that **matches** the freshly verified chain takes the normal
verification-and-finalization path: the conditional delete clears it and
startup completes. A matching checkpoint is consistent with proven chain
integrity, so finalizing it is correct; it is the state an interrupted
class-3 retry or a completed-but-unfinalized migration leaves behind.

**Failure classes and success path.** The checkpoint protocol distinguishes
five situations; they have different durability, retry and operator semantics:

| # | Situation | This start | Durable state afterwards | Later starts | Operator needed? |
|---|---|---|---|---|---|
| 1 | Malformed checkpoint value, or the chain's verified identity does not equal the checkpoint | Refused (`audit_chain_invalid`), nothing written, no listener | Checkpoint row **unchanged** — never modified, never silently cleared | Refuse identically and indefinitely; the failure **cannot be forgotten**, because the mismatching evidence itself persists | **Yes** — manual recovery (below) |
| 2 | Post-commit verification finds the committed chain changed (corruption or tampering in the commit window) | Refused (`audit_chain_invalid`), nothing written, no listener | Checkpoint persists as the durable record of the identity the chain must have | Refuse identically and indefinitely; cannot be forgotten | **Yes** — manual recovery; nothing is repaired, truncated or re-verified away |
| 3 | Checkpoint and chain are consistent, but finalization itself fails transiently (SQLite or I/O error in the deletion transaction) | Refused (`store_unavailable`), nothing written, no listener | Checkpoint persists unmodified | **Retried honestly**: each later start re-verifies the full chain against the checkpoint and, only on proof, retries finalization. Once the transient error clears, startup completes with no operator action. The checkpoint is never bypassed: the retry always includes the full proof. | No — self-resolving once the environment recovers |
| 4 | The conditional deletion affects zero rows — the checkpoint row is missing or changed in the narrow window between this start's own verification and finalization | Refused (`audit_chain_invalid`) | Whatever the out-of-band write left | Behavior depends on the resulting state, evaluated fresh at the next start: a still-present inconsistent checkpoint is class 1; a genuinely absent checkpoint means there is nothing left to finalize, and startup proceeds **after the full chain verification that always runs regardless** | Only if the investigation warrants it — see below |
| 5 | A checkpoint is present and **matches** the freshly verified chain — the state left by an interrupted finalization, including when no migration is pending | Proceeds | Checkpoint cleared by the conditional finalization delete | Normal operation; no checkpoint machinery engaged | No — this is the success path, not a failure |

Class 4 is reachable only through a write to the store outside Miku's own
single-instance lock (the lock prevents any second Miku process), i.e. within
the same trust-boundary assumptions as the unkeyed chain (12.7). Its refusal is
defense-in-depth. It is honestly noted that this narrow class cannot be made
permanently fail-closed — if the checkpoint is gone, later starts proceed on
the strength of the full chain verification alone — and that this is safe
because the checkpoint is an additional guard for the migration window, never
a substitute for verification: every startup verifies the complete chain
read-only before any write, whether or not a checkpoint exists.

**No repair.** In no failure class does startup modify audit history, truncate
the chain, re-genesis, or rewrite or delete the checkpoint to make the error
go away. The store files are preserved as-is for investigation.

**Operator recovery.** Recovery from class 1 or 2 is a manual operator
procedure:

1. **Preserve the original artifact.** Do not start destructive steps against
   the only copy. Copy the store files (`miku.sqlite3`, `-wal`, `-shm`) aside
   first and investigate the copy.
2. **Never overwrite or reinitialize in place.** Startup will not do this
   either — it fails closed — and the operator must not bypass that by hand.
3. **Establish provenance before deciding.** A schema-less or truncated
   database file is not automatically worthless and not automatically
   malicious: a zero-byte file created by an interrupted first initialization
   of a never-used store is a different artifact from a previously used
   database that was truncated or damaged. Determine which it is — file
   timestamps, backup history, whether the gateway ever completed a boot —
   before choosing a remedy. Treat the artifact as evidence until provenance
   is established.
4. **Remediate only through a controlled procedure:** restore a known-good
   `VACUUM INTO` backup, or — only after determining the artifact never held
   state worth preserving — move the artifact aside (never delete it
   irreversibly as a first response) and start a new store. The general
   restore procedure is documented in the M4.6 runbook.

Consistent with Miku's fail-closed design, the operator workflow never
includes editing the database to satisfy a check.

- On demand through `GET /audit/verify`.

### 12.7 Tamper evidence: options

| Option | Detects | Does not detect |
|---|---|---|
| **Unkeyed hash chain (M4 minimum)** | Accidental corruption; naive edits, inserts and deletes | Full recomputation by anyone with write access |
| Keyed chain (HMAC, DPAPI-protected key) | Other Windows users and offline disk access without the user's DPAPI keys | The same user, who can unprotect the key |
| External anchoring (export the head hash to the operator or another medium) | Rewrites after the anchor | Rewrites before the anchor |

Recommended: unkeyed chain in Milestone 4, with head hash shown in
`/status` and `/audit/verify`; keyed chain and anchoring in Milestone 6 (D-7).

### 12.8 Milestone 4 minimum vs. Milestone 6
- **Milestone 4 (required before any production enablement):** the table, triggers,
  chain, startup verification, every event type in 12.2 on the paths that exist,
  redaction, transactional coupling, and the canary test.
- **Milestone 6:** retention and rotation policy, export, anchoring and keyed chain,
  query and filter UX, metrics, auditing of MCP transport-level 401/403/413 (today
  these never reach the executor and are diagnostics only), and volume controls.

### 12.9 Retention [DECISION D-9]
Default: keep audit indefinitely in Milestone 4, because the demo volume is small and
deletion would break the chain. Pending content is deleted when an approval or permit
reaches a terminal state (8.3).

---

## 13. Filesystem execution integration

### 13.1 Current sequence [FACT]

`ToolExecutor.execute` does the following, in order:
1. Optional deadline set-up.
2. Revalidate the `ToolRequest`.
3. Check `workspace_mismatch`.
4. Call `validate_path`.
5. Encode the content as strict UTF-8 and apply the size limit.
6. Call `resource_for`.
7. Run `_authorize` #1, keeping its revision.
8. Call `RestrictedWorkspace._execute(request, parts, content, authorize)`. Inside
   it, under the `RLock`: check the root identity, open handles, call `authorize()`
   (Cedar #2 must equal the revision), recheck metadata, then `_write_file`.
   `_write_file` creates the staging file with a random name, writes, flushes,
   inspects, closes the old target, and calls `rename_created`; on an exception it
   calls `discard_created`.

**[FACT]** The deadline is checked inside `authorize()`, which runs before staging,
but **not** between staging and rename.

### 13.2 Required changes (specification for M4.4 and M4.5)

| Location | Change |
|---|---|
| `ToolExecutor.__init__` | New keyword-only `permits: PermitGate \| None = None`. `None` means **every `write_file` is denied with `permit_unavailable` after Cedar #1**. This structurally removes "Allow alone writes" from every composition, including tests. |
| `ToolExecutor.execute` after step 7 | For tools in `APPROVAL_REQUIRED`: compute the intent → `permits.lookup_and_reserve(intent, trusted_ctx, revision)`. That returns either `ApprovalRequired(approval_id)`, raised as a new `WorkspaceError("approval_required")` subtype carrying the ID, or a `Reservation(attempt_id, staging_name, …)`. Any other outcome is a closed denial. |
| Write-size validation before approval creation | Preserve the current ordering in which the executor applies the workspace's actual `limits.max_file_bytes` before authorization, intent creation, approval creation, or reservation. `MAX_WRITE_CONTENT_BYTES` is only the hard global intent maximum. If a future refactor moves intent construction earlier, the effective workspace-specific limit must instead be part of trusted boot state and must agree with the executor's configured limit; otherwise approval creation must fail closed. |
| `authorize()` callback | Unchanged semantics. For writes, it additionally asserts `revision == reservation.policy_revision`. |
| `RestrictedWorkspace._execute` and `_write_file` | Accept `staging_name: str` (from the reservation, instead of generating one) and `commit_gate: Callable[[FileIdentity], None]`. `_write_file` calls `commit_gate(info.identity)` **after** the final staging inspection and parent check, and **before** `handle.close()` of the old target and before `rename_created`. If the gate raises, the existing `except BaseException: discard_created` path runs. |
| After `rename_created` returns | Inspect the renamed handle (`expected_name=name`); its identity must equal F. Return identity evidence to the executor, which records P6. If the inspection fails, the result is `execution_outcome_unknown` and recovery decides. |
| Staging name | Generated by `PermitService` as `.miku-stage-<64 hex>.tmp` (same format as today) and recorded at reservation. **[FACT]** `validate_path` rejects names starting with `.miku-`, so clients cannot address it. |
| `GatewayDispatcher.execute` | Map `approval_required` to a structured error carrying `approval_id` (a UUID, not a secret). For writes, do **not** abandon the worker thread on timeout once reserved; see 13.5. |
| Production composition (`server_cli`) | **Unchanged in M4:** `ToolExecutor(workspace)` with no `policy_engine` and no `permits`. Deny-all. |

Why not "a permit check beside the Cedar check": a check at step 7 alone would leave
the window between that check and the rename, which includes the second Cedar
evaluation, staging and lock waits, with no record that the rename was about to
happen. It would also make revocation non-linearizable. The commit gate places the
last decision at the last moment before the side effect, which ADR-035 and AGENTS.md
require ("authorization immediately before the protected side effect").

### 13.3 Reads and listings
In Milestone 4, `read_file` and `list_files` do not require approval (D-1). They
still compute the intent for audit, check fingerprints and the workspace instance,
and emit `request_received` and `policy_decided` events in permit-capable test
compositions. Production remains deny-all for them as well.

### 13.4 New closed failure codes (extend `FailureCode`)
`approval_required`, `approval_queue_full`, `permit_unavailable`, `permit_mismatch`,
`revision_mismatch`, `tool_fingerprint_mismatch`, `workspace_instance_mismatch`,
`store_unavailable`, `audit_unavailable`, `revoke_too_late`, `execution_outcome_unknown`,
`operation_in_progress` (7.6). They are added to `FailureCode` in M4.4, together with
the executor wiring that can raise them, so the gateway never exposes an unused code.
M4.0 defines its own closed `PermitDomainFailure` codes in `miku.domain.permits`.
Public MCP responses must not distinguish "no permit" from "wrong secret" from "expired"
beyond `permit_unavailable`. Detailed reasons go to audit only.

### 13.5 Gateway timeout semantics [FACT → REC]
**[FACT]** `GatewayDispatcher.execute` runs the executor with
`anyio.to_thread.run_sync(..., abandon_on_cancel=True)` inside
`move_on_after(timeout + 0.25)`. On timeout it returns `execution_timeout` while the
abandoned thread keeps running. That is acceptable for deny-all, but **for a reserved
write it would misreport an operation that may still commit.**

**[REC]**
- The executor checks the deadline inside `commit_gate`, so no rename is issued after
  the deadline.
- For `write_file`, the dispatcher uses `abandon_on_cancel=False` and waits for the
  executor. Its own deadline bounds the wait, except for a native syscall already
  in progress, which is the existing documented residual.
- If the dispatcher nevertheless times out after reservation, it returns
  `execution_outcome_unknown`, never `execution_timeout`.

### 13.6 Test fixture impact [FACT]
`tests/conftest.py::workspace_case` seeds files by calling `write_file` through
`ToolExecutor` with the permitting `FixturePolicy`. About 37 write uses across
`tests/integration` and `tests/security` depend on Allow-alone writes. After M4.4,
those writes are denied with `permit_unavailable`. **[REC]** Add
`tests/permit_support.py` with a helper that drives the **real** flow (request →
approval → test operator approve → redeem) against a temp-directory store. **No
auto-approving class may be added under `src/`.** Do not weaken existing assertions.

---

## 14. Crash recovery strategy

### 14.1 When it runs
At startup, in exactly this order:

1. **State-directory validation and protection.** The state-directory path is
   validated as a safe, local NTFS directory (and created with a private DACL
   if missing), and its owner-only ACL is verified — **before the instance
   lock is acquired**, because the lock file and the database are themselves
   created inside this directory: nothing may be written into a location whose
   ownership and type have not been verified.
2. The single-instance lock is acquired.
3. Read-only storage verification: `quick_check`, applied-migration checksum
   verification, foreign-key check, and the full pre-write audit-chain
   verification, including comparison against any durable migration checkpoint
   (12.6.1). The foreign-key check runs here, read-only, before any migration
   transaction or other write: a store with referential violations is refused
   before any migration, checkpoint, audit or state write can commit against it.
4. Migration execution, if any migrations are pending, **with audit-chain
   identity preservation (12.6.1)**: identity re-read, durable checkpoint write,
   script application and in-transaction full verification in one transaction.
5. Post-migration audit-chain verification, read-only, against the same
   expected identity.
6. **Schema-object verification**: required triggers present, exact
   state-machine edge-table contents, foreign-key consistency — after the
   post-migration chain verification and before any workspace check. This is
   an additional integrity check; the pre-write foreign-key check in step 3 is
   the one that protects migration writes.
7. Checkpoint finalization (12.6.1), then database-file ACL revalidation: the
   database file's owner-only ACL is verified once more before the store is
   returned. (The state directory's ACL was already verified in step 1; no
   further directory revalidation exists.)
8. Workspace-instance verification and tool fingerprint verification, then
   creation of the new boot row.
9. Recovery (14.2/14.3).
10. Application composition.
11. Only then do the listeners start accepting connections.

A failure of any step prevents both listeners and exits non-zero. Recovery
never runs against an unverified store, and no listener ever accepts a
connection before recovery completes.

### 14.2 Flow

```mermaid
flowchart TD
    S[Startup] --> L{single-instance lock?}
    L -- no --> X[exit 2]
    L -- yes --> Q{quick_check ok and migrations ok?}
    Q -- no --> X
    Q -- yes --> A{audit chain verifies?}
    A -- no --> X2[diagnostics only: audit_chain_invalid, store untouched, exit 2]
    A -- yes --> WI{workspace instance matches registry?}
    WI -- no --> X3[record mismatch, exit 2 - operator rebind needed]
    WI -- yes --> FP{tool fingerprints == manifest?}
    FP -- no --> X4[record mismatch, exit 2]
    FP -- yes --> B[new boot row, prior boot with ended_at NULL ⇒ recovery_started]
    B --> C1[ISSUED permits → REVOKED boot_changed]
    C1 --> C2[PENDING approvals → CANCELLED boot_changed]
    C2 --> R{for each unfinished attempt}
    R -- durable deletion intent exists --> RI{object at recorded name == cleanup identity?}
    RI -- same object --> RD[delete by handle under the existing intent, no second intent]
    RD -- deletion observed --> RF1["Permit: REDEEMING→FAILED<br>Attempt: phase=DONE, outcome=FAILED, outcome_source=recovery<br>evidence: execution_failed + staging_orphan_deleted"]
    RD -- deletion fails --> RF2["Permit: REDEEMING→FAILED<br>Attempt: phase=DONE, outcome=FAILED, outcome_source=recovery<br>evidence: execution_failed + annotated staging_cleanup_failed"]
    RI -- absent --> RU["Permit: REDEEMING→FAILED<br>Attempt: DONE/FAILED/recovery<br>evidence: execution_failed + annotated staging_deletion_unconfirmed — no deletion claimed"]
    RI -- different, reparse, multi-link or uninspectable --> RX["Permit: REDEEMING→FAILED<br>Attempt: DONE/FAILED/recovery<br>evidence: execution_failed + annotated staging_deletion_unresolved — never deleted"]
    R -- phase RESERVED, no intent --> F1{staging entry present and safe?}
    F1 -- yes --> W1["TX1: commit intent + cleanup identity"] --> D1{deletion observed?}
    D1 -- yes --> FAIL["Permit: REDEEMING→FAILED<br>Attempt: phase=DONE, outcome=FAILED, outcome_source=recovery<br>evidence: execution_failed + staging_orphan_deleted"]
    D1 -- no --> FAILF["Permit: REDEEMING→FAILED<br>Attempt: DONE/FAILED/recovery<br>evidence: execution_failed + annotated staging_cleanup_failed — object remains, no completion claimed"]
    F1 -- no entry at all --> FAILN["Permit: REDEEMING→FAILED<br>Attempt: DONE/FAILED/recovery<br>evidence: execution_failed only"]
    F1 -- unsafe or uninspectable entry --> FAILU["Permit: REDEEMING→FAILED<br>Attempt: DONE/FAILED/recovery<br>evidence: execution_failed + annotated unsafe_staging_entry — never deleted"]
    R -- phase COMMIT_ISSUED, no intent --> T{target entry identity == staging_file_id?}
    T -- yes --> COM["Permit: REDEEMING→COMMITTED<br>Attempt: phase=DONE, outcome=COMMITTED, outcome_source=recovery"]
    T -- no --> SG{staging entry identity == staging_file_id?}
    SG -- yes --> W2["TX1: commit intent + cleanup identity"] --> D1
    SG -- no --> IND["Permit: REDEEMING→INDETERMINATE<br>Attempt: phase=DONE, outcome=INDETERMINATE, outcome_source=recovery"]
    RF1 --> N[next]
    RF2 --> N
    RU --> N
    RX --> N
    FAIL --> N
    FAILF --> N
    FAILN --> N
    FAILU --> N
    COM --> N
    IND --> N
    N --> O[scan workspace for unknown .miku-stage-* : audit staging_orphan_found, do NOT delete]
    O --> SV[serve]
```

The diagram classifies outcomes; **the per-case matrix in 14.3 is
authoritative** for the filesystem-action, audit-evidence and
startup-continuation columns of every branch, including the scan-fail-closed
interaction that a diagram node cannot express. Every terminal node carries
both state machines explicitly — the **permit** state transition and the
**attempt** phase/outcome — because they are distinct machines that happen to
advance in the same transaction.

### 14.3 Rules
- All filesystem probes use the existing handle-relative primitives (`open_child`,
  `inspect_handle`) from the pinned root and recorded `parent_path`. Paths are never
  reconstructed as strings for `os` calls.
- **Transactions.** Every durable recovery transition or annotation is committed
  atomically with its corresponding audit evidence: no state change is ever
  durable without its audit event, and no audit event without its state change.
  The deletion protocol intentionally uses **separate** transactions in a fixed
  order — the deletion-intent transaction commits before any filesystem
  deletion, and the finalization transaction (outcome plus completion or
  annotation evidence) commits after it — because the durable intent must
  survive a crash that happens during or after the deletion itself.
- **No re-execution.** Recovery never re-executes a protected tool operation,
  never writes new target-file content, and never issues another rename. The
  only things recovery may do are the explicitly specified ones: database state
  updates (attempt finalization, permit and approval transitions), audit
  appends, and verified staging-file deletions under the write-ahead protocol
  below. A `COMMITTED` outcome is only ever *recognized* from pre-crash
  evidence, never produced by recovery.
- Unknown `.miku-stage-*` files (not linked to an attempt) are reported, not deleted.
  This matches **[FACT]** ARCHITECTURE "cleanup after a crash is a trusted operator
  task".
- If the workspace cannot be opened during recovery, every `REDEEMING` attempt goes
  to `INDETERMINATE`, and startup fails closed.

**Write-ahead deletion.** A recovery deletion of a recorded staging file is a
four-step protocol; the ordering is a security requirement:

1. **Verify the exact object.** Using only handle-relative operations from the
   pinned root: the entry at the recorded `parent_path` must have exactly the
   recorded `staging_name`, be a regular file, not a reparse point, and have
   exactly one link. For a `COMMIT_ISSUED` attempt its identity must equal the
   commit-gate `staging_file_id` (which simultaneously proves that Miku's
   rename did not happen). For a `RESERVED` attempt no recorded identity
   exists yet; the exact-name file-type verification is all that is possible,
   and step 2 captures the identity of whatever object passed it.
2. **Commit the intent.** `record_staging_deletion_intent` commits, in one
   transaction: the `attempt_annotated` event with reason
   `staging_deletion_intended`, and the verified object's identity in the
   attempt's `cleanup_staging_file_id` (never in `staging_file_id`). If this
   transaction fails for any reason, **nothing is deleted** and startup fails
   closed. The attempt and permit states are unchanged by this step.
3. **Delete by handle.** Only now is the object deleted, by
   `delete_recorded_staging`, which re-verifies name, file type, reparse
   status, link count and identity on the open handle before unlinking. There
   is no path-based deletion fallback anywhere. If deletion fails or is
   impossible, the attempt is finalized `FAILED` with the
   `staging_cleanup_failed` annotation; no deletion is claimed, and startup
   continues — reporting, not refusal, is the specified behavior for an object
   that cannot be cleaned, while genuinely unsafe entries still fail the
   workspace scan (and therefore startup) closed.
4. **Commit completion.** The attempt's outcome and its audit events commit in
   one transaction. `staging_orphan_deleted` is written **only** when this
   process observed its own delete in step 3 succeed. If this transaction
   fails, startup fails closed with the durable intent still in place.

**Reconciliation of an interrupted intent.** A later recovery that finds an
unfinished attempt carrying a `staging_deletion_intended` annotation reconciles
it **before** identity classification. Two distinct questions must not be
conflated:

- *The attempt's write outcome* — did Miku's rename happen? The durable intent
  already proves the exact recorded staging object existed with the recorded
  identity after the writer died, so **whenever the workspace can be
  inspected** the outcome is `FAILED` (`recovery_no_rename`), never
  `INDETERMINATE`. When the workspace **cannot** be inspected, nothing can be
  proven and the existing specification rule applies unchanged: the attempt is
  `INDETERMINATE`.
- *Whether startup may continue* — an orthogonal decision. Workspace
  unavailability always fails startup closed (`RecoveryError`, no listeners),
  regardless of how attempts are classified. A failure of the workspace scan
  after attempts have been finalized also fails startup closed; the outcomes
  already committed stay committed — fail-closed concerns the listeners, not a
  revision of finished history.

Only the staging disposition is resolved under the identity bound by the
intent — never a freshly inspected assumption:

| Object at the recorded name | Attempt outcome | Action | Recorded evidence |
|---|---|---|---|
| Same identity as `cleanup_staging_file_id` | `FAILED` | Deleted by handle now, **without a second intent** — the existing intent already covers exactly this object | `staging_orphan_deleted` |
| Absent | `FAILED` | Nothing | `staging_deletion_unconfirmed`; **no** `staging_orphan_deleted` — absence is not attributable to Miku |
| Different identity, reparse point, directory, multiply-linked, or uninspectable entry | `FAILED` | Nothing is ever deleted | `staging_deletion_unresolved` |
| Workspace unavailable (whole batch, before any inspection) | `INDETERMINATE` | Nothing | `staging_deletion_unresolved` when an intent exists; startup fails closed |

Repeated recovery never writes a second intent, never changes either recorded
identity, and never duplicates a completion event; terminal attempts are never
revisited.

**Crash-boundary semantics.** Because NTFS and SQLite cannot commit atomically
together, the protocol defines honesty at every interruption point:

| Interruption point | Durable state | Next startup |
|---|---|---|
| Before the intent transaction commits (including a process crash inside it) | No intent, no cleanup identity, file intact — the partial transaction rolls back | Ordinary first-pass recovery; it is as if the intent never existed |
| After intent commit, before the delete | Intent and identity durable, file intact | Reconciliation deletes the same object under the existing intent and records completion |
| After the delete was observed, before or during the completion commit (including completion-audit failure) | Intent durable, file gone or deletion otherwise unproven | Reconciliation records `staging_deletion_unconfirmed` — the deletion is **not** claimed, because it cannot be attributed |
| After completion commits | Terminal, fully evidenced | Nothing further happens |

This is the protocol's stated limit, not a defect: it guarantees that no
deletion ever happens without a prior durable intent and that no deletion is
ever claimed without the executing process having observed it, but a crash in
the narrow window between the two leaves the deletion recorded only as
unconfirmed.

**Substituted objects.** A replacement file, directory, junction or other
reparse point, hard-linked file, or uninspectable entry at a recorded staging
name is never deleted and never followed, in first-pass recovery and in
reconciliation alike; the parent directory, the workspace and any outside
target remain untouched, and the evidence recorded is the appropriate
unresolved/unsafe annotation. This follows from the verification rules above,
not from any judgment call at runtime.

**Complete per-case outcomes.** Every case below is the tested behavior of the
implementation. Permit states and attempt outcomes are separate machines
advanced in the same finalization transaction; `outcome_source` is always
`recovery` and the `FAILED` error code is always `recovery_no_rename`. The
startup column refers to the whole boot: any case can still be followed by a
fail-closed workspace scan when a genuinely unsafe entry exists in the
workspace (verified for directory and junction substitution — the scan then
raises `WORKSPACE_UNAVAILABLE` and no listener starts, with the already
committed outcomes left untouched).

| # | Case | Permit | Attempt | Audit evidence | Filesystem action | Startup |
|---|---|---|---|---|---|---|
| 1 | `RESERVED`, no staging entry present | `REDEEMING→FAILED` | `DONE`/`FAILED` | `execution_failed` | none | continues |
| 2 | Safe staging object present (first pass), deletion observed | `REDEEMING→FAILED` | `DONE`/`FAILED` | `annotated staging_deletion_intended` + `execution_failed` + `staging_orphan_deleted` | object verified, intent committed, then deleted by handle | continues |
| 3 | Safe staging object present (first pass), deletion operation fails | `REDEEMING→FAILED` | `DONE`/`FAILED` | `annotated staging_deletion_intended` + `annotated staging_cleanup_failed` + `execution_failed`; **no** completion event | object remains untouched | continues |
| 4 | Unsafe or uninspectable entry at the staging name (first pass): `RESERVED` | `REDEEMING→FAILED` | `DONE`/`FAILED` | `execution_failed` + `annotated unsafe_staging_entry`; no intent is written | never deleted, never followed | outcome commits; scan then fails closed if the entry is scan-unsafe (verified for directory/junction) — no listeners |
| 5 | `COMMIT_ISSUED`, target identity == `staging_file_id` | `REDEEMING→COMMITTED` | `DONE`/`COMMITTED` | `execution_committed` | none — the pre-crash rename is *recognized*, never re-performed | continues |
| 6a | `COMMIT_ISSUED`, target mismatch/absent, staging identity == `staging_file_id`, deletion observed | `REDEEMING→FAILED` | `DONE`/`FAILED` | `annotated staging_deletion_intended` + `execution_failed` + `staging_orphan_deleted` | object verified, intent committed, then deleted by handle — outcome is `FAILED` regardless, because the intact staging object proves Miku's rename never happened | continues |
| 6b | `COMMIT_ISSUED`, target mismatch/absent, staging identity == `staging_file_id`, deletion operation fails | `REDEEMING→FAILED` | `DONE`/`FAILED` | `annotated staging_deletion_intended` + `annotated staging_cleanup_failed` + `execution_failed`; **no** completion event | object remains untouched | continues |
| 7 | `COMMIT_ISSUED`, neither target nor staging matches, both inspectable | `REDEEMING→INDETERMINATE` | `DONE`/`INDETERMINATE` | `execution_indeterminate` | none | continues |
| 8 | `COMMIT_ISSUED`, target or staging uninspectable | `REDEEMING→INDETERMINATE` | `DONE`/`INDETERMINATE` | `execution_indeterminate` + `annotated target_uninspected`/`staging_uninspected` | none | outcome commits; scan caveat as row 4 applies |
| 9 | Interrupted intent, same object present, deletion observed | `REDEEMING→FAILED` | `DONE`/`FAILED` | `execution_failed` + `staging_orphan_deleted`; **no second intent** | object deleted by handle under the existing intent | continues |
| 10 | Interrupted intent, same object present, deletion fails | `REDEEMING→FAILED` | `DONE`/`FAILED` | `execution_failed` + `annotated staging_cleanup_failed`; no completion event | object remains | continues |
| 11 | Interrupted intent, recorded name absent | `REDEEMING→FAILED` | `DONE`/`FAILED` | `execution_failed` + `annotated staging_deletion_unconfirmed`; **no** completion claim — absence is not attributable to Miku | none | continues |
| 12 | Interrupted intent, different/reparse/multi-link/uninspectable entry at the name | `REDEEMING→FAILED` | `DONE`/`FAILED` | `execution_failed` + `annotated staging_deletion_unresolved` | never deleted, never followed | outcome commits; scan caveat as row 4 applies |
| 13 | Workspace cannot be inspected at all (whole batch, before any per-attempt work) | `REDEEMING→INDETERMINATE` for every unfinished attempt | `DONE`/`INDETERMINATE` | `execution_indeterminate`; plus `annotated staging_deletion_unresolved` **only** for intent-carrying attempts | none | **fails closed** — `RecoveryError`, no listeners |

`staging_cleanup_failed` appears for both first-pass (row 3) and
interrupted-intent (row 10) deletions; in both it means the verified deletion
operation itself did not succeed, no completion is claimed, and startup
reporting — not refusal — is the specified behavior for that attempt, while
genuinely unsafe entries still fail the scan closed. Unknown staging orphans
(no recorded attempt) are never in this matrix at all: they are reported, not
deleted, by the unchanged orphan-scan rule.

### 14.4 Identity-based reconciliation: assumptions and limits
- **[FACT]** `inspect_handle` returns `identity = (volume serial, nFileIndexHigh,
  nFileIndexLow)` from `GetFileInformationByHandle`.
- **Assumption, which must be verified by a test in M4.5:** an NTFS
  `FileRenameInformation` rename within the same directory preserves the file index,
  so the target has the staging file's identity after the rename.
- The NTFS 64-bit file reference includes a sequence number, so reuse of an index
  for a different file is unlikely but not impossible. A match is strong evidence,
  not cryptographic proof. Optionally also compare `content_bytes` and recompute
  `content_sha256` of the target before classifying as `COMMITTED`.
- **Power loss:** the rename is a journaled metadata operation, but it may not yet be
  durable when the process records `COMMITTED`. After power loss, the database (WAL,
  `synchronous=FULL`) can claim `COMMITTED` while NTFS has rolled back. **[REC]** On
  startup after an unclean boot, re-verify the target identity of every `COMMITTED`
  attempt from that boot. A mismatch is audited as `execution_indeterminate`
  (annotation only; the state stays `COMMITTED` because terminal states are never
  left) and the operator is alerted. This is **[OPEN]** for exact semantics, D-10.

---

## 15. Security invariants (Milestone 4)

I1. `write_file` reaches `rename_created` only after a committed `ISSUED → REDEEMING`
    transaction and a committed `COMMIT_ISSUED` transaction for the same attempt.
I2. `ToolExecutor` without a `PermitGate` never writes.
I3. One approval issues at most one permit; one permit has at most one attempt; one
    attempt issues at most one rename.
I4. No state leaves a terminal state. Nothing returns to `ISSUED`.
I5. A redemption succeeds only if the live intent hash equals the permit's. The intent
    covers tool, arguments, content digest, exact path, `path_key`, resource kind,
    agent, gateway, session, workspace, workspace instance, policy revision and tool
    fingerprints.
I6. Cedar is evaluated at initial request, at redemption and immediately before I/O.
    All three must be Allow with revision equal to `permit.policy_revision`.
I7. A Cedar Deny never creates an approval. An approval never overrides validation,
    path, workspace or Cedar denials.
I8. Approval actions require an authenticated operator session with the `approver`
    role. MCP credentials are never accepted on the control plane.
I9. Every state transition and its audit event commit atomically. An audit failure
    denies.
I10. Permit secrets never leave process memory; restart invalidates all issued permits.
I11. No secret, token, credential or write content appears in audit or diagnostics.
I12. Production composition is `DenyAllPolicyEngine` with no `PermitGate`.
I13. Recovery never re-executes. An unprovable outcome is `INDETERMINATE`.
I14. Startup fails closed on store corruption, schema mismatch, audit-chain failure,
     workspace-instance mismatch or fingerprint mismatch.
I15. For one `(session_id, intent_hash)` there is at most one pending approval or one
     active (`ISSUED`/`REDEEMING`) permit, never both. Duplicates never create a
     competing approval or attempt; terminal permits authorize nothing; a repeat of
     an identical write after a terminal permit needs a new approval (7.6).
I16. A store that fails an integrity or chain check is never written to; the
     incident goes to diagnostics only and no listener starts (12.6).

---

## 16. Module and component boundaries

| Module (new unless noted) | Responsibility | Must not |
|---|---|---|
| `miku/domain/canonical.py` | MJ1 validator and serializer, domain-separated hashing | Do I/O |
| `miku/domain/permits.py` | Intent and binding models, state enums, closed reason codes | Import storage |
| `miku/integrity/fingerprints.py` + `tool_manifest.json` | Tool contract documents, fingerprints, manifest check | Trust client definitions |
| `miku/integrity/workspace_identity.py` | Workspace instance ID from a `RestrictedWorkspace` read-only identity property (new public property exposing the existing `_identity`) | Open paths itself |
| `miku/storage/database.py` | Connections, pragmas, instance lock, migrations, `quick_check` | Contain business rules |
| `miku/storage/migrations/0001_initial.sql` | Schema, triggers, edge tables | — |
| `miku/storage/repositories.py` | One function per legal transition, audit append | Expose generic state setters |
| `miku/audit/chain.py` | Event models, append and verify | Accept free-form strings |
| `miku/authorization/permits.py` | `PermitService` (`PermitGate` protocol), `SecretRegistry`, approval creation, reservation, commit gate, finalize | Call the filesystem |
| `miku/authorization/recovery.py` | Startup reconciliation using workspace primitives | Write or rename files |
| `miku/authorization/service.py` (modified) | Insert the permit gate; pass the commit gate and staging name | Lose the single-boundary property |
| `miku/workspace/sandbox.py` (modified) | Accept `staging_name` and `commit_gate`; return identity evidence | Know about permits beyond the callback |
| `miku/control_api/app.py`, `auth.py` | Operator listener, sessions, roles, endpoints | Import MCP auth or share its verifier |
| `miku/operator_cli.py` | `miku-operator` provisioning | Run while the gateway holds the lock |
| `miku/gateway/server.py` (modified) | Map new codes; write-path timeout semantics | Read approvals or permits from arguments |
| `miku/app.py`, `miku/server_cli.py` | **Unchanged composition in M4** | Wire Cedar or `PermitService` into production |

`cedarpy` remains imported only by `miku/policy/cedar.py`. No new runtime dependency
is required, because SQLite comes from the standard library (D-6 may add DPAPI
through `ctypes`, not a package).

---

## 17. Milestone 4 implementation phases

Ordering rationale: fingerprints and workspace identity come **before** approvals,
because approvals bind to them. The executor gate is introduced **together with**
redemption (M4.4), because a gate without redemption would make every write in the
test suite fail with no supported path forward.

### M4.0 — Canonical encoding and domain model (implemented)
- **Objective:** MJ1, hashing, intent and binding models, closed codes, ADRs.
- **Files:** `domain/canonical.py`, `domain/permits.py`, `docs/DECISIONS.md`
  (ADR-036 to ADR-038), `docs/EXECUTION_PERMITS.md` reconciliation (section 21).
  The `FailureCode` extension moved to M4.4 (13.4).
- **Depends on:** user decisions D-1, D-2 and D-3.
- **Invariants:** I5 (the definition only).
- **Tests:** golden vectors (6.2), property tests showing a single-field change
  changes the hash, rejection of floats, bools, lone surrogates, nulls, duplicate
  keys and unknown fields; path spelling vs. key.
- **Done when:** vectors are frozen in the repository; no I/O code exists.

### M4.1 — Durable store and audit chain
- **Objective:** `state_dir` validation, instance lock, SQLite pragmas, migration
  `0001`, triggers, repositories (no executor wiring), audit append and verify.
- **Files:** `storage/*`, `audit/chain.py`.
- **Invariants:** I4, I9, I14 (store part).
- **Tests:** every illegal transition rejected through raw SQL; immutable columns;
  append-only and contiguous audit; chain tamper detection (edit, delete, insert,
  reorder); a second process cannot take the lock; a cross-process conditional-update
  race with `multiprocessing` has exactly one winner; `quick_check` failure on a
  corrupted copy; migration hash mismatch.
- **Done when:** the store is usable in isolation and all tests are green on Windows.

### M4.2 — Integrity: tool fingerprints, workspace instance, boot record
- **Objective:** sections 11 and 5.x workspace identity; boot rows; startup checks.
- **Files:** `integrity/*`, `workspace/sandbox.py` (read-only identity property).
- **Invariants:** I14 (fingerprint and workspace part).
- **Tests:** the manifest matches; any change to description, schema,
  `_TOOL_ARGUMENTS`, model schema, approval flag or SDK version changes the
  fingerprint; a replaced or recreated workspace directory under the same label
  fails startup; a moved directory (same ID, different path) fails.
- **Done when:** startup verification exists in test composition; production still deny-all.

### M4.3 — Approval requests and operator control plane
- **Objective:** approval creation (A1, A1′), caps, pending content, control
  listener, operator CLI, sessions, roles, approve and reject with echo (A2 creates
  the permit row and registry entry, but redemption does not exist yet).
- **Files:** `authorization/permits.py` (partial), `control_api/*`, `operator_cli.py`.
- **Invariants:** I7, I8, I11.
- **Tests:** MCP token rejected on control; wrong role → 403 with audit; echo
  mismatch → 409, nothing changes; expired, revision-mismatched or
  fingerprint-mismatched approval → `CANCELLED`; Host/Origin on control; login rate
  limit; secret canary.
- **Done when:** a pending write can be approved or rejected through the API in tests.

### M4.4 — Permit gate, redemption and filesystem commit protocol
- **Objective:** sections 9 and 13. `PermitGate` in `ToolExecutor`; reservation;
  commit gate in `_write_file`; finalize; gateway code mapping and timeout semantics;
  fixture migration (13.6).
- **Files:** `authorization/service.py`, `authorization/permits.py`,
  `workspace/sandbox.py`, `gateway/server.py`, `tests/permit_support.py`,
  `tests/conftest.py`.
- **Invariants:** I1, I2, I3, I5, I6, I10.
- **Tests:** section 18 groups GATE, BIND, REPLAY, REV, FP, CONC, REVOKE, TIMEOUT.
- **Done when:** the Milestone 4 exit gate in `IMPLEMENTATION_PLAN.md` passes: exact
  approval succeeds; changed args, session, workspace, revision, fingerprint, expired
  permit and replay all fail; a concurrent consume test proves at most one winner.

### M4.5 — Recovery and reconciliation
- **Objective:** section 14, including the NTFS identity-preservation test.
- **Files:** `authorization/recovery.py`, `server_cli.py` startup ordering (still
  deny-all composition), tests.
- **Invariants:** I13.
- **Tests:** fault injection at every row of 9.3 (a hook that raises and also a
  real `os._exit` in a subprocess); recovery classification; no re-execution;
  orphan handling.
- **Done when:** every interruption point has a tested classification.

### M4.6 — Adversarial verification and milestone record
- **Objective:** end-to-end adversarial suite over the real MCP transport and the
  control listener; documentation (`MILESTONE_4.md`, threat model, architecture);
  independent read-only review.
- **Done when:** all phases are green; the review finds no open High or Critical
  issue; production composition is still deny-all and verified by test.

**Prerequisites for any production execution (outside Milestone 4):** everything in
section 20.

---

## 18. Test strategy

Use real SQLite files in `tmp_path` (never `:memory:` for concurrency or durability
tests), real Windows workspaces, the real MCP transport for end-to-end tests, and
the real control listener.

| Group | Representative cases |
|---|---|
| **GATE** | Permitting Cedar + no `PermitGate` → write denied and the file is absent; `DenyAll` + `PermitGate` → Cedar deny and no approval created; production composition test unchanged |
| **CANON** | Golden vectors; one-field mutation matrix over every intent field; path `A.md` vs. `a.md` produces different intents with the same `path_key` |
| **BIND** | After approval, change content by one byte, change path spelling, change to another file, change tool, use another session, another agent token (in tests), another workspace → each yields a **new** approval and the old permit stays `ISSUED` until expiry |
| **REPLAY** | Redeem twice → second `permit_unavailable`; SQL reset of the state to `ISSUED` (trigger dropped in the test) → still unredeemable; restart → revoked |
| **REV** | Swap the Cedar bundle between approval and redemption (test composition restart) → cancelled or revoked; Cedar #2 returning another revision → `policy_error` and the permit becomes `FAILED` |
| **FP** | Change a tool description and restart → startup refuses; manifest drift unit test |
| **WS** | Recreate the workspace directory under the same label → startup refuses; rename the root → refuses |
| **CONC** | N threads redeem one permit → exactly 1 attempt row and 1 file write; N processes race the conditional update → exactly 1 `changes()==1` |
| **REVOKE** | Revoke at RESERVED → staging discarded, no target change; revoke after COMMIT_ISSUED → `revoke_too_late`; a barrier-controlled race between revoke and the commit gate across 1000 iterations is always linearizable |
| **CRASH** | Fault injection at each point in 9.3 plus a subprocess `os._exit`; recovery classification; no re-execution; staging cleanup only for recorded names |
| **TIMEOUT** | Deadline expires before the commit gate → no rename, `FAILED`; the gateway never returns `execution_timeout` for a reserved write |
| **OP** | MCP token on control → 401; viewer approve → 403; approve with a wrong echo → 409; approve an expired approval → `CANCELLED`; login brute force → rate limited and audited |
| **AUDIT** | Every transition has exactly one matching event in the same transaction (a failure injected in the audit insert rolls back the state change); chain verification detects edits; contiguous seq |
| **CANARY** | Canary content, tokens and credentials never appear in the DB (outside `pending_contents` while pending), WAL, diagnostics, MCP responses or control responses |
| **REGRESSION** | The existing 730 tests stay green, using the fixture migration; the six symlink tests are still reported as skipped, never as passed |

Quality gates per phase: `ruff format --check .`, `ruff check .`, strict `mypy src`,
`uv lock --check`, the full `pytest tests`, and a clean wheel install smoke test.

---

## 19. Failure modes and residual risks

| Failure | Behavior | Residual |
|---|---|---|
| DB locked longer than 2 s | Deny (`store_unavailable`) | Availability |
| DB corrupt | Startup refuses | Manual restore from backup (D-9) |
| Audit insert fails | The transition rolls back; deny | Availability |
| Crash after reservation | Permit burned; recovery classifies | Re-approval needed |
| Crash after commit issued | Identity reconciliation | Possible `INDETERMINATE` |
| Power loss after rename | Re-verification of `COMMITTED` after an unclean boot | Possible rolled-back rename |
| Same-user DB tamper | Forged or modified permits unredeemable; naive audit edits detected | Full audit rewrite undetected; DoS |
| Same-user reads pending content | — | Confidentiality loss (D-6) |
| Clock rollback | Monotonic expiry within a boot | Recorded wall times may be misleading |
| Operator approves a malicious write | Audited | Accepted |
| Session dies with an `ISSUED` permit | Unredeemable; expires | — |
| Approval flood | Caps, deduplication | Queue saturation up to the cap |
| `implementation.version` not bumped | Tripwire test | Review discipline |
| Symlink cases unexecuted | Reported as skipped | Unverified on this account |

---

## 20. Production release gates

Production must remain `DenyAllPolicyEngine` with no `PermitGate` for all of
Milestone 4. There is **no configuration flag, environment variable or CLI switch**
that enables Cedar or permits in production. Any future limited enablement must be
its **own reviewed change**, made only after **all** of the following are true and
documented:

1. Human approval through an authenticated, role-checked operator, with echo binding.
2. Durable single-use permits with boot binding and in-memory secrets.
3. Atomic reservation, tested across threads and processes.
4. Intent and resource binding covering all fields in 6.4, tested by the mutation matrix.
5. Policy revision validation at all three evaluation points.
6. Tool fingerprint manifest verification at startup and in the intent.
7. Durable, transactional, hash-chained audit with startup verification and the canary test.
8. Crash recovery verified by fault injection at every point in 9.3, including real process termination.
9. Concurrency, replay and revocation-race tests.
10. Workspace instance verification.
11. A reviewed production Cedar bundle loaded with an explicit `workspace_ids` scope
    (**[FACT]** the optional scope exists; ADR-029).
12. The six Windows symlink tests executed and passing on a privileged account.
13. An independent security review with no open Critical or High findings.
14. Documentation updated: THREAT_MODEL, ARCHITECTURE, an ADR for the enablement
    itself, and a runbook for `INDETERMINATE` handling.

---

## 21. Open decisions and recommendations

### Decisions (approved 2026-12-12; see section 0 for the binding text)

The table below keeps the options that were compared. Where the approved decision
differs from the recommended default (D-3, D-5, D-7), section 0 governs.

| ID | Decision | Options | Recommended default |
|---|---|---|---|
| D-1 | Which tools need approval | (a) `write_file` only; (b) also `read_file`, because reads can exfiltrate workspace data to the model; (c) policy-driven obligations | **(a)** in M4, with the table designed so (b) is a one-line change |
| D-2 | Redemption UX | (a) **re-issue the identical call** after approval; (b) hold one MCP call open until approval (bounded by the **[FACT]** 1–30 s execution timeout and the session idle timeout; a human rarely decides that fast); (c) the client presents `approval_id` (adds a client-visible handle, but no authority) | **(a)** |
| D-3 | TTLs | Approval 30–900 s, permit 10–300 s | **Approved:** approval 240 s, permit 120 s |
| D-4 | Restart behavior | (a) **revoke all issued permits and cancel pending approvals**; (b) persist secrets (weakens 8.6) | **(a)** |
| D-5 | Operator credential handoff to the TUI | (a) owner-ACL file in `state_dir`; (b) paste; (c) Windows Credential Manager | **Approved:** (b) manual secure paste in M4; (c) revisited later |
| D-6 | Pending content at rest | (a) plaintext under an owner-only ACL; (b) DPAPI user-scope through `ctypes` (protects against other users and offline disk access, **not** the same user) | (b) if implementation effort allows, otherwise (a), documented |
| D-7 | Audit integrity level and failure posture | Unkeyed chain vs. keyed vs. anchored; refuse to start vs. read-only mode on chain failure | **Approved:** unkeyed chain; refuse to start; never append to a damaged chain; diagnostics-only reporting |
| D-8 | Two-person approval | Off vs. required | Off (single-operator demo), documented |
| D-9 | Retention and backup | Indefinite audit; content deleted at terminal state; backup through `VACUUM INTO` by an operator command | As stated |
| D-10 | Post-power-loss handling of `COMMITTED` | Re-verify after an unclean boot and alert vs. ignore | Re-verify and alert |
| D-11 | Control listener | Separate port (recommended) vs. separate path on the MCP port | Separate port |

### Unresolved questions
- **[OPEN]** The location and content of the user-selected TUI template (10.8).
- **[OPEN]** Whether MCP SDK 2.3.0 exposes a session-termination callback usable for
  early approval cancellation (10.7).
- **[OPEN]** A runtime implementation-identity mechanism that works for editable
  installs (11.5).
- **[OPEN]** Empirical confirmation that NTFS preserves the file index across
  `FileRenameInformation` with and without `ReplaceIfExists` (14.4). This is
  required before M4.5 is complete.

### Documentation conflicts (status after M4.0)

Item 1 was reconciled in M4.0 (`docs/EXECUTION_PERMITS.md` now describes the
separate approval and permit machines). Items 2–4 remain for the phases that touch
those documents.

1. `docs/EXECUTION_PERMITS.md` states a lifecycle of `PENDING → APPROVED → CONSUMED`.
   This specification refines it into separate approval and permit state machines,
   with `REDEEMING` as the consumption point and `COMMITTED/FAILED/INDETERMINATE` as
   outcomes. Its step 6 ("atomically change `APPROVED` to `CONSUMED`") maps to P1.
   Its "secret delivered only to the trusted gateway flow" is satisfied by option C
   in 5.3.
2. `docs/IMPLEMENTATION_PLAN.md` places fingerprinting and audit in Milestone 6. Its
   own sequencing constraint already requires minimal versions before any protected
   execution is enabled. This specification puts those minima in M4.1 and M4.2;
   Milestone 6 keeps the expansion.
3. `docs/ARCHITECTURE.md` "Request lifecycle" step 8 mentions a `REVIEW` workflow
   state. In this specification that is `PENDING_APPROVAL` on the approval entity.
4. `docs/ARCHITECTURE.md` "Main modules" lists `storage/` and `control_api/`. This
   specification adds `audit/`, `integrity/workspace_identity.py` and
   `authorization/recovery.py`.

---

## 22. Repository state at the time of writing

- Branch `main`, `HEAD = d691d37c2dbc75596c27fe689a7aff4df9984407`, tracking
  `origin/main` with no ahead or behind commits.
- Uncommitted Milestone 3.3 work present before and preserved after this task:
  modified `README.md`, `docs/ARCHITECTURE.md`, `docs/DECISIONS.md`,
  `docs/IMPLEMENTATION_PLAN.md`, `docs/POLICY_MODEL.md`, `docs/TEST_PLAN.md`,
  `docs/THREAT_MODEL.md`, `pyproject.toml`, `src/miku/config.py`,
  `src/miku/gateway/server.py`, `src/miku/policy/cedar.py`,
  `tests/security/test_mcp_gateway_transport.py` and `uv.lock`; untracked
  `docs/MILESTONE_3_3.md` and four new test files.
- This specification was added by the specification task. M4.0 then updated it
  (section 0, 7.6, 12.6 and the decision table) and added
  `src/miku/domain/canonical.py`, `src/miku/domain/permits.py` and three unit-test
  files; see ADR-036 to ADR-038 and the M4.0 report.
