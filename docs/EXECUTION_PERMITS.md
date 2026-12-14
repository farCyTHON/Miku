# Intent-Bound Execution Permits

## Purpose
A human approval must authorize one exact tool invocation, not grant broad permission to a tool or session.

The authoritative design is `docs/MILESTONE_4_SPEC.md` (approved 2026-12-12, decisions in its section 0). This document states the rules every implementation must keep. Where the two differ, the specification governs; reconcile this file rather than diverging.

## Canonical request binding
Miku builds a versioned canonical intent document (`miku-intent/1`) containing:

- gateway, agent, session, workspace and **workspace instance** identity;
- tool server identity, tool and Cedar action;
- the invoked tool's fingerprint and the whole tool-set fingerprint;
- the policy revision;
- the resource: kind (`workspace`, `directory`, `file`), the exact validated path spelling, and the case-insensitive `path_key`;
- the canonical arguments. For `write_file` these are the path, the SHA-256 digest of the exact UTF-8 bytes to be written, and their byte count. Raw content is never part of the intent.

Example (write):

```json
{
  "v": "miku-intent/1",
  "gateway_id": "miku-local",
  "agent_id": "demo-agent",
  "session_id": "<SDK-issued session ID>",
  "workspace_id": "demo-workspace",
  "workspace_instance": "sha256:...",
  "tool_server": "miku-gateway/0.1.0",
  "tool": "write_file",
  "action": "write_file",
  "tool_fingerprint": "sha256:...",
  "tool_set_fingerprint": "sha256:...",
  "policy_revision": "sha256:...",
  "resource": {"kind": "file", "path": "Docs/README.md", "path_key": "docs/readme.md"},
  "arguments": {"path": "Docs/README.md", "content_sha256": "sha256:...", "content_bytes": 22}
}
```

Canonicalization uses the strict `miku-json/1` profile (a subset of RFC 8785): UTF-8 without BOM, sorted ASCII keys, no whitespace, integers `0..2^53-1` only, no floats/NaN/Infinity, no `null` in intents, no Unicode normalization, lone surrogates rejected, duplicate keys rejected when parsing, and a canonical-form round trip required. Digests are domain-separated: `SHA-256(tag || 0x00 || bytes)`, with tag `miku-intent/1` for the intent hash. Do not normalize file content in a way that changes what is written.

Implemented in M4.0: `miku.domain.canonical` (MJ1 and every digest) and `miku.domain.permits` (intent, binding and state models). Intents are built only from the validated request, the gateway's trusted context, the executor-derived resource and trusted boot state; tool arguments can never supply identity.

The per-call `request_id` is **not** in the intent hash (the redeeming call always has a new one). It is bound in the permit binding (`miku-binding/1`) together with the approval ID, permit ID, boot ID and issue/expiry times.

## Lifecycle: two state machines
Approvals and permits are separate records (spec section 7).

**Approval request:** `PENDING_APPROVAL -> APPROVED | REJECTED | EXPIRED | CANCELLED`. All four outcomes are terminal. `CANCELLED` is system-driven (restart, policy revision, tool fingerprint or workspace-instance change).

**Permit:** issued in the same transaction as `APPROVED`.
`ISSUED -> REDEEMING | EXPIRED | REVOKED`;
`REDEEMING -> COMMITTED | FAILED | INDETERMINATE | REVOKED` (revocation only before the commit gate).
`COMMITTED`, `FAILED`, `INDETERMINATE`, `EXPIRED` and `REVOKED` are terminal. Nothing ever returns to `ISSUED`.

**Execution attempt:** `RESERVED -> COMMIT_ISSUED -> DONE` (or `RESERVED -> DONE`). A live `RESERVED` attempt ends `FAILED`; startup recovery ordinarily does the same, but spec 14.3 requires `INDETERMINATE` when the workspace itself cannot be inspected.

The earlier single lifecycle `PENDING -> APPROVED -> CONSUMED` maps as follows: `PENDING` is the approval's `PENDING_APPROVAL`; `APPROVED` is the approval's `APPROVED` plus the permit's `ISSUED`; `CONSUMED` is the permit's `ISSUED -> REDEEMING` transition. **The permit is permanently consumed when that transition commits**, before any filesystem I/O.

A permit record contains: a random permit ID; the hash `SHA-256("miku-permit-secret/1" || 0x00 || secret || binding_digest)` of a 256-bit random secret that exists only in gateway memory; the intent hash and binding digest; tool and fingerprints; agent, session, gateway, workspace and workspace-instance IDs; policy revision; boot ID; UTC issue and expiry times; state; and, once redeemed, the execution attempt and its outcome.

## Creation and use
1. A `write_file` request passes schema, path and workspace validation, tool-fingerprint and workspace-instance checks, and Cedar evaluation. **A Cedar deny never creates an approval.**
2. With no active permit for the same session and intent, Miku stores a pending approval with the canonical intent and the exact content needed for review (encrypted with DPAPI user scope if feasible, otherwise under an owner-only ACL) and returns `approval_required` to the client.
3. An authenticated operator with the approver role reviews the exact operation (tool, path, full content, digests) on the separate control listener and approves or rejects it, echoing the intent hash and content digest that were displayed.
4. On approval, Miku issues a 120-second permit in the same transaction. The secret stays in gateway memory; it is never shown to or chosen by the model.
5. The client repeats the **identical** call. Miku rebuilds the intent from that call, finds the `ISSUED` permit for the same session and intent, and verifies the secret hash, every binding field, the fresh Cedar revision and the tool fingerprints.
6. In one transaction, Miku changes `ISSUED` to `REDEEMING` only if state, secret hash, intent hash, boot and expiry all match, and requires exactly one updated row.
7. Only the attempt that won step 6 may stage the write. Immediately before the rename, a second transaction records `COMMIT_ISSUED` after rechecking that the permit is still `REDEEMING` and the deadline has not passed.
8. The outcome is recorded as `COMMITTED` or `FAILED`. If the process crashes, recovery classifies the attempt by NTFS file identity as `COMMITTED`, `FAILED` or `INDETERMINATE` and **never re-executes**. A retry always needs a new approval.

This provides **at-most-once permit consumption** and at-most-once filesystem effect per approval, not exactly-once execution across crashes.

## Duplicate calls and repeat operations
For one session and intent:

- while an approval is pending, a repeated call returns the same approval and creates nothing new;
- while the permit is `ISSUED`, repeated calls race to redeem it and exactly one wins;
- while the permit is `REDEEMING`, a repeated call gets `operation_in_progress` and creates neither an approval nor an attempt;
- after a terminal permit, the permit authorizes nothing; an identical call (including a retry after a lost response) creates a **new** approval that a human must decide, and then a new permit.

No duplicate call can bypass approval or permit consumption.

## Atomicity and concurrency
Use a SQLite transaction (`BEGIN IMMEDIATE`) with a conditional update (`UPDATE ... WHERE state='ISSUED' AND expires_at > now AND ...`) and verify exactly one row was updated. Partial unique indexes allow one pending approval and one `ISSUED`/`REDEEMING` permit per session and intent. Test with concurrent consumers across threads and processes. Never implement one-time semantics as a read-then-write sequence outside a transaction, and never rely on a process-local lock for it.

## Expiration and revocation
- Use UTC timestamps in milliseconds, plus monotonic time inside one boot.
- Approval TTL is **240 seconds**; permit TTL is **120 seconds**. Both are fixed constants.
- Check expiry at redemption, not only when displaying the request.
- Reject on policy revision, tool fingerprint, session, workspace, workspace-instance or boot mismatch.
- A restart cancels all pending approvals and revokes all issued permits. A policy or tool change requires a restart, so it does the same.
- Revocation of a `REDEEMING` permit is allowed only before the commit gate; afterwards it is refused as too late rather than misreported.

## Never do these
- Never issue a reusable "approved tool" flag.
- Never bind a permit only to a tool name.
- Never trust a permit ID as a bearer secret.
- Never return the permit secret to the MCP client.
- Never accept an agent-supplied "approved=true" argument or identity field.
- Never consume a permit before checking that its intent hash matches.
- Never permit a retry by resetting a consumed permit to approved or issued.
- Never let a terminal permit authorize another operation.
- Never let approval override the workspace hard-deny rule or a Cedar deny.
- Never treat a Cedar Allow as permission to write.
