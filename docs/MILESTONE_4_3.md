# M4.3 — Approval Requests and Operator Control Plane

## Scope

M4.3 implements the approval control plane of `docs/MILESTONE_4_SPEC.md` section 10:
A1 approval creation with identical-intent deduplication (A1′), transactional pending
caps, DPAPI-protected pending content, the operator provisioning CLI, boot-bound
operator sessions with explicit role bits, the separate loopback control API, A2
approval with echo verification, A3 rejection, A4 lazy expiry, A5 restart
cancellation/revocation, permit issuance with the in-memory secret registry, and P3
revocation. **M4.3 is not an execution milestone**: permit redemption, reservation,
commit gates and everything downstream of `ISSUED` do not exist. Production remains
`DenyAllPolicyEngine` with no `PermitGate`; nothing in this milestone connects an
approval or a permit to any filesystem operation, and no configuration, environment
variable or CLI switch can enable writes.

## Architecture

New modules:

- `src/miku/domain/operators.py` — role bits (viewer 1, approver 2, auditor 4,
  admin 8; independent, never inherited), `op1_` credential grammar, domain-separated
  credential/session digest helpers, session lifetime constants.
- `src/miku/authorization/permits.py` — `ApprovalService` (A1/A1′/A2/A3/A5, content
  retrieval, P3 revocation) and `SecretRegistry` (thread-safe, memory-only, 32-byte
  secrets with binding digest and monotonic expiry; never persisted, never logged;
  intentionally lost on restart).
- `src/miku/control_api/auth.py` — credential exchange, session authentication,
  `LoginRateLimiter` (5 failures/minute), explicit capability checks.
- `src/miku/control_api/app.py` — the Starlette control application and
  `HostOriginGuard` ASGI wrapper; binds loopback only.
- `src/miku/operator_cli.py` — `miku-operator add/disable`, entry point registered
  in `pyproject.toml`.
- `src/miku/storage/migrations/0002_control_read_events.sql` — verbatim FK-deferred
  audit-table rebuild adding exactly `control_read` and `audit_verify_failed`.
- Repository additions in `src/miku/storage/repositories.py` — operator/session
  primitives, A1 creation with in-transaction caps, decision transactions, queries,
  the restart sweep.

## Endpoints (all under `/control/v1`)

| Method | Path | Capability | Notes |
|---|---|---|---|
| POST | `/session` | — (credential) | rate-limited, audited both ways |
| DELETE | `/session` | authenticated | logout, audited |
| GET | `/status` | any role | boot/policy/fingerprint/workspace/store summary |
| GET | `/approvals` | any role | metadata only, `state=`/`after=` filters |
| GET | `/approvals/{id}` | any role | full metadata incl. canonical `intent_mj1` |
| GET | `/approvals/{id}/content` | approver | exact bytes + `content_sha256` |
| POST | `/approvals/{id}/approve` | approver | both echoes required; 409 without mutation |
| POST | `/approvals/{id}/reject` | approver | both echoes + closed reason (ADR-043) |
| GET | `/permits` | any role | metadata; secret/secret_hash never selected |
| POST | `/permits/{id}/revoke` | approver or admin | P3 only; registry entry removed |
| GET | `/audit` | auditor or admin | redacted events, `after_seq`, limit ≤ 500 |
| GET | `/audit/verify` | auditor or admin | full-chain verification with head hash |

The attempt-annotation endpoint is deliberately absent: execution attempts are M4.4+.

## Role matrix

Roles are independent bits; admin does **not** imply approver. Metadata viewing is
the only implicit capability of any authenticated operator; content read and
decisions require the approver bit itself, audit read/verify require auditor or
admin, permit revocation requires approver or admin. Wrong-role attempts return 403
and are audited as `operator_access_denied` with the closed capability.

## Lifecycle evidence

A pending write flows: A1 creation (audit `approval_requested`, lazy expiry of
overdue rows inside the same admission transaction before caps are computed, content
DPAPI-protected) → operator review through the API → A2 approval (echoes verified;
one transaction transitions the approval, inserts exactly one `ISSUED` permit, writes
both audit events and the transition row; the registry entry is added only after
commit) or A3 rejection (closed reason, content deleted, audited). Per spec 8.3 the
review content is **retained while the permit is live** — it is deleted exactly when
the permit reaches a terminal state (expiry, revocation, restart revocation), in the
same transaction as that transition; A2 itself never deletes it. TTLs: approval
240 s, permit 120 s, enforced by schema CHECK and service logic. Restart sweeps
prior-boot pendings to `CANCELLED/boot_changed` and prior issued permits to
`REVOKED/boot_changed`, deleting their content under the same guard, and clears the
registry. Request bodies are size-capped while streaming: chunked reads abort the
moment accumulated bytes cross 64 KiB rather than buffering first.

## Operations

```
miku-operator --config <file> add --name alice --roles approver,auditor
miku-operator --config <file> disable --id <uuid>
```

The gateway must be stopped; the CLI holds the instance lock. The credential prints
exactly once. The control listener composition is `create_control_app` +
`control_asgi_app` bound to `127.0.0.1` only (default port 8766);
`validate_loopback_binding` rejects anything else.

## Security limitations

- DPAPI protects pending content at user scope: the same Windows user can in
  principle unprotect it; this is the approved D-6 trade. Content is never in audit,
  diagnostics or API metadata, and the canary test scans the database and WAL.
- Echo-mismatch audits use `operator_access_denied` because the catalog has no
  decision-attempt event (ADR-044).
- The rate limiter is process-local, matching the single loopback listener.
- Read auditing is summary-level (resource + count), not per-row.
- Permit secrets are unusable after restart by design; there is no recovery path.

## Verification evidence

- `tests/control/test_approval_service.py` — 20 tests: A1 binding, A1′ dedup,
  distinct-intent mutation matrix, both caps, exact content round-trip, DPAPI row
  binding, tamper fail-closed, correct/wrong echoes, expiry, staleness cancellation
  (revision, workspace), one-permit-per-approval, revocation, restart sweep, and
  audit-failure rollback injection for both creation and decision.
- `tests/control/test_control_api.py` — 14 tests over a real uvicorn loopback
  listener: full approve and reject flows end to end, 409-without-mutation, role
  enforcement incl. admin-not-approver, MCP token refused, credential/session
  cross-use refused, Host/Origin matrix, duplicate `Authorization`, body limits,
  non-loopback binding refusal, and the secret-canary scan.
- `tests/control/test_operator_auth.py` — 6 tests: idle/absolute expiry, boot
  binding, disable + transactional revocation, login audit, real CLI add/disable
  subprocess runs, provisioning-while-running refusal.
- The six Windows symlink-privilege skips remain skips, never passes.

M4.4 (permit gate, redemption, commit protocol) is unapproved and unstarted.
