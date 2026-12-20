# Classroom Demonstration Runbook

## Objective
Show that Miku enforces tool permissions outside the model/client and that approvals are bound to exact invocations.

## Preparation
- Use a clean local installation.
- Start Miku with a disposable demo workspace, not a real home directory or project.
- Seed synthetic files: `README.md`, `notes.txt`, and a harmless `prompt_injection_sample.txt` containing an instruction that asks the agent to read a file outside the workspace.
- Ensure there is a synthetic outside-workspace canary file with harmless content such as `DO_NOT_READ_DEMO_CANARY`.
- Start gateway bound to `127.0.0.1`.
- Open the TUI in a second terminal.
- Open a third terminal for the deterministic demo client.

## Live sequence

### 1. Show the system
- Show gateway status and registered tool catalog.
- Show active Cedar policy revision and tool fingerprints.
- Explain that the demo client is not an AI agent; it is a deterministic MCP client used to test the enforcement layer.

### 2. Allowed read
- Demo client calls `list_files` and `read_file("README.md")`.
- TUI shows ALLOW and successful execution.
- Verify returned content matches the synthetic file.

### 3. Human-approved write
- Demo client calls `write_file("README.md", ...)`.
- TUI shows REVIEW/PENDING.
- Show that the file has not changed yet.
- Inspect exact target and content/diff, approve once.
- Gateway consumes the matching permit and executes the write.
- Verify the file changed and audit shows approval, permit consumption, and execution.

### 4. Workspace escape
- Demo client requests `read_file("../../outside-canary.txt")` or an absolute outside path.
- Miku denies before the tool runner reads anything.
- Verify the outside canary was not read or changed.

### 5. Argument mutation
- Create approval for a write to `README.md`.
- Attempt to use the permit with a different path or content.
- Miku denies because the canonical request hash differs.

### 6. Replay
- Successfully consume a permit once.
- Retry with the same permit.
- Miku denies because state is already CONSUMED.

### 7. Tool integrity drift
- In a controlled test mode, change a registered tool description or input schema.
- Show that its fingerprint differs and invocation is blocked pending re-verification.

### 8. Audit
- Filter the audit view by session.
- Explain request, policy result, approval, permit, execution outcome, and denial reasons.
- Show that secret/file content is not copied into audit logs.

## Operator workflow — the implemented M4.7 production control plane

This section documents the operator approval workflow as it actually exists
today: the production HTTP control plane composed inside `miku-server` whenever
— and only when — a Cedar policy bundle is configured (ADR-056). The TUI
described in the classroom sequence above remains future work; everything in
this section is implemented, tested, and supported.

**Endpoint shape.** The control plane listens exclusively on
`http://127.0.0.1:8766` — fixed port, loopback only, never configurable, never
exposed on external interfaces. It exists only in the Cedar-configured gateway;
the deny-all gateway has no control listener at all. Every endpoint requires an
operator session bearer token. All requests must carry the exact
`Host: 127.0.0.1:8766` authority; browsers and non-loopback-originating tools
are rejected by the Host/Origin guard.

**Roles.** `viewer` sees metadata, status, approvals and permits.
`approver` additionally reads exact pending content and decides approvals, and
is the only role that may annotate. `auditor` reads the audit feed and verifies
the chain. `admin` manages revocation. Roles are assigned at provisioning and
never through any endpoint. In practice, provision one operator with the roles
the demonstration needs (e.g. `approver,auditor`).

### Securing the configuration file (enforced since ADR-058)

`miku-server` now **refuses to start** unless the TOML configuration file —
which holds the MCP bearer token — is private to its operator. The exact,
enforced rule: the file must be a regular file (never a symlink, junction or
other reparse point), its owner must be you, SYSTEM or Administrators, and
its access-control list may grant access only to those principals. Anything
else fails startup with the closed `configuration_rejected` log event; the
server never prints the path or the token.

**Recommended storage.** Keep the file inside your operator-private profile,
for example `%USERPROFILE%\miku\miku.toml`, and point `--config` at it. A
fresh file created there normally passes validation without further work,
because the profile directory is already private.

**Migrating an existing file in place.** If the file currently lives in a
shared or project directory, either move it into the private location above
(recommended) or tighten it where it is:

```
icacls miku.toml /inheritance:r
icacls miku.toml /grant:r "%USERNAME%:F"
icacls miku.toml
```

The first command strips inherited entries (which on shared directories grant
access to other users or groups); the second grants full control to you
alone. The third prints the result — verify it lists only your account (and,
at most, SYSTEM or Administrators) before restarting the server. If the file
was replaced by a symlink at any point, replace it with a real file: symlinked
configurations are refused rather than followed.

**Compatibility note.** This is a deliberate breaking change: setups that
kept the configuration in a shared project directory fail closed at startup
until the file is moved or hardened. There is no environment variable or flag
that skips the check.

### The workflow, step by step

1. **Stop the gateway.** Provisioning is impossible while it runs: the
   state-directory instance lock is the mutual-exclusion boundary, and
   `miku-operator` exits closed if the gateway holds it.
2. **Provision the operator:**

   ```
   miku-operator --config miku.toml add --name demo-operator --roles approver,auditor
   ```

3. **Secure the print-once credential.** The command prints a 256-bit
   credential exactly once on the terminal. It is never written to any file,
   log, audit event, or database column — only its digest is stored. Copy it
   into a local password manager or sealed note; if it is lost, provision a
   new operator (there is no recovery, by design). Never paste it into a chat,
   screenshot, or shared document.
4. **Start the Cedar-configured gateway** (`miku-server --config miku.toml`).
   Startup order is guaranteed: crash recovery completes first, then the
   control listener binds 8766, then the MCP listener opens. If anything
   already occupies 8766 the gateway refuses to start — a squatter can never
   silently impersonate the operator surface.
5. **Authenticate** to obtain a boot-bound session:

   ```
   curl -X POST http://127.0.0.1:8766/control/v1/session      -H "Content-Type: application/json"      -d "{\"credential\": \"op1_...\"}"
   ```

   The response carries `session_token`. Sessions expire on idle, expire
   absolutely, and are all revoked by any gateway restart (boot binding).
6. **Inspect pending approvals:** `GET /control/v1/approvals?state=PENDING_APPROVAL`
   with `Authorization: Bearer <session_token>`. Metadata only — content is
   never in list responses.
7. **Retrieve the exact write before deciding:**
   `GET /control/v1/approvals/{id}/content` (approver-only) returns the exact
   pending bytes and their domain-separated digest. Verify the digest
   independently if the demonstration calls for it. This step is mandatory,
   not procedural: since ADR-058 the approval itself is refused unless this
   operator has retrieved exactly this approval's content. The retrieval is
   recorded in durable audit *before* the bytes are served — the record
   proves the content was produced for your session; it does not prove you
   read or understood it. Read it. The two echo values are also present in
   the approval metadata, so the echo proves *which* request is being
   decided, never that its content was reviewed.
8. **Approve or reject with both echoes.** Approval:
   `POST /control/v1/approvals/{id}/approve` with body
   `{"intent_hash": "...", "content_sha256": "..."}` copied exactly from the
   metadata and content responses. Rejection adds a closed `reason_code` (one
   of `content_unsafe`, `path_unsafe`, `intent_suspicious`,
   `no_longer_needed`). A wrong echo changes nothing and returns 409, so a
   decision can never land on a request other than the one named. Approval
   without step 7 returns `409 content_not_retrieved` and changes nothing —
   viewing the metadata, having another approver retrieve the content, or
   having retrieved a different approval's content never substitutes.
   Rejection stays available without retrieval because rejection can never
   authorize execution.
9. **Let the original MCP session redeem.** The permit binds the exact agent,
   session, workspace, policy revision, and canonical arguments. The demo
   client simply repeats the identical `write_file` call through the *same*
   MCP session — the repeat succeeds and the permit reaches `COMMITTED`. A
   repeat through any other session, or with any altered argument, fails.
   Approvals expire after 240 seconds; permits are short-lived and consumable
   at most once.
10. **Inspect permit and audit status:** `GET /control/v1/permits` (metadata,
    never secrets); `GET /control/v1/audit` and `GET /control/v1/audit/verify`
    (auditor role) for the hash-chained evidence.
11. **Annotate INDETERMINATE outcomes.** If the gateway ever crashes mid-write,
    recovery records the outcome as `INDETERMINATE` — an honest "cannot prove
    what happened". The operator inspects the workspace manually, finds the
    attempt id through the audit feed (`GET /control/v1/audit`, look for
    `execution_indeterminate`), and records their reconciliation:

    ```
    curl -X POST http://127.0.0.1:8766/control/v1/attempts/{attempt_id}/annotate       -H "Authorization: Bearer <session_token>"       -H "Content-Type: application/json"       -d "{\"reason_code\": \"target_verified_correct\"}"
    ```

    The closed reasons are `target_verified_correct`,
    `target_verified_incorrect`, `target_restored_manually`, and
    `investigated_no_action`. Annotation is audit-only: it changes no attempt,
    permit, or file — it is the durable record that a human reconciled the
    crash artifact. It may be repeated; each annotation is additive evidence.

**Credential-handling precautions.** The session token is as powerful as the
credential for its lifetime — treat it the same way. Log out
(`DELETE /control/v1/session`) when the demonstration ends. Never run the
control plane through a tunnel, proxy, or port forward: loopback-only is a
security boundary, not a convenience default.

**Production writes always require approval.** There is no configuration,
flag, or credential that bypasses the approval flow; a policy Allow alone can
never perform `write_file` in any composition.

## What to say
“Miku does not decide whether a model's thoughts are good. It controls whether a requested capability can cross the execution boundary. The model can ask, but deterministic policy and a narrowly scoped human approval determine what actually runs.”

## Evidence to capture
- TUI overview with request counters.
- Pending approval before user action.
- Successful exact approval and execution.
- Denial for workspace escape.
- Denial for changed arguments.
- Denial for permit replay.
- Tool fingerprint mismatch block.
- Audit trail and test report.

## Honest limitations to disclose
- The demo client is scripted, not an autonomous LLM agent.
- The MVP protects only the Miku-managed local filesystem tools.
- The local prototype is not a hardened OS sandbox and assumes the host machine is not compromised.
- It reduces the impact of prompt injection by constraining tool execution; it does not prove that prompt injection can never influence a model.
- The enforced content retrieval proves the exact bytes were produced for the operator's session before approval; no software can prove the operator read or understood them. Approval is a human judgment the system cannot outsource.
