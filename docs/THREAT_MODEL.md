# Threat Model and Security Boundaries

## Security objective
Prevent an MCP caller from causing a protected tool side effect unless the request is authorized by Miku's deterministic policy and, where required, approved for that exact operation.

## Assets to protect
- Files inside the dedicated demo workspace.
- Files and secrets outside the workspace (must remain inaccessible).
- Policy files, Cedar schema, tool catalog, and tool fingerprints.
- Approval records and one-time permits.
- Operator authentication token.
- Audit integrity and decision history.

## Trust boundaries
1. **Untrusted MCP caller:** tool names, arguments, metadata, and claimed identity are untrusted until validated.
2. **Untrusted tool-returned content:** file contents and tool outputs are data, not instructions. They may contain prompt injection.
3. **Trusted Miku control plane:** policy evaluation, approval state, permit issuance/consumption, and execution enforcement.
4. **Operator:** human approval is trusted only through authenticated control-plane actions; approval is scoped to the exact request shown.
5. **Host operating system:** the MVP assumes the local machine and its owner are not actively compromised. The demo workspace is not a hardened OS sandbox.

## Threats and controls

| Threat | MVP control | Required test |
|---|---|---|
| Path traversal (`../`, absolute paths) | Reject ambiguous components; open only single names relative to held directory handles | Request `../../outside.txt`; no outside file read/write |
| Symlink/junction/reparse escape | Suppress leaf reparse processing at every component and reject reparse attributes on the opened handle | Symlink/junction a workspace entry outside; call must fail |
| Windows path aliases and ADS | Reject drive/UNC/device syntax, stream colons, DOS devices, short names, and trailing-dot/space aliases; require stored case | Alternate spellings cannot access another object |
| Hard links | Reject multiply linked files; recheck after authorization; replace a directory entry using a private staged file rather than overwriting the old inode | Static and policy-time links denied; a late outside alias to the old file retains its original bytes |
| Path substitution during execution | Retain ancestor handles without delete sharing; operate/rename relative to handles | Parent/file rename attempts and intervening-target races cannot redirect I/O outside |
| Resource exhaustion | Bound path depth/length, UTF-8 byte sizes, and listing entry count | Oversized files/payloads and oversized listings fail closed |
| Argument mutation after approval | Permit binds canonical arguments hash | Approve one path, change path/content; fail |
| Permit replay | Random opaque secret, stored hash, atomic single-use consume | Reuse consumed permit; fail |
| Concurrent permit race | Atomic transaction / compare-and-set state transition | Two concurrent consumes; exactly one can claim permit |
| Expired approval | Enforce expiry at consume time using UTC clock | Expired permit cannot execute |
| Cross-session use | Permit binds client/agent and session identifiers | Use permit from another session; fail |
| Policy tampering or invalid policy | Validate at load; fail closed; record policy revision | Invalid Cedar policy blocks calls |
| Tool definition drift | Fingerprint tool name, description, input schema, output schema and relevant metadata; block mismatch | Change tool schema; invocation blocked |
| Malicious instructions in a file | Do not treat file content as authority; policy controls actual tools | Poison README with instruction; outside access denied |
| Audit leakage | Redact secrets and avoid storing file contents | Test log output for secret canaries |
| Unauthenticated MCP access | Require an explicit local bearer token before MCP dispatch; loopback alone is not authentication; reject values outside the token grammar before constant-time comparison | Missing/wrong/malformed/non-ASCII bearer token receives HTTP 401 (never 500) before tool invocation |
| DNS rebinding/local browser abuse | Exact loopback Host authority validation; invalid Origin rejected; JSON content type required | Invalid Origin receives HTTP 403; invalid Host receives HTTP 421 |
| Caller identity/session forgery | Ignore client info and identity-like tool fields; derive agent from verified token and session from SDK-owned connection state | Extra identity arguments rejected; fabricated session IDs rejected before executor dispatch |
| Argument smuggling through permissive SDK models | Strict raw `tools/call` shape validation before SDK argument coercion | Extra, missing, wrong-type, task/input-response/request-state fields fail before dispatch |
| MCP request resource exhaustion | Bounded request body, at most 16 sessions, idle timeout, execution deadline | Oversized POST receives HTTP 413; expired executor deadline produces `execution_timeout` before policy/filesystem work |
| Local control API abuse | Loopback-only fixed port 8766 composed only in Cedar+gate mode, boot-bound operator sessions from print-once provisioned credentials, per-listener login rate limiting, exact Host/Origin checks, 64 KiB body cap, closed error codes, no CORS | Missing/wrong credential and bad Origin rejected; cross-plane credential confusion fails both directions against the production composition |

## Explicit assumptions
- A local attacker with control of the operating system, process memory, administrator/root privileges, or the Miku source code can bypass a local educational prototype. This is outside MVP protection.
- The demo uses a controlled workspace with synthetic files and no real credentials.
- The approval interface is trusted to display the normalized request accurately; tests must verify that the preview corresponds to the exact value that is hashed and executed.
- A TUI approval is not proof that the action is safe; it is an explicit human authorization for a narrowly described action.
- A workspace is a dedicated, synthetic, Miku-managed directory with controlled
  parent permissions. Untrusted callers cannot run arbitrary code or independently
  mutate that directory. Model inputs are untrusted; the host/control-plane code
  and test-fixture composition are trusted.
- *Layered store protection and its limits.* The state directory's owner-only
  ACL protects the store against **ordinary, non-privileged processes running
  as other Windows user accounts** on the same machine. It provides **no
  isolation against processes already running as the same user**, and **no
  isolation against privileged administrative or SYSTEM access**, which can
  read and write any file regardless of ACLs: any such process can open the
  database file directly, bypassing every in-process control — and Miku is not
  an OS sandbox and does not claim to be one (the unkeyed audit chain
  explicitly does not defend against a writer with file access, spec 12.7).
  One concrete consequence of
  that boundary has been verified and is documented for accuracy: the store's
  write-once, append-only and state-machine triggers fire for `INSERT`,
  `UPDATE` and `DELETE`, but not for the implicit delete inside SQLite's
  `INSERT OR REPLACE`/`REPLACE INTO` when `recursive_triggers` is off (the
  production setting), so a raw SQL writer can *erase* row state that way.
  Erasure — not forgery: the INSERT side of REPLACE does fire the INSERT
  triggers, so identities and terminal states cannot be fabricated, and any
  audit-chain damage is detected at the next startup, which fails closed. This
  exposure has existed since M4.1 and is unchanged by M4.5. It is **not** a
  production execution vulnerability: it is unreachable from the MCP or
  control planes (all database access is parameterized repository code, none
  of which uses REPLACE) and reachable only by an actor already inside the
  trust boundary described above, who gains nothing they could not do by
  editing the file directly. The triggers' actual purpose — catching
  implementation bugs on the repository's own write paths — is unaffected.

## Milestone 1 evidence and remaining limits

The application remains deny-by-default with no external execution transport.
Successful tool tests inject a policy fixture through `ToolExecutor`; no test
mode or allow-all switch is present in application configuration.

The native backend was exercised on Windows 11 x64/NTFS. Junctions and hard links
were created using filesystem APIs, without shell execution. Six actual symlink
cases are skipped on this account because it lacks symlink privilege/Developer
Mode; generic reparse rejection and real junction tests do not replace those
missing symlink execution results.

This milestone avoids pathname validation followed by a separate pathname open.
It does **not** establish complete race-safe isolation from hostile local
processes. An adversarial test demonstrated that Windows hard-link creation can
succeed despite an exclusive file handle. Staged replacement protects outside
aliases to the old target; it cannot atomically prohibit a hostile process from
creating a new outside alias to a staging file. Hard-link checks are observations,
not an OS guarantee that link counts remain fixed. Independent OS isolation or
appropriate filesystem permissions are required against such an attacker.

Additional limitations:

- Only the supported Windows/local NTFS backend executes; POSIX, remote drives,
  other filesystems, case-sensitive directories, and unknown safety states deny.
- Directory listings are bounded but are not atomic snapshots of concurrent changes.
- Target replacement is by the authorized parent/name, not compare-and-swap on
  the original target identity. Replacing a late destination link does not follow it.
- A replacement inherits parent permissions/metadata; old explicit ACLs, ADS,
  encryption, and other metadata are not preserved. Real sensitive directories
  are unsuitable for this educational workspace.
- A crash or failed cleanup may leave private staging content inside the workspace.
  Reserved staging names cannot be accessed by the three tools. Startup recovery
  deletes only the exact recorded staging entry after handle, type, link-count and
  identity validation; unknown staging-like files are audited for operator cleanup
  and are never automatically deleted. That deletion is write-ahead audited: the
  intent commits first (an intent failure deletes nothing) and completion is
  claimed only after the delete was observed. NTFS and SQLite still cannot commit
  atomically together, so after a crash or audit failure between the delete and
  its completion record the audit trail honestly says
  `staging_deletion_unconfirmed` rather than proving who removed the file.
- A committed write may precede a failed/lost response. Recovery classifies the
  interrupted attempt from durable phase and NTFS identity, but identity is strong
  evidence rather than cryptographic proof. In-place modification that preserves
  the file index, power-loss interactions, hostile memory mappings and filter
  drivers remain outside the proven guarantee.
- Cedar, approval permits, authenticated transport, tool integrity, and durable
  audit remain prerequisites for externally accessible successful execution.

## Milestone 2 evidence and remaining limits

Real MCP integration tests ran against a uvicorn-hosted Streamable HTTP service
on loopback. The official SDK client discovered exactly the three tools. With
the shipped deny-all composition, valid list/write calls returned structured
`policy_denied` failures and a denied write created no file. With an explicitly
injected test policy, write, read, and list calls succeeded through the same
`ToolExecutor`; policy observations confirmed server-controlled gateway, agent,
workspace, and one SDK-generated session identity. The deterministic demo client
was also run against both compositions.

Adversarial transport tests verified HTTP 401 for missing/wrong bearer tokens,
HTTP 403 for an invalid Origin, HTTP 421 for invalid Host values (including a
missing port and `localhost`), HTTP 413 for an oversized body, rejection of a
fabricated session before executor dispatch, closed handling of malformed JSON,
and rejection of non-JSON POST content. Unit tests covered strict raw argument
shape and rejection of client-supplied identity-like fields. Deadline tests
showed expiry before policy or filesystem work and invalid timeout values failing
closed.

These controls do not make MCP protocol success an authorization decision. The
production gateway still denies all protected filesystem operations. Milestone 2
does not implement Cedar, approvals, one-time permits, tool fingerprints, durable
audit, an operator control plane, or a TUI. Successful writes therefore remain
test-only even though the transport can carry them when a fixture is injected.

Additional Milestone 2 limitations:

- The bearer token is a static local demo credential in explicit configuration.
  Length/non-repetition checks are not proof of entropy or secure storage. Protect
  the configuration as a secret, use a unique random value, and do not commit it.
  OS-protected storage/rotation and distinct operator credentials remain future work.
- The verifier creates one configured local principal. It is not multi-user identity,
  OAuth enrollment, or proof of which human operates the client machine.
- An absent Origin is accepted for non-browser MCP clients; browser-issued cross-origin
  requests should carry an Origin and are rejected when it is not exact loopback.
- Request body limits constrain HTTP input but do not create a complete denial-of-service
  boundary. Uvicorn/SDK connection, TLS-free local traffic, dependency behavior, and
  kernel/network resource use need hardening review before any exposure beyond the
  trusted local demo.
- The execution deadline cannot preempt a native filesystem syscall already inside
  a worker thread. An outer timeout can return `execution_timeout` while that
  authorized syscall later completes; response timeout does not prove rollback or
  exactly-once behavior.
- MCP SDK protected-resource metadata may be present as part of its bearer-auth
  composition, but no OAuth authorization server is implemented or advertised as
  a way to obtain tokens. The narrow tool route remains the only execution surface.
- Milestone 1 filesystem limits remain fully applicable, including unrun real symlink
  cases, hostile same-user filesystem races, replacement metadata semantics,
  crash/staging recovery, and lack of OS sandbox isolation.

## Milestone 3 evidence and remaining limits

The Cedar adapter is validated at construction (schema, adapter binding, and
strict policy validation) and fails closed at evaluation. Tests with real Cedar
show that Allow combined with a runtime evaluation error, NoDecision, malformed
principal/resource/context values, and resources substituted for the derived one
all deny. Through the real executor and gateway, denied calls leave the workspace
and the outside directory byte-identical. Directory policies do not reach a
parent, siblings, or name-prefix lookalikes. A root-only policy cannot list
subdirectories. A policy for another workspace denies.

Remaining limits: cedarpy is a community binding, so a Cedar fix depends on its
releases. Cedar diagnostics are not yet recorded in a durable audit. Production
still composes deny-all, so none of this enables live execution (ADR-022).

## Milestone 3.1 evidence and remaining limits

The audit remediation closes the confirmed Medium finding and the Low findings:

- **M3-01, case variants.** Name and directory restrictions now match the
  case-insensitive `pathKey` and key-based entity IDs (ADR-023). Through the real
  `ToolExecutor`, `CedarPolicyEngine` and NTFS backend, `drafts/secret.txt`,
  `drafts/SECRET.txt` and mixed-case variants are all denied with no filesystem
  change. A subtree forbid on `drafts/private` also denies `drafts/Private/…` and
  `drafts/PRIVATE/…`, with the directory stored as `Private`. Parent, sibling and
  name-prefix isolation is unchanged. A policy that would match case-sensitively,
  such as one using `resource.path` or `Directory::"ws/Private"`, is rejected
  at load.
- **M3-03, engine version.** The revision covers the cedarpy version and the
  Cedar core version, and the engine refuses to load an unverified binding
  (ADR-024).
- **M3-02, schema binding.** Narrowed, optional, mistyped or extra-required
  attributes and unusable hierarchies are rejected at load (ADR-025). Action
  hierarchies were not covered until Milestone 3.2 (N-01, ADR-027).
- **M3-04, policy scope.** Workspace isolation stays enforced by trusted context
  and executor checks. The guidance on scoping policies is in `POLICY_MODEL.md`.

Remaining limits:
- A directory with NTFS per-directory case sensitivity enabled is treated
  conservatively. Distinct names that differ only in case share one key, which
  over-restricts and never under-restricts.
- The equivalence argument holds only for the ASCII path grammar. Widening the
  grammar to non-ASCII names requires replacing `path_key` with the volume's
  upcase-table semantics, and it must not use `str.casefold()`.
- The binding fails closed if the cedarpy wheel's SBOM is missing.
- The six Windows symlink tests still have not run on this account
  (`WinError 1314`).
- M3-05: the executor only checks that the revision is self-consistent across
  its two calls. Pinning an operator-approved revision belongs to Milestone 4.
- Production is still deny-all (ADR-022).

## Milestone 3.2 evidence and remaining limits

The 3.1 verification findings are closed:

- **N-01, action hierarchy (Low).** A schema that puts any Miku action in a group,
  directly, transitively, through another namespace, or through alternate schema
  syntax, is rejected before an engine exists (ADR-027). The threat is shown by
  raw Cedar evaluation: with `action list_files in [write_file]`, an
  `action in Action::"write_file"` permit allows `list_files`. With the packaged
  schema the same permit denies `list_files` and `read_file`. A second,
  evaluation-based probe refuses the schema even if the structural check is
  removed.
- **N-03, unlinked templates.** Rejected at load (ADR-028), so a template forbid
  can no longer give false assurance.
- **N-02, misleading literals.** Malformed and case-colliding workspace literals
  are rejected; an optional workspace scope rejects unknown workspaces (ADR-029).
- **N-04, mutable revision.** Ordinary reassignment is refused; deliberate
  in-process mutation remains possible and in-process code stays inside the
  trust boundary. Milestone 4 must not trust engine object state for permit
  validation (ADR-030).

Remaining limits:
- Without `workspace_ids`, a workspace consistently misspelled in every literal
  is undetectable; the engine does not know which workspaces exist.
- Workspace IDs inside `like`, `.contains()` or records are not interpreted.
- The action check relies on cedarpy's documented `str(Entities)` rendering;
  any change to it fails closed (`schema_action_hierarchy`).
- Everything in the Milestone 3.1 list above still applies, including the six
  skipped symlink tests and production being deny-all.

## Milestone 3.3 evidence and remaining limits

The pre-Milestone 4 audit findings are resolved; production is still deny-all.

- **Revision determinism (Medium).** The same schema and policies now have one
  revision for LF, CRLF, bare-CR and mixed line endings; any other edit,
  including whitespace and comments, still changes it. Malformed UTF-8 in a
  policy or schema file fails with `bundle_unreadable` (ADR-031).
- **Non-ASCII bearer HTTP 500 (Medium).** Reproduced before the fix through a raw
  socket. Malformed, whitespace-bearing, non-ASCII and over-long bearer values now
  receive HTTP 401 without reaching `hmac.compare_digest`; no response or error
  message contains the token. Configured tokens outside the grammar fail startup
  (ADR-032).
- **SDK session contract (Low).** An end-to-end canary proves the session ID in
  the trusted context equals the server-issued `Mcp-Session-Id`; simulated SDK
  changes fail it. A tampered session ID after a real session is rejected before
  dispatch (ADR-033).
- **Undeclared direct dependencies (Low).** Declared and enforced by a test
  (ADR-034).

Remaining limits:
- **Critical for Milestone 4 (ADR-035):** `ToolExecutor` has no permit gate. A
  permitting composition lets a policy Allow alone perform `write_file`. Only the
  deny-all production composition prevents this today. Cedar must not be wired
  into production before permits, durable audit and tool fingerprints exist.
- The session canary covers `mcp==2.3.0` only; any SDK upgrade must re-run it.
- The bearer token is still a static local secret with no rotation, expiry or
  operator separation.
- The six Windows symlink tests still have not run on this account
  (`WinError 1314`); they are skipped, not passed.

## Milestone 4.7 evidence and remaining limits

The operator control plane is now a **live production attack surface** for the
first time: ADR-056 composes it as a second loopback listener in the
`miku-server` process, exactly when — and only when — the Cedar+gate composition
exists. The exposure accepted and the mitigations proven:

| New or changed consideration | Treatment and evidence |
|---|---|
| Control listener reachable by any local process | Loopback-only fixed port 8766, exact Host/Origin enforcement, boot-bound session authentication on every endpoint, role-bit authorization, strict JSON with a 64 KiB streaming cap, closed error codes — all regression-proven against the production-composed listeners in the M4.7.2 cross-plane suite, not only isolated test applications |
| Unauthenticated audit growth through the login endpoint | Rate-limited rejections are audited once per saturation episode, not once per request, so a caller with no credential adds at most the five audited failures plus one marker per window (AUD-02). The listener-wide limiter still lets any local process hold operator login closed — an availability loss that fails closed and stays inside the local-attacker envelope |
| Foreign-owned state directory or policy file | The owner must be the current user, SYSTEM or Administrators in addition to every DACL entry; a restrictive DACL on an object someone else owns is refused, because its owner can rewrite the DACL at will (AUD-03) |
| Unanticipated control-plane failure | A closed failure boundary returns `internal_error`, consumes the exception before the server's own logger can format a traceback, and emits one allowlisted log event (AUD-01) |
| Credential brute force over loopback | 5 failures/minute/listener rate limiting, 256-bit print-once credentials, domain-separated digest-only storage; residual documented |
| Cross-plane credential confusion | Disjoint credential grammars and disjoint verifier tables; the MCP bearer at the control plane and an operator session at the MCP plane both fail — proven both directions in the negative matrix |
| Port squatting / denial-of-approval | Squatting is detected at startup and is fatal before the MCP listener starts; mid-run control-plane death degrades approval availability only — the gateway continues, the death is recorded through the closed operational log, and no security invariant weakens because approvals fail closed naturally. Local process control remains inside the accepted attacker envelope |
| Operator session theft on the operator's machine | Inside the local-attacker residual envelope; bounded by idle/absolute session expiry and revoked wholesale at every restart (boot binding) |
| Approval of hostile content by a careless operator | Echo binding ties the decision to exactly the stored intent and content digest (no view/approve race); content reading is approver-only. Since ADR-058 the approve transition itself refuses unless durable audit already records this operator's retrieval of exactly this approval's content this boot — enforced inside the deciding transaction, not the HTTP route. The record proves the exact bytes were produced for the operator's session; it cannot prove a human read or understood them (security audit AUD-04, pinned by `test_echoes_are_metadata_and_echo_identity_is_not_content_review`). The system never claims approval is a safety proof |
| Blind or mistaken operator annotation | Annotation is audit-only and additive: it cannot mutate attempt, permit, or filesystem state by construction (the transition contains no UPDATE). A wrong annotation is itself evidence and correctable only by a further additive annotation — never by erasure |
| Annotation vocabulary confusion | Operator and recovery annotation vocabularies are disjoint closed enums enforced at the payload model and again by an exact-type runtime check in the transition; a recovery reason submitted by an operator is rejected before any store access |
| Pending-content confidentiality at rest | DPAPI user-scope protection with per-row entropy — pre-existing, unchanged; annotation payloads carry no content, no credentials, no paths |

Remaining limits:
- The control plane is single-instance per machine by fixed-port design; that
  is the accepted single-workspace product shape, not a scaling position.
- Operators discover `INDETERMINATE` attempts through the auditor-role audit
  feed; a dedicated attempts listing endpoint does not exist (spec surface is
  implemented exactly).
- Remote operation, multi-agent authentication, and the TUI remain future
  milestones and are explicitly non-goals here.

## Audit-conditions remediation evidence and remaining limits

The two open conditions of the M0–M4.7 security audit are now enforced in code
(ADR-058), and the verification gates themselves run in CI:

| New or changed consideration | Treatment and evidence |
|---|---|
| Configuration file holding the MCP bearer token readable or writable by other principals | `miku-server` refuses startup unless the file passes the same owner-and-DACL rule as the state directory and policy files: owner must be the current user, SYSTEM or Administrators; every DACL entry limited to those principals; regular file; no reparse point; bounded 64 KiB read; device/inode identity and permissions re-validated while the handle is open, mirroring the policy-file loading sequence (AUD-06). Validation runs before anything in the file is parsed or trusted; failure is a closed reason code that never carries the path or the token. No environment variable or CLI bypass exists. Positive and negative coverage in `tests/security/test_config_file_security.py` |
| Approval granted without the operator retrieving the content | The authoritative approve transaction requires a durable `control_read` audit record whose payload, approval id, operator id and boot all bind exactly this decision; metadata-only viewing, another operator's retrieval, another approval's retrieval and pre-restart retrieval all fail closed with `content_not_retrieved` and no state mutation. The record commits before any content byte is served, so it exists exactly when content was produced. Honest limitation: the record proves production of the bytes to the operator's session, never human comprehension. Adversarial coverage in `tests/control/test_content_retrieval_before_approval.py` |
| Verification gates existing only as a local habit | `.github/workflows/ci.yml` runs every gate — lock consistency, frozen sync, full pytest, ruff format, ruff lint, strict mypy, integrity tripwire, pip-audit over the locked runtime closure — on a Windows runner for every push and pull request, with SHA-pinned third-party actions, minimal token permissions, no secrets, and no continue-on-error step |

Remaining limits:
- The configuration permission check is by path: a same-user process can still
  replace the file before the validation sequence runs. The device/inode and
  re-validation steps close substitution *inside* the sequence, not prior
  tampering — the same residual policy files already carry, inside the accepted
  local-attacker envelope.
- Client tools (operator CLI, demo client) read the configuration without
  re-checking permissions; the protection holds because the server refuses any
  file a client could meaningfully misuse, and the check binds the server's
  trust decision.
- Rejection deliberately does not require prior retrieval: rejection can never
  authorize execution, so the friction would buy nothing.
- CI runs Windows only, matching the platform the handle backend supports;
  the POSIX skip behavior of platform-specific tests is unchanged and honestly
  reported.

## Non-goals and claims to avoid
- Do not claim Miku prevents prompt injection. It enforces boundaries on tool execution even if a model is manipulated.
- Do not claim the process is a secure container or OS sandbox.
- Do not claim Cedar alone implements authentication, human review, or permit lifecycle.
- Do not claim that a tool is safe merely because its name or description is allowlisted.
- Do not use content scanning/regex as the primary security control.

## Fail-closed rules
No side effect if any of these occurs: policy engine unavailable; policy parse/validation error; missing principal/action/resource; invalid arguments; unknown tool; tool fingerprint mismatch; permit unavailable/expired/mismatched/consumed; database error; workspace validation error; or execution context ambiguity.
