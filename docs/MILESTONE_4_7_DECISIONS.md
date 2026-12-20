# Milestone 4.7 — Architecture Decision Resolution

**Date:** 2026-12-20. Companion to `docs/MILESTONE_4_7_PLAN.md`. Every decision below was verified against source, not inherited from the plan's first impressions. Design/documentation only — nothing implemented.

## D1 — Does the control plane start in deny-all mode?

**Chosen: NO — the control plane starts exactly when the Cedar+gate composition exists.**

Evidence: in deny-all mode the executor is constructed with no gate at all (`server_cli.py` deny-all branch — byte-verified in M4.6.2), so no approval can ever be created. The approval/permits endpoints would have empty result sets permanently. What would remain useful is status/audit viewing — marginal, because the same store can be inspected offline while the gateway is stopped, and deny-all is a bootstrap posture rather than an operating mode.

Security implications: an always-on control listener is additional loopback attack surface (credential brute-force target, mitigated but not eliminated by the 5/minute rate limit) serving no function in deny-all. The crisp invariant — *the control plane exists exactly when approvals can exist* — is testable in one assertion and mirrors the Cedar+gate inseparability principle: planes that are meaningless without each other appear together.

Alternatives rejected:
- **Always-on**: surface without function; violates minimal-surface posture for the default unconfigured state.
- **Config-gated independent toggle** (`control_enabled = true/false`): a new misuse surface — an operator could disable the control plane in cedar mode and then wonder why writes never complete; worse, a mis-set toggle is a silent availability failure that looks like a security failure. The existing posture — control plane presence follows mechanically from policy configuration — needs no knob.

Required tests: deny-all startup composes no control listener; cedar startup composes exactly one; no configuration value can alter this coupling. Additional implementation work: none beyond the composition itself.

## D2 — Threading model for the second listener

**Chosen: `uvicorn.Server` in a managed non-daemon thread, started before the MCP listener, stopped by explicit `should_exit` + bounded join.**

Evidence — the hard constraint first: the permit secret registry is **process-local memory** (spec 5.3, `SecretRegistry`). Any multi-process architecture makes approvals un-redeemable across processes; the control plane *must* share the gateway process. This eliminates the cleanest alternative outright.

Within-process options:
- **(a) Separate thread with its own uvicorn Server** — exactly the `LiveControlServer` pattern already proven by 65 control tests (`tests/control/support.py`): thread start, poll `server.started` with a deadline, `should_exit` + `join(timeout)` on shutdown. Each Server runs its own event loop in its own thread. The store is thread-safe by design (connection-per-operation, `BEGIN IMMEDIATE` serialization — already exercised by the M4.6.3 concurrency suite).
- (b) One asyncio loop serving both — requires restructuring `main()` into async and interleaving two server lifecycles in one loop: larger diff, novel failure modes, no security gain.
- (c) Single Starlette parent app mounting both surfaces — **structurally forbidden**: it collapses the listener separation that makes cross-application of MCP/control middleware impossible (spec 10.2's explicit rationale).

Required tests: both listeners live simultaneously; control bind failure before MCP listener start is fatal; shutdown order MCP-then-control with bounded join; no thread leak after clean shutdown. Additional implementation work: modest — the pattern exists in test support and needs production-hardening (non-daemon, startup-timeout fatal, join-bounded).

## D3 — Port configurability and bind-failure semantics

**Chosen: fixed port 8766 (the existing `CONTROL_PORT` constant); bind failure is fatal to startup.**

Evidence: spec 10.2 recommends loopback-only with default 8766; `validate_loopback_binding` already rejects anything but `127.0.0.1`. The port number contributes nothing to security given loopback-only binding — the Host guard pins `127.0.0.1:8766` exactly, so a configurable port would need the guard to track it (the guard already parameterizes port for tests). A config knob adds misuse surface without security value. Rejected alternative: configurable `control_port` — unnecessary flexibility, more config validation surface, contradicts the closed-posture philosophy of M4.6.1.

Bind-failure semantics: if port 8766 is occupied (misconfiguration, a previous unclean shutdown, or deliberate squatting), startup must fail closed **before the MCP listener starts**. Rationale: the failure mode where the gateway runs but no approval can ever be completed is a silent-availability failure indistinguishable from an attack; the operator must learn of it immediately at boot, not when the first write stalls. Since startup ordering places control binding before MCP serving, a fatal bind failure means *nothing* serves — the correct closed posture. The threat-model significance of port-squatting is limited to denial-of-approval (a local attacker with process control is already out of scope per the threat model).

Required tests: occupied-port startup returns the failure exit code with no listeners; control-binds-before-MCP ordering probe; exact Host enforcement against the production-composed listener.

## D4 — The shared-registry invariant

**Chosen: composition passes one `SecretRegistry` instance to both `PermitService` (via `DeferredPermitGate.initialize`) and `create_control_app`; the invariant is pinned by identity assertion in composition tests and proven behaviorally by the cross-plane end-to-end test.**

Evidence of the failure mode: `ApprovalService.approve` stores the permit secret in its registry (`permits.py:320` — "the secret registry entry is added only after" the durable commit); redemption pops it from the registry under a lock (`pop_for_redemption`). Two divergent registry instances would make every HTTP-granted approval un-redeemable — the system would be fail-closed but functionally dead, and worse, the failure would look like a permit-system bug rather than a wiring error. The composition code must make divergence impossible to miss, not merely unlikely.

Enforcement layers: (1) single construction site in `server_cli` — the registry is created once and passed to both consumers, visible in a few lines of diff; (2) composition test capturing constructor arguments and asserting object identity; (3) the behavioral capstone — approval granted through the live HTTP endpoint redeems through the executor (M4.7.2). No defensive runtime check is added to production code: the wiring is linear and the tests are decisive.

## D5 — The missing annotate endpoint

**Chosen: IMPLEMENT, with the vocabulary question resolved conservatively — but sequence it LAST in the milestone series, after the composition is proven.**

Evidence correction from inspection: the existing `attempt_annotated` machinery is recovery-internal. `AttemptAnnotationReason` is a *closed recovery vocabulary* (`unsafe_staging_entry`, `staging_cleanup_failed`, `staging_deletion_intended`, ...) with actor RECOVERY, and the storage transition (`repositories.py:563`) is built around recovery invariants (permit must be REDEEMING, single write-once cleanup identity). None of that is an operator annotation path. The spec endpoint is: an approver attaches an audit-only annotation to an INDETERMINATE attempt — operator assessment of a crash artifact (e.g., "inspected manually; target correct"). The vocabulary question: operator annotations need their own reason values (closed set), actor OPERATOR, and must never mutate attempt or permit state — they are strictly additive audit records. The MJ1 payload is validated against the closed enum, so new enum values extend the vocabulary deliberately. No schema migration appears necessary (the event type already exists in both migrations' closed lists; the reason values live in the payload, not the schema) — **but this must be verified at implementation time against the exact CHECK constraints, and if a constraint embeds reason values, migration 0005 becomes required and must follow the established additive-rebuild pattern.**

Alternatives rejected:
- **Defer indefinitely**: leaves the spec endpoint table permanently incomplete, and INDETERMINATE outcomes genuinely occur in crash recovery — the operator currently has no audited way to record their resolution.
- **Reuse the recovery vocabulary**: category error — operator assessments are not recovery annotations; mixing actors in one closed vocabulary erodes the audit semantics that M4.5 hardened.

Required tests: annotation of an INDETERMINATE attempt is durable with actor OPERATOR; terminal outcomes are unchanged; non-INDETERMINATE attempts reject; role enforcement (approver only); echo/binding rules per endpoint design. Additional implementation work: the largest single item in M4.7 — still small (one endpoint, one transition function, vocabulary extension).

## D6 — Mid-run control-plane death

**Chosen: audited operational degradation — the gateway continues serving the MCP plane; no new audit vocabulary.**

Evidence: control-plane death cannot weaken any security invariant — writes fail closed naturally because no new approval can be decided, and existing issued permits remain redeemable through the gateway's own machinery (the registry is shared in-process; redemption never touches the control plane). The only loss is availability of the approval path. Killing the entire gateway because the operator plane died would couple availability in the wrong direction for zero security gain. Denial-of-approval by killing local processes is already inside the accepted residual risk envelope (threat model: local attackers with process control are out of scope).

In practice mid-run death of a uvicorn server without external interference is rare; startup binding is the realistic failure mode and is fatal per D3. Required behavior: the control thread is monitored at shutdown only; a `LogEvent` records unexpected thread termination. No endpoint exists to report control-plane health through the MCP plane — deliberately, since the planes share nothing. Operators detect the condition when login fails to connect.

## D7 — MCP client self-approval impossibility: what proof is structural

**Chosen invariant statement: no credential an MCP client can possess is accepted by the control plane, and no control-plane capability exists on the MCP surface — this is proven structurally and regression-tested, while the one-human-demo limitation is acknowledged honestly.**

Evidence, layer by layer:
1. **Disjoint credential namespaces** (spec 10.5): MCP tokens are `[A-Za-z0-9_-]{32,512}`; operator credentials carry the `op1_` prefix and fail MCP validation syntactically; neither table's digests are consulted by the other plane's verifier (`_auth` in the control app looks up only `operator_sessions`; the MCP middleware validates only the configured bearer token).
2. **Empirical**: the MCP bearer token presented at control endpoints returns 401 exactly like any wrong token — already covered in `test_control_api.py`; M4.7.2 re-proves it against the production-composed listener.
3. **No agent-reachable path creates operator state**: operators are provisioned only by the stopped-gateway CLI holding the instance lock; there is no endpoint that creates operators or credentials (spec 10.2: "no endpoint that changes … operators").
4. **Echo binding**: a decision applies only to the exact stored intent and content digest, so nothing other than the named request can be approved. *Correction (security audit AUD-04):* this item originally claimed that approval is impossible without reading the content. That was wrong — both echo values are approval metadata visible to every authenticated role, so an approver can decide without retrieving the content. Items 1–3 are what make MCP-client self-approval impossible; the echo is not part of that argument.
5. **Honest residual** (spec 10.5): in a one-person demo the same human controls both sides; nothing prevents them from approving their own agent's writes. That is a policy decision of the demo, not a bypass — the *system* guarantee is that the agent identity cannot self-approve. Two-person rules are D-8 future work.

## ADR-056 (proposal draft — to be finalized at implementation)

**Title:** Production operator control-plane composition (M4.7). **Supersedes:** the control-plane-absence portion of the M4.6.2 composition invariant (`test_control_api_listener_remains_absent` is retired the way I12 was — with the historical record preserved).

**Draft decision text:** Production composes the operator control plane as a second loopback-only listener in the same process, exactly when — and only when — the Cedar+gate composition exists. One `SecretRegistry` instance is shared by the gateway `PermitService` and the control-plane `ApprovalService`. The control listener binds after recovery and before the MCP listener; bind failure is fatal. The MCP and control planes share no middleware, credentials, or listener. Invariants carried forward: no endpoint mutates policy/tools/workspace/operators; echo binding on all decisions; TTLs unchanged; restart cancellation unchanged; no credential file ever written.

**Tripwire implication:** `server_cli.py` is already in the reviewed set — the composition diff will require a reviewed re-baseline. `control_api/app.py` should be **added** to the reviewed set when the annotate endpoint lands, since it becomes a live enforcement surface in production at that point. `implementation.version` stays 2: no fingerprinted tool contract changes.

## Threat-model considerations (delta for docs/THREAT_MODEL.md at implementation time)

| New/changed consideration | Treatment |
|---|---|
| Control listener becomes a live production attack surface (loopback) | Mitigated: exact Host/Origin, session authn, role bits, rate limiting, body caps, closed errors — all pre-existing; M4.7.2 regression-proves them against the production composition |
| Credential brute force over loopback | 5/minute/login rate limiting, 256-bit credentials, digest-only storage; residual documented |
| Port squatting / denial-of-approval | Detected at startup (fatal); mid-run inside accepted local-attacker residual |
| Cross-plane credential confusion | Disjoint grammars and disjoint verifier tables; regression-tested both directions |
| Operator session theft on the operator's own machine | Inside the local-attacker residual envelope; idle/absolute session expiry bounds exposure; boot-binding revokes all sessions at restart |
| Approval of hostile content by a careless operator | Echo binding forces review of exact bytes; content viewing is approver-only; this is the designed human-in-the-loop control, documented as such |
| Pending-content confidentiality at rest | DPAPI user-scope protection with per-row entropy — pre-existing, unchanged |

## Explicit unresolved questions

- **U1**: whether the audit-schema CHECK constraints embed annotation reason values determines if the annotate endpoint needs migration 0005 — must be resolved at the start of M4.7.3 by reading the exact constraints (the additive-rebuild migration pattern is established if needed).
- **U2**: the production shutdown join timeout value (test uses 10 s) — a small judgment call at implementation; must be bounded, exact value non-security-critical.
- **U3**: whether `miku status` should report control-plane posture — minor operator-experience question; default answer yes (one additional field) but it is not security-critical.

## Implementation-time resolutions (M4.7.1)

- **U2 — shutdown join timeout: resolved at 10 seconds.** Both the startup deadline and the shutdown join are bounded at 10 s (`CONTROL_STARTUP_TIMEOUT_SECONDS` / `CONTROL_JOIN_TIMEOUT_SECONDS` in `server_cli.py`) — matching the value the test listener harness already proved. Bounded in both directions: a wedged thread can never hang process exit indefinitely, and failure to terminate is logged through the closed `control_plane_shutdown_incomplete` operational event rather than silently ignored.
- **U3 — `miku status` control-plane posture: resolved yes, one additional field, cedar-mode output only.** The cedar-mode output gains `"control_plane": "loopback_only"` — presence plus exposure posture in one closed value; it reports composition posture, never runtime liveness (the status command is offline and cannot know whether a server is currently running). Deny-all and invalid-policy outputs are byte-preserved: the field is absent there, exactly as `policy_revision` is already absent — the output shape was already mode-dependent, so no existing contract is weakened and both exact-equality tests pin the absence. No new configuration switch exists or will exist: the field is a deterministic consequence of D1, not an independent control.

## Implementation-time resolutions (M4.7.3)

- **U1 — schema-constraint inspection: resolved, no migration 0005.** Direct evidence from the four migration files:
  1. The only schema-embedded closed vocabularies are CHECK constraints on `audit_events.event_type` (0001 line 179, extended in 0002 line 26 — both already contain `'attempt_annotated'` since the initial schema), on `execution_attempts` `phase`/`outcome`/`outcome_source`, on permit/approval `state` columns, and on `actor_kind` in both `audit_events` and `permit_transitions` — the latter already includes `'operator'`.
  2. Annotation *reason values* appear nowhere in any CHECK constraint. The probe of all four migration files for every recovery reason literal (`staging_cleanup_failed`, `staging_deletion_intended/unconfirmed/unresolved`, `unsafe_staging_entry`, `target_uninspected`, `staging_uninspected`) matches only a comment in 0003 — never schema text. The schema columns named `reason`/`reason_code`/`terminal_reason` (`permit_transitions.reason`, `approval_requests.reason_code`, `permits.terminal_reason`) are unconstrained TEXT.
  3. Annotation reasons live exclusively inside the MJ1 payload document, which is validated at append time by the closed pydantic payload model (`PAYLOAD_MODELS[attempt_annotated]`) before canonicalization — the enforcement point is the same one that already guards every recovery annotation.
  Therefore the operator vocabulary is a domain-layer extension of `AttemptAnnotatedPayload.reason` to the disjoint union `AttemptAnnotationReason | OperatorAnnotationReason`, exactly as D5 anticipated, and the additive-rebuild migration pattern is not triggered: nothing schema-embedded changes, no existing row is reinterpreted, and chain integrity is untouched. Confirmed empirically: all migration and recovery suites pass unchanged with the extended payload model, including stores built under the pre-extension code.
- **D5 vocabulary shape, as implemented.** `OperatorAnnotationReason` is a separate closed StrEnum with exactly four reconciliation dispositions: `target_verified_correct`, `target_verified_incorrect`, `target_restored_manually`, `investigated_no_action`. The two vocabularies are disjoint by construction, and `annotate_attempt_operator` enforces disjointness beyond the type system with an exact-type runtime check that makes smuggling a recovery value into an operator annotation a closed `INVALID_INPUT` failure. Repeated annotations are **permitted and additive**: each is independent operator evidence in chain order; none alters state. The endpoint requires no echo pair — unlike approve/reject there is no pending content to bind the decision to (the write already resolved); the binding is the attempt identity in the path itself, and the worst case of a mis-aimed annotation is a wrong audit note, which is itself auditable evidence and correctable by a further additive annotation. Role enforcement uses a new honest capability `annotate_attempt` (approver bit), added to the closed `ControlCapability` enum so access-denied audit records name exactly what was attempted rather than mis-recording `decide_approval`.

## Verdict

**READY FOR IMPLEMENTATION** — with the ordering constraint that M4.7.1 (composition) precedes M4.7.2 (end-to-end proof) precedes M4.7.3 (annotate + ADR succession), and U1 must be answered at the start of M4.7.3. No decision is blocked: every component needed for the core milestone exists and is test-proven; the composition constraints are all linear and verifiable. The two genuinely new pieces of work — the threading lifecycle in production and the annotate endpoint — are small, bounded, and individually testable.
