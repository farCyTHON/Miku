# Milestone 4.7.3 Report — Operator Annotation, ADR-056 and Milestone Closure

**Verdict: COMPLETE**

## 1. Initial Git state

- Branch `milestone/m4.5`, HEAD `3c1c2e6` (`security: finalize M4.5 recovery hardening`) — unchanged.
- 39 dirty/untracked paths at milestone start, all prior milestone work (M4.6.x docs and implementation, M4.7.1/M4.7.2 composition, tests and reports). Every one preserved; nothing reset, cleaned, staged, committed, or pushed.

## 2. U1 schema investigation and evidence

U1 asked whether operator annotation reason values require migration 0005. Direct inspection of all four migration files (`0001_initial.sql`, `0002_control_read_events.sql`, `0003_cleanup_staging_identity.sql`, `0004_strengthen_cleanup_identity.sql`):

1. The only schema-embedded closed vocabularies are CHECK constraints on `audit_events.event_type` (0001 line 179, extended 0002 line 26 — `'attempt_annotated'` present since the initial schema), on `execution_attempts` `phase`/`outcome`/`outcome_source`, on permit/approval state columns, and on `actor_kind` — which already includes `'operator'` in both tables that constrain it.
2. Annotation reason values appear in **no** CHECK constraint. Probing all four migrations for every recovery reason literal matches only a comment inside 0003 — never schema text. The columns named `reason`/`reason_code`/`terminal_reason` are unconstrained TEXT.
3. Annotation reasons live exclusively inside the MJ1 payload document, validated at append time by the closed pydantic payload model before canonicalization — the same enforcement point that already guards every recovery annotation.

**Decision: no migration 0005.** The operator vocabulary is a domain-layer extension of `AttemptAnnotatedPayload.reason` to the disjoint union `AttemptAnnotationReason | OperatorAnnotationReason`. Nothing schema-embedded changes, no existing row is reinterpreted, chain integrity is untouched. Empirical confirmation: the full migration and recovery suites pass unchanged, and the pre-existing recovery annotation pathway is explicitly re-proven (`test_recovery_annotation_pathway_is_unchanged`). The complete evidence is recorded in `docs/MILESTONE_4_7_DECISIONS.md` (M4.7.3 resolutions).

## 3. Migration decision and implementation

Not applicable — no migration required or performed; the evidence above was documented instead, exactly as the milestone instructions direct for the negative case.

## 4. Operator annotation design

Strictly separated from recovery annotation, per D5:

- **Actor separation:** operator annotations are actor OPERATOR with `actor_id` bound to the authenticated operator; recovery annotations remain actor RECOVERY with no operator identity. A dedicated regression test proves the recovery pathway is unchanged (`staging_deletion_intended` then `staging_cleanup_failed`, actor RECOVERY, no operator vocabulary).
- **Vocabulary separation:** new closed `OperatorAnnotationReason` StrEnum — `target_verified_correct`, `target_verified_incorrect`, `target_restored_manually`, `investigated_no_action` — deliberately disjoint from the recovery enum so the actor of an annotation is unambiguous even if the actor column is ignored. The transition additionally enforces disjointness with an exact-type runtime check: passing a recovery value is a closed `INVALID_INPUT` failure (tested).
- **Audit-only semantics:** `annotate_attempt_operator` contains **no UPDATE statement at all** — attempt rows, permit rows and all other tables are byte-identical before and after (the test compares full-row tuples). The only effect is one `attempt_annotated` event inside a single write transaction; any failure — including injected audit persistence failure — rolls everything back and surfaces a closed 500 with zero durable effects (tested).
- **Eligibility:** only attempts with outcome `INDETERMINATE`. Because that outcome is terminal it can never race away; the in-transaction recheck is the authoritative fail-closed guard regardless.
- **Repeated annotations:** permitted, additive, ordered — documented D5 semantics. Each is independent operator evidence in chain order; a wrong annotation is correctable only by further additive annotation, never erasure.
- **No echo pair:** unlike approve/reject there is no pending content to bind (the write already resolved); the binding is the attempt identity in the path. Rationale recorded in the decisions document.
- **Honest capability:** new closed `ControlCapability.ANNOTATE_ATTEMPT` mapped to the approver bit in `require()`, so access-denied audit records name exactly what was attempted rather than mis-recording `decide_approval`.

## 5. Endpoint implementation

`POST /control/v1/attempts/{id}/annotate` in `src/miku/control_api/app.py` — same pipeline as every control endpoint: HostOriginGuard, boot-bound session auth, approver capability, strict JSON body with the 64 KiB streaming cap. Body is exactly `{"reason_code": string}`. Failure mapping: unauthenticated 401; wrong role 403 with audited denial; missing/mistyped field 400 `invalid_request`; unknown or recovery-vocabulary reason 400 `invalid_reason_code`; unknown or malformed attempt id 404 `not_found`; non-INDETERMINATE attempt 409 `not_indeterminate`; store failure 500 `store_unavailable`. Success: `{"annotated": true}`. No pending content, credential material, or paths ever appear in either direction (tested). No parallel authentication, no audit-repository bypass, no new dependencies.

## 6. Actor and reason-vocabulary separation evidence

`test_recovery_annotation_pathway_is_unchanged` drives the genuine recovery machine into the failed-cleanup path and asserts exactly two annotations — `staging_deletion_intended`, `staging_cleanup_failed` — all actor RECOVERY, all with null operator identity, none in the operator vocabulary. `test_recovery_reason_is_a_type_error_at_the_transition` proves a recovery reason cannot enter the operator transition even by direct call. `test_unknown_or_recovery_reason_values_are_rejected` proves the endpoint rejects `staging_cleanup_failed` and the unrelated `operator_rejected` permits vocabulary before any store access.

## 7. Attempt/permit immutability evidence

`test_approver_annotates_indeterminate_attempt` captures full-row tuples of the attempt and its permit before annotation and asserts byte-identical rows afterwards, exactly one additional audit event in the whole store, and a valid chain of exactly the grown length. `test_repeated_annotations_are_additive_and_ordered` re-proves immutability across repeated annotations.

## 8. Audit-persistence and failure tests

`test_audit_persistence_failure_fails_closed` injects a failure into `append_event` for `attempt_annotated` (the established monkeypatch pattern of the recovery suites): the endpoint returns 500 `store_unavailable`, the event count is unchanged, the attempt row is byte-identical, and the chain verifies at exactly the pre-attempt length — the failure is closed with zero partial effects.

## 9. ADR-056 acceptance

Added to `docs/DECISIONS.md` as accepted, formally superseding the control-plane-absence portion of ADR-055 (the retired pin and the future-work note) with all historical text preserved. The decision text covers every required element: Cedar+gate-only existence, same-process separate loopback listeners, fixed port 8766, fatal bind failure before MCP serving, shared SecretRegistry and verified BootState identity, boot-bound sessions, provisioning process, unchanged TTLs/cancellation/revocation, structural MCP self-approval impossibility, mid-run death behavior, and the operator annotation contract.

## 10. Threat-model changes

`docs/THREAT_MODEL.md` gains the M4.7 section: the control plane as a newly live production attack surface with its mitigation/evidence table (loopback confinement, brute-force rate limiting, cross-plane credential confusion, port squatting, session theft, careless-operator approval, annotation misuse, vocabulary confusion, pending-content confidentiality) and honest remaining limits. The stale "Local control API abuse" row was refreshed to the production reality (fixed port, boot-bound sessions, rate limiting, body cap, cross-plane confusion tests).

## 11. Operator documentation

`docs/DEMO_RUNBOOK.md` gains the complete implemented operator workflow in eleven steps: stopped-gateway provisioning through `miku-operator`, print-once credential handling, Cedar gateway startup ordering, login, approval inspection, digest-verified content review, echoed approve/reject, same-session MCP redemption, permit/audit inspection, and INDETERMINATE annotation — with the fixed loopback endpoint, roles, credential precautions, and the no-approval-bypass fact stated explicitly. Only implemented functionality is documented; the TUI sequence remains marked as future work. Additionally, one spec line (`attempt_annotated` vocabulary) was updated for accuracy — it now names both disjoint vocabularies.

## 12. Tripwire changes

Conscious review performed; all four source diffs are strictly additive (no existing enum member, payload, endpoint, transition, or mapping altered). Re-baselined: `audit/chain.py`, `storage/repositories.py`. Added to the reviewed set: `control_api/app.py` (a live production enforcement surface once the annotate endpoint lands, per the approved plan) and `control_api/auth.py` (the role-to-capability mapping is the enforcement point of the entire role model). `implementation.version` stays 2: annotation alters no fingerprinted tool contract, no permit/approval/execution semantics — it is audit-only evidence, consistent with every prior in-series remediation precedent. Tripwire now covers 16 files, all green.

## 13. Regression and quality gates

**Full suite: 1,585 passed, 0 failed, 0 skipped in 178s** — exactly the predicted reconciliation (see below), in the privilege-enabled Windows 11 / Python 3.14 environment.

Focused suites: annotation module 19/19 passed; all pre-existing control-plane tests pass in the full run; cross-plane lifecycle, composition, recovery and migration suites all pass in the full run. ruff format clean (168 files), ruff check clean, strict mypy clean (48 files), `uv lock --check` consistent, `git diff --check` clean.

Test-count reconciliation vs the M4.7.2 baseline of 1,564: +19 annotation tests (`tests/control/test_attempt_annotation.py`), +2 tripwire parametrized cases (`control_api/app.py`, `control_api/auth.py` joining the reviewed set). Expected 1,585. Zero platform-dependent skips in the privilege-enabled Windows environment.

## 14. Changed-file list (M4.7.3 only)

Implementation:
- `src/miku/audit/chain.py` — `OperatorAnnotationReason`, `ANNOTATE_ATTEMPT` capability, disjoint reason union on `AttemptAnnotatedPayload`
- `src/miku/storage/repositories.py` — `annotate_attempt_operator` transition, `get_attempt_row` metadata read
- `src/miku/control_api/app.py` — endpoint and route
- `src/miku/control_api/auth.py` — capability-to-role mapping extension

Tests:
- `tests/control/test_attempt_annotation.py` — new, 19 tests
- `tests/integrity/test_tripwire.py` — conscious re-baseline plus two additions to the reviewed set

Documentation:
- `docs/MILESTONE_4_7_DECISIONS.md` — U1 resolution with exact evidence, D5 implementation record
- `docs/DECISIONS.md` — ADR-056 accepted
- `docs/THREAT_MODEL.md` — M4.7 section, control-plane row refresh
- `docs/DEMO_RUNBOOK.md` — implemented operator workflow
- `docs/MILESTONE_4_SPEC.md` — annotation vocabulary line accuracy
- `docs/MILESTONE_4_7_3_REPORT.md` — this report

No dependencies added, no migrations added, no manifest or version changes.

## 15. Remaining limitations

- Operators discover `INDETERMINATE` attempts through the auditor-role audit feed; no dedicated attempts listing endpoint exists (the spec surface is implemented exactly as written).
- The control plane is single-instance per machine by fixed-port design — the accepted single-workspace product shape.
- Annotation is evidence, not reconciliation machinery: nothing re-drives or cleans up after an `INDETERMINATE` outcome beyond what recovery already does; the operator acts outside the system and records their assessment.
- Remote operation, multi-agent authentication, hot reload, and the TUI remain future milestones.

## Verdict

**COMPLETE** — the endpoint, the decision record, the documentation, and the full regression requirements are all satisfied and proven.
