# Miku — Security Audit Conditions Report (M0–M4.7 audit follow-up)

**Date:** 2026-12-20
**Branch:** `security/remediation-m0-m4.7` (HEAD `995c998`, all work uncommitted on top)
**Predecessors:** `docs/SECURITY_AUDIT_M0_TO_M4_7_REPORT.md` (verdict PASS WITH CONDITIONS), ADR-057, ADR-058
**Scope:** resolution of the audit's outstanding security-readiness conditions — AUD-06 configuration-file permissions, content-retrieval-before-approval, and Windows CI — plus regression verification. Nothing in this report rewrites the audit-time record; the audit report's section 10 addendum points here.

---

## 1. AUD-06 decision and evidence

**Decision (ADR-058, adopting ADR-057's recommended option (b)): production server startup is refused unless the configuration file meets the same security ACL rule as policy files and the state directory.**

Rationale: the TOML holds the MCP bearer token — the only agent-facing credential. Before this change its secrecy depended entirely on operator habit: any readable file was accepted, and a file in a shared project directory exposed the token to every local principal. Documentation-only guidance (option (a)) was rejected because the control is trivially enforceable and the failure mode is silent.

Evidence the decision is implemented:

- `miku-server` exits with code 2 and the closed `configuration_rejected` log event when the file fails validation — proven by the negative tests below.
- Positive control: a properly secured file starts normally (the entire existing test suite exercises exactly this path through the CLI composition tests).
- Negative coverage in `tests/security/test_config_file_security.py` (22 tests): foreign-owner DACLs, group-granted DACLs, world-readable files, symlinks, junctions, reparse points, non-regular file types, oversized files, missing files, substitution between check and read, and closed-error properties (no path, no token, no file content in any diagnostic). The owner-substitution technique is the same one documented for AUD-03: this account is not elevated, so the foreign-owner case substitutes the owner SID at the native boundary while the DACL walk stays real — an outside reviewer should re-run it with a genuinely foreign-owned file.

## 2. Configuration security implementation

`load_private_settings` in `src/miku/config.py` is the production entry point; `miku-server` uses no other loader. Before anything in the file is parsed or trusted, `read_private_config_bytes` performs, in order:

1. the path as given — absolute but never link-resolved — must exist and be a regular file; any reparse point (symlink, junction, or other) is refused rather than followed;
2. the owner must be the current user, SYSTEM or Administrators, and every DACL entry must be limited to those principals — reusing `acl_is_owner_only` (the AUD-03-fixed rule), so the configuration inherits exactly the policy-file enforcement, including the owner verification;
3. one open, one read bounded at 64 KiB;
4. while the handle is still open: the opened object's device/inode must equal the validated object's, the path must still name that same object as a non-reparse regular file, and the permission check is repeated.

This mirrors the established `policy/bundle_files.py` sequence, closing check/read substitution inside the sequence. Failures raise `ConfigurationError` with a closed reason code (`config_file_missing`, `config_file_type`, `config_file_reparse`, `config_file_permissions`, `config_file_size`, `config_file_substituted`, `config_file_unreadable`); the message is the same closed sentence callers already used, and the code is logged through the allowlisted event. No path, token or file content appears in any diagnostic. **There is no environment variable, CLI flag or fallback that skips validation.** Legitimate private setups are unaffected: a file created in an operator-private profile directory passes without any additional work.

Scope distinction, deliberate: clients (operator CLI, demo client) continue to use `load_settings` without the ACL check. The protection is a property of the file and is enforced where the trust decision is made — the server. A client gains nothing from re-checking: if the file is one the server accepted, it is already protected; if it is not, the server will refuse it and no trust decision results.

Residual, honestly shared with policy files and now documented in the threat model: the permission check is by path, so it describes the object at check time. A same-user process can still replace the file before the sequence runs — inside the accepted local-attacker envelope. The device/inode comparison closes substitution inside the sequence only.

`config.py` joined the integrity-tripwire reviewed set as the configuration enforcement point; a silent weakening of this validation now fails review loudly.

## 3. Content-review enforcement

**Decision (ADR-058, adopting ADR-057's recommended option (b), narrowed to approval): an approval cannot be granted unless durable audit already records that the deciding operator was served exactly this approval's content.**

The invariant is enforced in `repositories.approve_approval` — the authoritative transition, inside the deciding transaction — not merely in the HTTP route. The required evidence is a `control_read` audit event whose canonical payload is exactly the approval-content retrieval payload (`resource=approval_content`, `result_count=1`), with `approval_id` equal to this approval, `actor_id` equal to this operator, and `boot_id` equal to the approval's own boot. This distinguishes everything the condition required:

- **content retrieval vs. metadata viewing** — metadata reads carry a different resource in the payload and no approval id at all;
- **one approval from another** — the `approval_id` audit column;
- **one operator from another** — the `actor_id` audit column;
- **current vs. stale content** — the boot binding (retrieval before a restart never counts) plus content immutability per approval: pending content cannot change, so a retrieval of this approval is necessarily a retrieval of the content being decided;
- **successful vs. failed retrieval** — the record commits before any content byte is produced: a failed read leaves no record, and a record that cannot be written returns no bytes, so a record exists exactly when content was produced.

No schema migration was needed: the evidence uses the pre-existing `control_read` event type, the actor/approval audit columns and the existing pydantic payload validation — verified against the migration files before implementation. `storage/errors.py` gained exactly one closed member (`content_not_retrieved`); the HTTP layer maps the refusal to `409 content_not_retrieved`, audits the denial like any other failed decision, and mutates nothing.

**Deliberate narrowing:** rejection does not require retrieval. Rejection can never authorize execution, so demanding evidence there would add friction with no security benefit; the pin `test_rejection_does_not_require_a_retrieval` records this as design, not oversight.

**Limitation, recorded rather than claimed away:** the record proves the exact content bytes were produced for the operator's session. No software can prove a human read or understood them. This limitation now appears in the threat model, the runbook's honest-limitations section, and ADR-058.

Regression evidence — `tests/control/test_content_retrieval_before_approval.py` (20 tests), all passing, including every adversarial case the condition required: approval without any retrieval refused; metadata-only inspection refused (service level and HTTP level); another operator's retrieval useless to this operator; retrieval for approval A useless for approval B — including byte-identical content under a different approval; pre-restart retrieval stale; failed retrieval leaves no evidence; audit-persistence failure serves no content and cannot lead to approval; correct retrieval followed by correct echoes succeeds; the repository transition itself (not just the HTTP route) refuses; echo binding, role checks, TTLs and permit semantics unchanged after retrieval. Additionally `test_echoes_are_metadata_and_echo_identity_is_not_content_review` re-expresses the AUD-04 truth pin in its only still-valid form: echoes remain metadata visible to every role, echo identity is not content review, and retrieval is what forces production of the bytes.

## 4. CI workflow and results

`.github/workflows/ci.yml` — new. Runs on every push, every pull request, and manual dispatch, on `windows-latest` (the platform the handle backend supports). Gates, in order:

1. `uv lock --check`
2. `uv sync --frozen --all-groups` (uv installs the `.python-version`-pinned CPython 3.14 itself; no separate Python action needed)
3. full pytest suite (`pytest tests -q`, the documented full-tree gate)
4. ruff format check
5. ruff lint
6. strict mypy
7. integrity tripwire as a separately visible step (it also runs inside the full suite — the duplication is deliberate)
8. dependency audit: the locked runtime closure is exported from the frozen lockfile (`uv export --frozen --no-hashes --no-dev --no-emit-project`, exactly 31 packages — the same scope as the original audit) and audited with `pip-audit` pinned to 2.10.1 running ephemerally via `uvx`. pip-audit is **not** added to the project dependencies.

Supply-chain and permissions posture:

- third-party actions pinned to full commit SHAs verified against their tags: `actions/checkout` v7.0.1 (`3d3c42e5aac5ba805825da76410c181273ba90b1`, tagged commit dated 2026-07-17) and `astral-sh/setup-uv` v10.4.2 (`36300bab3f61b84e19f32b6bd26b7897f3c7e951`, tagged commit dated 2026-12-02) — both stable well over seven days at adoption;
- uv itself pinned to 0.13.12, matching local development and the audit environment;
- token permissions limited to `contents: read`; no secrets are used anywhere in the workflow, so nothing can print the bearer token or operator credentials — the tests generate their own synthetic credentials in temporary directories;
- no step uses `continue-on-error`; any failing gate fails the job, so a green workflow genuinely means every gate passed;
- an informational, never-failing symlink-privilege probe makes platform-dependent test coverage visible in the log; the symlink adversarial tests themselves skip honestly (`WinError 1314`) if the runner lacks the privilege.

**Honest status:** the workflow cannot be executed locally. What has been verified here: YAML structure parses with all three triggers present; both pinned SHAs resolve to the named tags (verified via the tag-to-commit mapping and commit dates); every `setup-uv` input used exists in the action's `action.yml` at the pinned revision; and every gate command was executed locally in exactly the form the workflow runs it — including the full export-plus-pip-audit pipeline, which reported *no known vulnerabilities found*. What has not happened yet: a run on a GitHub-hosted runner. The first real execution occurs when this branch is pushed, and it may surface runner-only differences (symlink privilege availability, timing) that this report cannot preclude.

## 5. Compatibility changes

**One deliberate breaking change:** configurations that fail the ACL rule now refuse server startup. Concretely affected setups: configuration files kept in shared or project directories whose DACLs grant access to other users or groups; symlinked configuration files; configurations on unusual file types or with foreign ownership.

Migration path (documented in the demo runbook with exact commands): move the file into an operator-private location such as `%USERPROFILE%\miku\miku.toml` — recommended, passes without further work — or tighten it in place with `icacls miku.toml /inheritance:r` followed by `icacls miku.toml /grant:r "%USERNAME%:F"`, verifying with a bare `icacls miku.toml` that only the operator (and at most SYSTEM/Administrators) retains access. There is no bypass and none will be added; the failure is loud, closed and immediate at startup rather than silent.

Nothing else is compatibility-affecting: the content-retrieval requirement changes only operator workflow order (retrieve before approving — already the documented duty), and the MCP-facing contract is entirely unchanged.

## 6. Regression tests

| Suite | Result |
|---|---|
| Full suite | **1,642 passed, 0 failed, 0 skipped** in 190 s (Windows 11, Python 3.14, privilege-enabled) |
| Tripwire | 18 passed (18 reviewed files) |
| ACL / configuration / authentication group | 52 passed |
| Approval lifecycle group | 61 passed |
| Audit ordering / executor audit / refusal audit / integrity group | 157 passed |
| Cross-plane lifecycle + control-plane composition group | 19 passed |
| Concurrency / admission / cross-plane group, three consecutive runs | 23 passed × 3 |

Reconciliation from the 1,599 audit baseline, exact: +22 `test_config_file_security.py`, +20 `test_content_retrieval_before_approval.py`, +1 tripwire case (`config.py` joins the reviewed set), −1 original echo truth-pin removed and +1 re-expressed in the same module (net zero) = **1,642**. Zero skips on this privilege-enabled machine; symlink cases execute rather than skip.

Invariant spot-verification inside those runs: default-deny composition, Cedar-only-with-gate composition, workspace confinement, unapproved-write impossibility, cross-plane credential rejection in both directions, audit-append failure rollback and boot binding are all pinned by pre-existing adversarial suites that pass unchanged — no test was weakened to accommodate the new enforcement; existing approval-flow tests were updated only by inserting the genuine retrieval step the operator workflow already documented.

Process and listener hygiene: zero python processes and no control-plane listeners remain after the runs; the test harness composes and tears down real listeners through context managers.

## 7. Remaining risks

Carried forward, unchanged, with their owners:

- **Independent review (owner: project lead)** — the author of M4.6–M4.7 also performed the audit and this remediation. Nothing here substitutes for a reviewer outside that authorship; this is now the audit's most important open item, and it can never be closed by the same hands.
- **First hosted CI run (owner: project lead)** — push the branch and confirm the workflow green on the GitHub runner; investigate honestly reported skips if the runner lacks symlink privilege.
- **AUD-08** — recovery diagnostics are non-specific by design (closed vocabulary); an operator investigating a crash gets the fact, not the detail. Accepted.
- **AUD-09** — the listener-wide login limiter lets any local process hold operator login closed; availability loss that fails closed inside the local-attacker envelope. Accepted.
- **AUD-10** — expired permit secrets linger in memory until process exit; bounded, loopback-local, no persistence. Accepted.
- **AUD-11** — unauthenticated OAuth metadata on the MCP listener; metadata only, no credential impact. Accepted.
- **Configuration path-check residual** — same-user tampering before the validation sequence is outside what the device/inode comparison can close; shared with policy files, inside the local-attacker envelope, documented in the threat model.
- **Operator comprehension** — retrieval evidence proves production of bytes, never human understanding. Approval quality remains a human duty the system can support but not absorb.
- **POSIX coverage** — the backend is Windows-only by design; CI matches. Any future POSIX backend needs its own ACL validation design before adoption.

## 8. Exact changed-file list

All uncommitted on `security/remediation-m0-m4.7` (HEAD `995c998`), nothing staged, committed or pushed by this work:

Modified, source (6): `src/miku/config.py` (AUD-06 enforcement), `src/miku/server_cli.py` (closed reason-coded consumption), `src/miku/storage/repositories.py` (retrieval record + authoritative transition check), `src/miku/authorization/permits.py` (retrieval service + closed failure mapping), `src/miku/control_api/app.py` (retrieval-recording content endpoint, 409 mapping), `src/miku/storage/errors.py` (one closed enum member).

Modified, tests (7): `tests/integrity/test_tripwire.py` (config.py joins the reviewed set; four files re-baselined with documented reasons), `tests/control/test_security_audit_remediation.py` (truth pin re-expressed), `tests/control/test_approval_service.py`, `tests/control/test_pending_content_lifecycle.py`, `tests/conftest.py`, `tests/permit_support.py`, `tests/storage/test_migration_rebuild.py` (genuine retrieval step inserted into approval flows).

Modified, documentation (5): `docs/DECISIONS.md` (ADR-058), `docs/THREAT_MODEL.md`, `docs/DEMO_RUNBOOK.md`, `docs/SECURITY_AUDIT_M0_TO_M4_7_REPORT.md` (section 10 addendum only), `docs/SECURITY_REMEDIATION_CHANGELOG.md` (section D).

New (3): `.github/workflows/ci.yml`, `tests/security/test_config_file_security.py`, `tests/control/test_content_retrieval_before_approval.py`, plus this report.

## 9. Full quality-gate results

| Gate | Result |
|---|---|
| `pytest tests -q` (full) | 1,642 passed, 0 failed, 0 skipped |
| `ruff format --check .` | 175 files already formatted |
| `ruff check .` | all checks passed |
| `mypy src` (strict) | no issues in 48 source files |
| `uv lock --check` | consistent (51 packages resolved) |
| `git diff --check` | clean |
| tripwire (`tests/integrity/test_tripwire.py`) | 18 passed |
| pip-audit pipeline (`uv export` → `uvx pip-audit@2.10.1`) | no known vulnerabilities found, 31 runtime packages |
| leaked processes / listeners after runs | none |

## 10. Updated security verdict

**PASS WITH CONDITIONS** — narrowed.

The audit's four verdict conditions stand as follows:

1. AUD-06 — **closed in code**, with regression tests that demonstrate both the enforcement and its closed failure behavior.
2. Content-retrieval-before-approval — **closed in code**, enforced at the authoritative transition with the full adversarial matrix passing.
3. Independent review — **open, and structurally unclosable by this work.** Every claim in this report should be re-examined by someone who did not write M4.6–M4.7, the audit, or this remediation — including a genuinely foreign-owned-file execution of the ACL tests.
4. CI — **implemented and locally validated, unproven on a hosted runner** until the first push.

Under the audit's own definitions this is not yet PASS: condition 3 is an important release prerequisite that remains open, and condition 4 is implemented-but-unexecuted. It is equally not the original PASS WITH CONDITIONS in substance: every condition that code could close is closed, no Critical, High or Medium finding exists, both Low findings of the audit are fixed, and the remaining conditions concern verification by others rather than any known defect. When an independent reviewer completes condition 3 and the first hosted workflow run is green, the verdict should be re-evaluated as PASS without further code changes being expected.

Passing tests are not the basis for this verdict; the enforced mechanisms in sections 1–3 and their adversarial evidence are. This report, like the audit, is one pass by one author and does not show that Miku is free of vulnerabilities.
