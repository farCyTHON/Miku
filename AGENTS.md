# Miku — Coding Agent Instructions

## Mission
Build **Miku**, a local-first, policy-enforcing MCP tool gateway with a terminal user interface (TUI). Miku is security infrastructure, not an autonomous AI agent. Its job is to mediate tool execution and enforce authorization in trusted application code.

## Source of truth
Before changing code, read these files in order:
1. `README.md`
2. `docs/PRODUCT_BRIEF.md`
3. `docs/ARCHITECTURE.md`
4. `docs/THREAT_MODEL.md`
5. `docs/POLICY_MODEL.md`
6. `docs/EXECUTION_PERMITS.md`
7. `docs/IMPLEMENTATION_PLAN.md`
8. `docs/TEST_PLAN.md`
9. `docs/DEMO_RUNBOOK.md`

When instructions conflict, prioritize security invariants in `THREAT_MODEL.md` and `EXECUTION_PERMITS.md`, then this file, then the implementation plan. Record material design changes in `docs/DECISIONS.md`.

## Required working style
- Work in small, reviewable milestones. Do not attempt to implement the entire product in one pass.
- Start by inspecting the repository and producing a concise implementation plan. Then implement Milestone 0/1 only.
- Do not claim a feature is complete until its tests pass and its behavior has been demonstrated.
- Prefer simple, typed, readable Python. Add type hints and meaningful docstrings to security-sensitive functions.
- Keep authorization decisions deterministic. Never ask an LLM to decide whether a tool call is safe.
- Deny by default. Any policy parsing, validation, evaluation, permit-store, or workspace-check error must fail closed.
- Never bypass the Miku gateway to execute a protected tool.
- Never expose unrestricted host filesystem access in the demo.
- Do not log secrets, full environment variables, bearer tokens, or sensitive file contents.
- Keep all tool execution within a dedicated demo workspace. Reject absolute paths, traversal, and symlink escapes.
- Keep the policy engine behind an adapter interface. Do not spread Cedar-specific implementation details across the application.
- Use Cedar for authorization rules; use Python for orchestration, validation, permits, TUI, and tool execution.
- Do not add an LLM provider, agent framework, arbitrary shell tool, network tool, or remote MCP proxy in the MVP.
- Do not silently expand scope. Update the docs first and explain why a change is needed.

## Architecture constraints
- The MVP is a **protected MCP server**, not a universal proxy for arbitrary third-party MCP servers.
- The gateway must perform authorization immediately before the protected side effect.
- The approval UI is a separate TUI process. Do not mix terminal UI input/output with MCP stdio transport.
- For the initial TUI demonstration, run Miku as a local Streamable HTTP service bound only to `127.0.0.1`, with an authenticated local operator/control interface. Validate Origin/Host and do not expose the service on external interfaces.
- Keep the MCP surface and operator/control surface logically separated, even if they share one local service process.
- The demo client sends fixed scenarios; it is not an autonomous agent.

## Security invariants
1. No protected side effect occurs without a fresh authorization decision.
2. Missing, invalid, ambiguous, or stale policy state results in denial.
3. An approval applies only to the exact normalized tool call, exact arguments, agent/session, workspace, and policy version it was created for.
4. A permit is short-lived, revocable, and consumable at most once.
5. Permit consumption is atomic under concurrent requests.
6. A modified argument, different tool, different session, different workspace, expired permit, or replay must fail.
7. Approval never overrides an explicit hard-deny boundary such as workspace escape or forbidden tool.
8. Every decision and execution outcome is auditable without recording secret contents.
9. Tool definitions are fingerprinted; an unexpected definition/schema change blocks invocation pending re-verification.
10. Tool execution is confined to a disposable, dedicated workspace and a narrow tool catalog.
11. Security-domain model instances must remain validator-consistent. Production source must not use Pydantic `model_construct()` or validation-bypassing `model_copy` operations; construct and validate a replacement instance instead. Deliberate adversarial uses are allowed only in tests.
    - The production AST guard is conservative and syntactic: every attribute reference to `model_construct` is prohibited, and every attribute reference to `model_copy` is prohibited except a direct `obj.model_copy()`, `obj.model_copy(deep=True)`, or `obj.model_copy(deep=False)` call. Aliases, `functools.partial`, dynamic `**kwargs`, and method references passed to other functions are prohibited because they can carry the unvalidated update capability away from the visible call site.
    - Direct safe copies remain permitted only because they do not replace fields; they cannot create a validator-inconsistent object from an already validated instance.
    - The guard is not a complete Python sandbox. Deliberate reflection, dynamically constructed attribute access, or other in-process evasion may bypass static inspection. Trusted in-process code remains inside Miku's trust boundary; the guard exists to catch accidental production use, not malicious code execution.

## Quality gates
- Add tests for every security-sensitive behavior before or alongside implementation.
- Include unit tests, MCP integration tests, and adversarial tests.
- Run formatting, linting, type checking, and the full test suite at each milestone.
- Test on Windows as well as a POSIX environment where practical; the user may develop on Windows.
- Pin dependency versions in the lockfile after verifying installation and compatibility. Do not blindly copy version numbers from old tutorials.
- Use the current official MCP Python SDK v2 API; consult its migration guide and docs. Do not copy obsolete v1 `FastMCP` import examples.
- `cedarpy` is a community Python binding, not an official Cedar project binding. Isolate it behind `PolicyEngine`; document and test the exact version chosen. If it proves unsuitable, stop and propose a supported alternative rather than silently replacing Cedar with Python rules.

## Completion reporting
At the end of each milestone, report:
- files created/changed;
- design decisions;
- commands run and exact pass/fail counts;
- known limitations and risks;
- next milestone, without claiming unimplemented work is done.
