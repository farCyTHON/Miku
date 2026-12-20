# M4.7.1 — Production Control-Plane Composition Report

Verdict: **COMPLETE** — see §10 for the exact evidence basis and §11 for honest limitations.

## 1. Initial Git state

- Branch: `milestone/m4.5`; HEAD: `3c1c2e6` (`security: finalize M4.5 recovery hardening`).
- 31 pre-existing dirty/untracked paths from M4.5–M4.7 planning, all preserved.
- Nothing was reset, cleaned, staged, committed, or pushed. One accidental zero-value artifact of this milestone's own shell usage (a file literally named `nul`, created by a `2>nul` redirect inside a bash shell) was removed; it contained only test output noise and was created during this milestone, not pre-existing work.

## 2. Architecture and composition changes

`src/miku/server_cli.py` now composes the operator control plane into the production `miku-server` process exactly when the Cedar engine and the complete `PermitGate` composition exist (D1). Concretely, in Cedar mode only:

1. Exactly one `SecretRegistry` is constructed.
2. It is passed to the gateway `PermitService` through `DeferredPermitGate.initialize` **and** to `create_control_app(store, boot, registry)` — the identical object.
3. The identical verified `BootState` is passed to the control application.
4. `control_asgi_app()` wraps the application in the existing `HostOriginGuard`; `validate_loopback_binding(LOOPBACK)` validates the bind host inside the existing implementation.
5. A new `ControlPlaneListener` wraps a separate `uvicorn.Server` (never `uvicorn.run`) in a managed **non-daemon** thread named `miku-control-plane`, plus a second non-daemon watcher thread.

New lifecycle surface (all inside `server_cli.py`, no changes to the control API itself):

- `CONTROL_STARTUP_TIMEOUT_SECONDS = 10.0` — bounded startup deadline; startup is confirmed only by `server.started` becoming true, never by thread creation.
- `CONTROL_JOIN_TIMEOUT_SECONDS = 10.0` — bounded shutdown join (U2 resolution).
- `ControlPlaneListener.start()` — blocks until confirmed serving; re-raises captured thread exceptions (bind failure) as `OSError`; raises on deadline expiry or thread death during startup; a failed start sets `should_exit` and joins briefly before propagating, so a failed start cannot strand the thread.
- `ControlPlaneListener.stop()` — sets `should_exit`, joins bounded, detects and logs a thread that fails to terminate through the closed `control_plane_shutdown_incomplete` operational event, joins the watcher with the same bound.
- `ControlPlaneListener._watch()` — joins the serving thread; if it exited with `should_exit` unset (nobody requested it), logs the closed `control_plane_terminated` operational event at ERROR level. The MCP gateway is never shut down because the operator plane died (D6).

`src/miku/logging.py` gained exactly two closed operational events: `control_plane_terminated` and `control_plane_shutdown_incomplete`. No audit event vocabulary was added or modified — these are operational log events, not audit records, exactly as D6 requires.

`src/miku/app.py` (`miku status`) gained one field in the cedar-mode output only: `"control_plane": "loopback_only"` (U3 resolution, §7).

**Deny-all preservation:** the deny-all branch contains no control-plane construction whatsoever — pinned by source-structure assertions and proven behaviorally (§3/§4). No `control_enabled` or equivalent switch exists anywhere in the configuration surface — pinned by test.

## 3. Shared-registry and boot-identity evidence

`test_shared_registry_and_boot_identity` wraps `create_control_app` and `PermitService` construction with capturing factories and asserts, after a full real startup:

- `registry_c is registry_s` — the control application and the gateway permit service hold **the identical object** (one construction site exists; the composition offers no path that could create a second).
- `boot_c is boot_s` — the identical verified `BootState`.

A subclass-based capture was initially attempted and **rejected by the fail-closed exact-type check in `DeferredPermitGate.initialize`** — the adapter's existing defense working as designed; the test uses a factory function instead, and the service that reaches the gate is an exact-type `PermitService`.

The impossibility of divergent registries is structural, not just tested: one construction site, one local variable, two consumers — there is no code path that constructs a second registry. The test pins the wiring against future regressions.

## 4. Startup ordering evidence

`test_recovery_then_control_bind_then_mcp_listener` instruments the three boundaries and asserts the exact order:

```
recovery → control_start → mcp_listener
```

i.e., interrupted-boot recovery completes before the control listener starts, and the control listener is started before the MCP listener can accept requests. Observed order in the passing test: `["recovery", "control_start", "mcp_listener"]` — exact match.

Presence/absence per mode is proven behaviorally over real HTTP, not by source inspection alone:

- Deny-all mode: a real startup with no policy configuration leaves port 8766 **unreachable** while the gateway starts normally (`test_deny_all_mode_binds_no_control_listener`).
- Cedar mode: the control listener answers a real unauthenticated HTTP request on `127.0.0.1:8766` with the closed `401 {"error":"unauthenticated"}` response (`test_cedar_mode_binds_exactly_one_live_control_listener`), and the port is unreachable again after clean shutdown.

## 5. Bind-failure evidence

`test_bind_failure_is_fatal_before_mcp_listener` squats port 8766 with a real holding socket, then starts the server with valid Cedar configuration:

- Startup refuses with rc 2.
- The MCP listener stub is **never invoked** — proven by an empty capture list, not by inference.

`test_control_thread_death_during_startup_fails_closed` makes the control thread exit immediately without serving (no exception, no `started` flag): startup refuses with rc 2 and the MCP listener never starts. This is the "never report successful startup merely because a thread was created" property, proven directly.

## 6. Shutdown and thread-lifecycle evidence

`test_clean_shutdown_order_and_no_thread_leak` uses deterministic synchronization (the MCP stub blocks on an event the test controls; the control plane is confirmed live before release):

- Observed order: `["mcp_exits", "control_stop"]` — the MCP listener exits first, control shutdown follows.
- No `miku-control-plane*` thread survives clean shutdown — asserted against `threading.enumerate()`.
- Bounded join: both join calls are bounded at `CONTROL_JOIN_TIMEOUT_SECONDS`; the timeout constant is asserted indirectly by the leak-guard fixture completing, and the shutdown-incomplete logging path exists for the failure case (wedged threads cannot hang exit indefinitely — the join returns and the condition is logged, never silent).

`test_both_listeners_operate_simultaneously` runs **both listeners for real**: no MCP stub at all — real uvicorn on the configured MCP port and the real control plane on 8766, simultaneously. The test probes the control plane over real HTTP (401) and the MCP port with a real TCP connection, then triggers graceful shutdown of the real MCP server instance (captured through a subclass shim at both uvicorn construction sites) and verifies rc 0, both ports unreachable afterwards, and zero surviving control threads.

A module-level autouse leak-guard fixture captures every `ControlPlaneListener` instance, force-stops survivors at teardown, and **fails the test** if any control-plane thread survives. This fixture exists because of real operational evidence gathered during development: early test-artifact failures stranded non-daemon control threads, which kept entire pytest processes alive as zombies holding port 8766 — exactly the failure mode the non-daemon-plus-bounded-join design is meant to make visible in production, and exactly why tests must never leak one.

## 7. Mid-run control-plane failure behavior (D6)

`test_midrun_control_death_does_not_terminate_gateway` injects a genuine crash: the control server's `serve()` coroutine is cancelled inside its own event loop after confirmed startup — the serving thread dies with an error, `should_exit` is never set, and the watcher observes exactly the unexpected-termination condition it exists for. The MCP listener is the only stub in this test, so patching `uvicorn.Server` affects nothing but the control plane.

Proven behavior:

- The control plane becomes unreachable (real probes).
- The MCP side continues: the main thread remains inside the MCP listener — asserted alive after the crash.
- The closed `control_plane_terminated` operational event is logged through the existing mechanism (captured and asserted).
- Subsequent shutdown is clean and complete: rc 0, no surviving threads.

U3 resolution (`miku status`): the cedar-mode output gains `"control_plane": "loopback_only"`. Deny-all and invalid-policy outputs are byte-preserved — both exact-equality tests pin the field's absence there. The field reports composition posture, never runtime liveness; no new configuration switch exists. Documented in `MILESTONE_4_7_DECISIONS.md` alongside the U2 resolution (10 s bounded joins).

## 8. Tests and quality gates

Environment: Windows 11, Python 3.14, privilege-enabled (symlink-capable) shell.

- **Full suite: 1,553 passed, 0 failed, 0 skipped** in 162 s — exact reconciliation against the 1,542 M4.6.3 baseline:
  - `tests/integration/test_control_plane_composition.py`: **+9** new lifecycle tests.
  - `tests/integration/test_cli.py`: **+1** (U3 absence-pinning test; the cedar test gained one assertion, count unchanged).
  - `tests/integrity/test_tripwire.py`: **+1** (`logging.py` added to the reviewed set — one additional parametrized file case).
  - `tests/security/test_production_composition.py`: count **unchanged** (15 before and after; `test_control_api_listener_remains_absent` was rewritten as `test_control_plane_composed_only_in_cedar_mode` — the absence invariant is formally retired by approved decision D1, and the successor pins what remains invariant: single construction site, deny-all branch cleanliness, no enablement switch).
- All 65 existing `tests/control` tests pass unchanged.
- `ruff format --check`: clean (163 files). `ruff check`: clean. `mypy --strict src/miku`: clean, 48 files. `uv lock --check`: consistent. `git diff --check`: clean.
- The lifecycle module passes repeatedly (run three times during development plus full-suite inclusion) with zero leaked processes afterwards.

## 9. Changed-file list (M4.7.1 only)

Production source:

- `src/miku/server_cli.py` — control-plane composition, `ControlPlaneListener` lifecycle, startup/shutdown ordering.
- `src/miku/logging.py` — two closed operational events.
- `src/miku/app.py` — one status field in cedar-mode output (U3).

Tests:

- `tests/integration/test_control_plane_composition.py` — new, 9 lifecycle tests.
- `tests/integration/test_cli.py` — U3 assertions and absence-pinning test.
- `tests/security/test_production_composition.py` — successor composition-invariant test.
- `tests/integrity/test_tripwire.py` — conscious re-baseline: `server_cli.py` re-hashed, `logging.py` added to the reviewed set, documented reasoning in the file header. `implementation.version` stays 2 — the composition wires existing hardened components and alters no fingerprinted tool contract, no executor behavior, and no security-domain semantics.

Documentation:

- `docs/MILESTONE_4_7_DECISIONS.md` — U2/U3 resolutions recorded.
- `docs/MILESTONE_4_7_1_REPORT.md` — this report.

No changes to: the control API, authentication, operator provisioning, `PermitService` semantics, Cedar authorization, the audit gate, dependencies, migrations, `implementation.version`, or the tool manifest.

## 10. Verdict evidence basis

Every required property has direct empirical evidence through the real production composition — real loopback listeners, real HTTP probes, real crash injection — with mocks limited to the MCP listener's blocking behavior in tests where its real infinite serving would outlive the test (and one test runs even that for real):

| Requirement | Evidence |
|---|---|
| Deny-all: no control listener | real probe unreachable, rc 0 |
| Cedar: exactly one control listener | real 401 over HTTP; single construction site pinned |
| Shared registry identity | `is` assertion after real startup |
| Shared boot identity | `is` assertion after real startup |
| Recovery before control; control before MCP | exact ordering probe |
| Both listeners simultaneous | both real, probed, graceful shutdown |
| Port occupied: fatal before MCP | squatter test, MCP never invoked |
| Startup timeout/thread death: fail closed | dead-thread test, rc 2 |
| Shutdown order, bounded join, no leaks | deterministic sync + enumeration assertions |
| No env/CLI bypass | no switch exists — source-pinned in composition and config |
| Mid-run death: gateway continues | genuine crash injection; termination logged; rc 0 |

## 11. Remaining risks and limitations

- The control plane is now live in production composition, but **no operator has been provisioned by default** and the cross-plane end-to-end approval lifecycle (HTTP grant → MCP redemption) is M4.7.2 scope, not yet proven.
- `POST /attempts/{id}/annotate` remains absent by design (M4.7.3 scope).
- The watcher detects and logs unexpected termination but does not restart the control plane — degraded operation is the documented D6 posture; operator intervention (process restart) is required to restore the approval surface. A restart-without-boot-reenactment mechanism was considered and rejected in planning as out of scope.
- Mid-run control-plane death means pending approvals cannot be decided until restart — fail-closed direction, never a security degradation of the gateway itself.
- Windows TIME_WAIT behavior on the fixed port was investigated empirically during this milestone: ordinary rebinding after close works even with lingering connection endpoints; the only observed port-poisoning came from genuinely leaked listeners, which the lifecycle design makes visible rather than silent.
- U1 remains open for M4.7.3 (annotation vocabulary/migration question), exactly as planned.

**COMPLETE** — production composition and lifecycle requirements are proven.
