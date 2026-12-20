"""M4.7.1: production control-plane composition and listener lifecycle.

Real loopback listeners wherever practical: the control plane binds the real
fixed port 8766 and is probed over real HTTP. The MCP listener is stubbed only
where its blocking behavior would outlive the test; where both listeners must
operate simultaneously, both run for real.
"""

from __future__ import annotations

import contextlib
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from secrets import token_urlsafe

import pytest

if sys.platform != "win32":
    pytest.skip("startup composition requires Windows", allow_module_level=True)

import miku.server_cli as server_cli
from miku.control_api.app import CONTROL_PORT
from tests.windows_acl_support import secure_private_file, write_private_config

POLICIES = """permit (
  principal == Agent::"demo-agent",
  action == Action::"write_file",
  resource is File
) when { resource.workspaceId == context.workspaceId };
"""


def write_config(tmp_path: Path, policies=None, *, port: int = 8765) -> Path:
    lines = [
        'workspace_root = "workspace"',
        'state_dir = "state"',
        f'mcp_bearer_token = "{token_urlsafe(32)}"',
    ]
    if port != 8765:
        lines.append(f"port = {port}")
    if policies is not None:
        lines.append(f'policy_policies_path = "{policies.as_posix()}"')
    config = tmp_path / "server.toml"
    write_private_config(config, "\n".join(lines) + "\n")
    return config


def write_policies(tmp_path: Path) -> Path:
    policies = tmp_path / "policies.cedar"
    policies.write_text(POLICIES, encoding="utf-8")
    secure_private_file(policies)
    return policies


@pytest.fixture(autouse=True)
def no_control_plane_leaks(monkeypatch):
    """Module-level leak guard: capture every ControlPlaneListener instance and
    force-stop survivors after each test. A non-daemon control thread that
    outlives its test would keep the whole pytest process alive — this fixture
    makes the failure local and visible instead of poisoning later runs."""
    instances: list = []
    real_class = server_cli.ControlPlaneListener

    class CapturingListener(real_class):
        def __init__(self, *args, **kwargs):
            instances.append(self)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(server_cli, "ControlPlaneListener", CapturingListener)
    yield
    for instance in instances:
        with contextlib.suppress(Exception):
            instance.stop()
    survivors = [t for t in threading.enumerate() if t.name.startswith("miku-control-plane")]
    assert survivors == [], f"leaked control-plane threads: {survivors}"


def probe_control(*, timeout: float = 2.0) -> str:
    """Real HTTP against the production control listener; returns the outcome."""
    request = urllib.request.Request(
        f"http://127.0.0.1:{CONTROL_PORT}/control/v1/status",
        headers={"Host": f"127.0.0.1:{CONTROL_PORT}"},
    )
    try:
        urllib.request.urlopen(request, timeout=timeout)
        return "unexpected_200"
    except urllib.error.HTTPError as error:
        code = error.code
        error.close()  # HTTPError is a file-like response; never leak it
        return f"http_{code}"
    except Exception:
        return "unreachable"


def run_main_async(monkeypatch, config, *, mcp_stub=None):
    """Run server_cli.main in a thread; the MCP listener is stubbed by default
    to sleep briefly (long enough for probes) and return."""
    if mcp_stub is None:
        mcp_stub = lambda *a, **k: time.sleep(4.0)  # noqa: E731
    monkeypatch.setattr(server_cli.uvicorn, "run", mcp_stub)
    monkeypatch.setattr(sys, "argv", ["miku-server", "--config", str(config)])
    results: list[int] = []
    thread = threading.Thread(target=lambda: results.append(server_cli.main()))
    thread.start()
    return results, thread


def wait_for_control(desired: str, *, deadline: float = 8.0) -> str:
    end = time.monotonic() + deadline
    outcome = probe_control()
    while outcome != desired and time.monotonic() < end:
        time.sleep(0.2)
        outcome = probe_control()
    return outcome


# --- presence/absence per mode (D1) ---------------------------------------------


def test_deny_all_mode_binds_no_control_listener(tmp_path, monkeypatch):
    config = write_config(tmp_path)
    results, thread = run_main_async(monkeypatch, config)
    time.sleep(1.5)  # well past startup
    assert probe_control() == "unreachable"
    thread.join(timeout=15)
    assert results == [0]


def test_cedar_mode_binds_exactly_one_live_control_listener(tmp_path, monkeypatch):
    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    results, thread = run_main_async(monkeypatch, config)
    assert wait_for_control("http_401") == "http_401"
    thread.join(timeout=15)
    assert results == [0]
    # Shutdown removed the listener: nothing is bound afterwards.
    assert probe_control() == "unreachable"


# --- wiring identity invariants (D4) --------------------------------------------


def test_shared_registry_and_boot_identity(tmp_path, monkeypatch):
    """The control app and the gateway PermitService receive the IDENTICAL
    SecretRegistry object and the identical verified BootState (D4)."""
    control_args: list[tuple] = []
    service_args: list[tuple] = []
    real_create = server_cli.create_control_app
    real_service = server_cli.PermitService

    def capture_create(store, boot, registry, *args, **kwargs):
        control_args.append((store, boot, registry))
        return real_create(store, boot, registry, *args, **kwargs)

    def capture_service(store, *, registry, boot):
        # A subclass would be rejected by the fail-closed exact-type check in
        # DeferredPermitGate.initialize — capture through a factory instead.
        service_args.append((store, registry, boot))
        return real_service(store, registry=registry, boot=boot)

    monkeypatch.setattr(server_cli, "create_control_app", capture_create)
    monkeypatch.setattr(server_cli, "PermitService", capture_service)
    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    results, thread = run_main_async(monkeypatch, config)
    thread.join(timeout=15)
    assert results == [0]
    assert len(control_args) == 1
    assert len(service_args) == 1
    _store_c, boot_c, registry_c = control_args[0]
    _store_s, registry_s, boot_s = service_args[0]
    assert registry_c is registry_s  # one object, never two
    assert boot_c is boot_s  # the identical verified BootState


# --- startup ordering ------------------------------------------------------------


def test_recovery_then_control_bind_then_mcp_listener(tmp_path, monkeypatch):
    order: list[str] = []
    real_recovery = server_cli.recover_interrupted_boot
    real_start = server_cli.ControlPlaneListener.start

    def recovery_probe(*args, **kwargs):
        order.append("recovery")
        return real_recovery(*args, **kwargs)

    def control_start_probe(self):
        order.append("control_start")
        return real_start(self)

    def mcp_run(*args, **kwargs):
        order.append("mcp_listener")
        time.sleep(0.5)

    monkeypatch.setattr(server_cli, "recover_interrupted_boot", recovery_probe)
    monkeypatch.setattr(server_cli.ControlPlaneListener, "start", control_start_probe)
    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    results, thread = run_main_async(monkeypatch, config, mcp_stub=mcp_run)
    thread.join(timeout=15)
    assert results == [0]
    assert order == ["recovery", "control_start", "mcp_listener"], order


def test_bind_failure_is_fatal_before_mcp_listener(tmp_path, monkeypatch):
    """Port 8766 occupied by a squatting socket: startup refuses closed and the
    MCP listener never starts (D3)."""
    squatter = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    squatter.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    squatter.bind(("127.0.0.1", CONTROL_PORT))
    squatter.listen(1)
    try:
        mcp_started: list[bool] = []

        def mcp_run(*args, **kwargs):
            mcp_started.append(True)

        policies = write_policies(tmp_path)
        config = write_config(tmp_path, policies)
        results, thread = run_main_async(monkeypatch, config, mcp_stub=mcp_run)
        thread.join(timeout=20)
        assert results == [2]
        assert mcp_started == []
    finally:
        squatter.close()


def test_control_thread_death_during_startup_fails_closed(tmp_path, monkeypatch):
    """A control thread that dies without erroring is a startup failure (never
    reported successful merely because a thread exists)."""

    def dead_run(self):
        return None  # thread exits immediately without serving

    monkeypatch.setattr(server_cli.uvicorn.Server, "run", dead_run)
    mcp_started: list[bool] = []
    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    results, thread = run_main_async(
        monkeypatch, config, mcp_stub=lambda *a, **k: mcp_started.append(True)
    )
    thread.join(timeout=20)
    assert results == [2]
    assert mcp_started == []


# --- shutdown lifecycle ----------------------------------------------------------


def test_clean_shutdown_order_and_no_thread_leak(tmp_path, monkeypatch):
    order: list[str] = []
    real_stop = server_cli.ControlPlaneListener.stop

    def stop_probe(self):
        order.append("control_stop")
        return real_stop(self)

    mcp_release = threading.Event()

    def mcp_run(*args, **kwargs):
        mcp_release.wait(timeout=10)
        order.append("mcp_exits")

    monkeypatch.setattr(server_cli.ControlPlaneListener, "stop", stop_probe)
    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    threads_before = {t.name for t in threading.enumerate()}
    results, thread = run_main_async(monkeypatch, config, mcp_stub=mcp_run)
    assert wait_for_control("http_401") == "http_401"
    # Deterministic: the control plane is confirmed live, then the MCP listener
    # exits — control shutdown must follow, never precede, the MCP exit.
    mcp_release.set()
    thread.join(timeout=15)
    assert results == [0]
    assert order == ["mcp_exits", "control_stop"], order
    # No control-plane threads survive clean shutdown.
    survivors = {t.name for t in threading.enumerate() if t.name.startswith("miku-control-plane")}
    assert survivors == set(), survivors - threads_before


def test_both_listeners_operate_simultaneously(tmp_path, monkeypatch):
    """Real MCP listener AND real control listener on separate loopback ports.

    uvicorn.Server instances are captured through a subclass shim so the real
    MCP listener — which uvicorn.run constructs internally — can be asked to
    exit gracefully after the probes. Every byte of serving is real.
    """
    policies = write_policies(tmp_path)
    mcp_port = 8871
    config = write_config(tmp_path, policies, port=mcp_port)

    captured: list = []
    real_server_class = server_cli.uvicorn.Server

    class CaptureServer(real_server_class):
        def __init__(self, *args, **kwargs):
            captured.append(self)
            super().__init__(*args, **kwargs)

    # uvicorn.run resolves Server through its own module globals, and the
    # control listener resolves it through the package attribute — patch both
    # so every real server instance is captured.
    monkeypatch.setattr(server_cli.uvicorn, "Server", CaptureServer)
    monkeypatch.setattr(sys.modules["uvicorn.main"], "Server", CaptureServer)
    monkeypatch.setattr(sys, "argv", ["miku-server", "--config", str(config)])
    results: list[int] = []
    thread = threading.Thread(target=lambda: results.append(server_cli.main()))
    thread.start()
    try:
        # Control plane answers with closed 401 on its fixed port.
        assert wait_for_control("http_401") == "http_401"
        # The MCP listener accepts TCP connections on its own port — really serving.
        deadline = time.monotonic() + 8
        while True:
            try:
                probe = socket.create_connection(("127.0.0.1", mcp_port), timeout=2)
                probe.close()
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        assert thread.is_alive()  # both serving simultaneously
    finally:
        # Graceful shutdown of the REAL MCP server instance, then clean exit.
        mcp_servers = [s for s in captured if getattr(s.config, "port", None) == mcp_port]
        assert len(mcp_servers) == 1
        mcp_servers[0].should_exit = True
        thread.join(timeout=20)
    assert results == [0]
    # Full shutdown removed both listeners.
    assert probe_control() == "unreachable"
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", mcp_port), timeout=1)
    survivors = [t for t in threading.enumerate() if t.name.startswith("miku-control-plane")]
    assert survivors == []


# --- mid-run failure (D6) --------------------------------------------------------


def test_midrun_control_death_does_not_terminate_gateway(tmp_path, monkeypatch):
    """D6: an unexpected control-server crash is logged through the operational
    mechanism; the MCP gateway keeps running and shuts down cleanly afterwards.

    Crash injection is genuine: the control server's serve() coroutine is
    cancelled inside its own event loop after startup — the serving thread dies
    with an error, should_exit is never set, and the watcher observes exactly
    the unexpected-termination condition it exists for. The MCP listener is the
    only stub (it never uses uvicorn in this test), so patching uvicorn.Server
    affects nothing but the control plane.
    """
    import asyncio

    crash_armed = threading.Event()
    real_serve = server_cli.uvicorn.Server.serve

    async def serve_with_crash_injection(self, sockets=None):
        task = asyncio.ensure_future(real_serve(self))
        while not task.done():
            await asyncio.sleep(0.05)
            if crash_armed.is_set() and not task.done():
                task.cancel()
        await task  # propagate the cancellation/result — thread dies here

    monkeypatch.setattr(server_cli.uvicorn.Server, "serve", serve_with_crash_injection)

    logged: list[str] = []
    real_log_event = server_cli.log_event

    def capture_log(event, **kwargs):
        logged.append(str(event))
        return real_log_event(event, **kwargs)

    monkeypatch.setattr(server_cli, "log_event", capture_log)

    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    mcp_running = threading.Event()
    mcp_release = threading.Event()

    def mcp_run(*args, **kwargs):
        mcp_running.set()
        mcp_release.wait(timeout=15)

    results, thread = run_main_async(monkeypatch, config, mcp_stub=mcp_run)
    assert wait_for_control("http_401") == "http_401"
    assert mcp_running.wait(timeout=5)

    # Crash the control plane mid-run.
    crash_armed.set()
    deadline = time.monotonic() + 8
    while probe_control() != "unreachable" and time.monotonic() < deadline:
        time.sleep(0.2)
    assert probe_control() == "unreachable"

    # The MCP side never noticed: still inside the listener, main has not returned.
    time.sleep(0.5)
    assert thread.is_alive()
    # The unexpected termination was recorded through the operational mechanism.
    assert any("control_plane_terminated" in entry for entry in logged), logged

    # Gateway shutdown afterwards is clean and complete.
    mcp_release.set()
    thread.join(timeout=20)
    assert results == [0]
    survivors = [t for t in threading.enumerate() if t.name.startswith("miku-control-plane")]
    assert survivors == []
