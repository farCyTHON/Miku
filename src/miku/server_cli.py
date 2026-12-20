"""Run the authenticated loopback MCP gateway."""

import argparse
import asyncio
import logging
import threading
import time
from pathlib import Path

import uvicorn

from miku.authorization.deferred import DeferredPermitGate
from miku.authorization.permits import PermitService, SecretRegistry
from miku.authorization.recovery import recover_interrupted_boot
from miku.authorization.service import ToolExecutor
from miku.config import ConfigurationError, load_private_settings
from miku.control_api.app import (
    CONTROL_PORT,
    LOOPBACK,
    control_asgi_app,
    create_control_app,
    validate_loopback_binding,
)
from miku.gateway.server import create_mcp_server, create_starlette_app
from miku.integrity.boot import verify_startup_integrity
from miku.logging import LogEvent, configure_logging, log_event
from miku.policy.bundle_files import PolicyFileError, read_validated_policy_files
from miku.policy.cedar import (
    CedarPolicyBundle,
    CedarPolicyEngine,
    PolicyLoadError,
    default_schema_text,
)
from miku.policy.deny import DENY_ALL_POLICY_REVISION
from miku.storage.database import open_store
from miku.storage.errors import StoreError
from miku.storage.repositories import close_boot
from miku.workspace.errors import WorkspaceError
from miku.workspace.sandbox import RestrictedWorkspace

CONTROL_STARTUP_TIMEOUT_SECONDS: float = 10.0
"""Bounded deadline for the control listener to confirm it is serving (D2/D3)."""

CONTROL_JOIN_TIMEOUT_SECONDS: float = 10.0
"""Bounded shutdown join (U2 resolution): long enough for in-flight requests,
short enough that a wedged thread cannot hang process exit indefinitely."""


class ControlPlaneListener:
    """The operator control listener lifecycle: managed thread, no daemon (D2).

    Startup is confirmed only by ``server.started`` becoming true — never by
    thread creation. A bind failure inside the thread is captured and re-raised
    in the controlling thread, so a squatted port is fatal to startup before
    the MCP listener exists (D3). Mid-run termination is observed by a watcher
    thread and logged through the existing operational mechanism; the gateway
    itself is never shut down because the operator plane died (D6).
    """

    def __init__(self, asgi_app: object, *, port: int) -> None:
        config = uvicorn.Config(
            asgi_app,  # type: ignore[arg-type]
            host=validate_loopback_binding(LOOPBACK),
            port=port,
            log_level="warning",
            access_log=False,
        )
        self._server = uvicorn.Server(config)
        self._error: BaseException | None = None
        self._thread = threading.Thread(target=self._run, name="miku-control-plane", daemon=False)
        self._watcher: threading.Thread | None = None

    def _run(self) -> None:
        try:
            self._server.run()
        except BaseException as error:  # bind failure surfaces here
            self._error = error

    def _watch(self) -> None:
        """Join the serving thread; an exit nobody requested is operational evidence."""
        self._thread.join()
        if not self._server.should_exit:
            log_event(LogEvent.CONTROL_PLANE_TERMINATED, level=logging.ERROR)

    @property
    def thread(self) -> threading.Thread:
        return self._thread

    def start(self) -> None:
        """Start the listener and block until it is confirmed serving — or fail closed.

        Raises TimeoutError (an OSError) on deadline expiry and re-raises the
        captured thread exception on bind failure; both refuse startup through
        the closed startup exception handling in ``main``.
        """
        self._thread.start()
        deadline = time.monotonic() + CONTROL_STARTUP_TIMEOUT_SECONDS
        try:
            while not self._server.started:
                if self._error is not None or not self._thread.is_alive():
                    if self._error is not None:
                        raise OSError("control listener failed to start") from self._error
                    raise OSError("control listener thread terminated during startup")
                if time.monotonic() >= deadline:
                    raise TimeoutError("control listener startup timed out")
                time.sleep(0.02)
        except BaseException:
            # A failed start must not strand the non-daemon thread: ask the
            # server to exit and wait briefly before propagating the refusal.
            self._server.should_exit = True
            self._thread.join(timeout=CONTROL_JOIN_TIMEOUT_SECONDS)
            raise
        self._watcher = threading.Thread(
            target=self._watch, name="miku-control-plane-watcher", daemon=False
        )
        self._watcher.start()

    def stop(self) -> bool:
        """Request shutdown and join bounded; True when the thread is gone.

        A thread that fails to terminate is operational evidence, never a
        silent condition: it is logged, never hidden. The watcher exits right
        after the serving thread, so it is joined with the same bound.
        """
        self._server.should_exit = True
        self._thread.join(timeout=CONTROL_JOIN_TIMEOUT_SECONDS)
        leaked = self._thread.is_alive()
        if leaked:
            log_event(LogEvent.CONTROL_PLANE_SHUTDOWN_INCOMPLETE, level=logging.ERROR)
        if self._watcher is not None:
            self._watcher.join(timeout=CONTROL_JOIN_TIMEOUT_SECONDS)
        return not leaked


def main() -> int:
    """Start the local gateway or exit without partial initialization.

    Startup order (docs/MILESTONE_4_6_DECISIONS.md Part 3). When no policy bundle
    is configured the composition is byte-equivalent to the pre-M4.6 deny-all
    startup: DenyAllPolicyEngine, no permit gate, the sentinel boot revision.
    When a bundle is configured, Cedar is composed only together with the full
    durable-audit PermitGate — there is no Cedar-only intermediate state, and
    every failure refuses startup before any listener exists.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config", type=Path, required=True, help="Explicit TOML configuration file"
    )
    args = parser.parse_args()
    configure_logging()
    try:
        # AUD-06: the file holds the MCP bearer token, so it is refused unless
        # only its owner can access it — validated before anything is parsed.
        settings = load_private_settings(args.config)
        if settings.mcp_bearer_token is None:
            raise ConfigurationError("Configuration is unavailable or invalid")
    except ConfigurationError as error:
        log_event(LogEvent.CONFIGURATION_REJECTED, reason_code=error.code, level=logging.ERROR)
        return 2
    configure_logging(settings.log_level)
    store = None
    try:
        # Policy inputs are validated and read exactly once, before anything
        # else initializes: the validated canonical text, never the path again
        # (U2 resolution). Absent configuration is the deny-all branch.
        bundle: CedarPolicyBundle | None = None
        policies_path = settings.policy_policies_path
        if policies_path is not None:
            validated = read_validated_policy_files(
                policies_path,
                settings.policy_schema_path,
            )
            schema_text = (
                validated.schema_text
                if validated.schema_text is not None
                else default_schema_text()
            )
            bundle = CedarPolicyBundle(
                schema_text=schema_text, policies_text=validated.policies_text
            )
        # Configuration-controlled provisioning only. Client paths never reach this operation.
        settings.workspace_root.mkdir(parents=True, exist_ok=True)
        # open_store takes the single-instance lock, performs quick_check and
        # migrations, and verifies the audit chain before any write transaction.
        store = open_store(settings.state_dir)
        # Engine construction is pure validation: schema parse, binding probes,
        # strict validation, case normalization, SBOM-verified engine versions.
        # Any PolicyLoadError refuses startup before any integrity registration.
        engine: CedarPolicyEngine | None = None
        policy_revision = DENY_ALL_POLICY_REVISION
        if bundle is not None:
            constructed = CedarPolicyEngine(bundle, workspace_ids={settings.workspace_id})
            policy_revision = constructed.revision
            engine = constructed
        with RestrictedWorkspace(settings.workspace_root, settings.workspace_id) as workspace:
            if engine is not None:
                registry = SecretRegistry()
                deferred = DeferredPermitGate()
                executor = ToolExecutor(workspace, policy_engine=engine, permits=deferred)
            else:
                registry = None
                deferred = None
                executor = ToolExecutor(workspace)
            # The one and only serving server instance — fingerprinted below.
            server = create_mcp_server(executor, settings)
            boot = asyncio.run(
                verify_startup_integrity(
                    store, workspace, server, settings, policy_revision=policy_revision
                )
            )
            if deferred is not None:
                # The composition completes only now: the real PermitService is
                # bound to the verified BootState, and the deferred gate is
                # initialized exactly once — still before any listener exists.
                assert registry is not None
                service = PermitService(store, registry=registry, boot=boot)
                deferred.initialize(service)
            # Recovery is after the store, workspace-instance and fingerprint
            # checks, and before uvicorn can accept any listener connection.
            recover_interrupted_boot(store, workspace, boot, registry=registry)
            control: ControlPlaneListener | None = None
            if deferred is not None:
                # M4.7.1 (D1): the control plane exists exactly when approvals
                # can exist — Cedar+gate mode only, never in deny-all. The ONE
                # shared SecretRegistry and the identical verified BootState
                # are the correctness-critical wiring invariants (D4): approval
                # secrets written through the control plane must be the secrets
                # the gateway redemption path reads.
                assert registry is not None
                control_app = create_control_app(store, boot, registry)
                control = ControlPlaneListener(control_asgi_app(control_app), port=CONTROL_PORT)
                # Bind failure or startup timeout raises here — before the MCP
                # listener exists — and startup refuses closed (D3).
                control.start()
            try:
                app = create_starlette_app(server, settings)
                log_event(LogEvent.APPLICATION_STARTED)
                uvicorn.run(
                    app,
                    host=settings.host,
                    port=settings.port,
                    log_level="warning",
                    access_log=False,
                )
            finally:
                # Shutdown ordering: MCP first (uvicorn.run returned or startup
                # between bind and serve failed), then the control server is
                # asked to exit and joined bounded (D2). A successfully started
                # listener can never be stranded by a later startup failure.
                if control is not None:
                    control.stop()
            close_boot(store, boot_id=boot.boot_id)
    except (
        OSError,
        WorkspaceError,
        ConfigurationError,
        ValueError,
        StoreError,
        PolicyLoadError,
        PolicyFileError,
    ):
        log_event(LogEvent.CONFIGURATION_REJECTED, level=logging.ERROR)
        return 2
    finally:
        if store is not None:
            store.close()
    return 0
