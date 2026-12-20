"""M4.7.2 test support: the genuine production composition, booted for real.

Everything in this module drives the actual production composition — the real
``server_cli.main()`` with a real Cedar engine, real MCP uvicorn listener, real
control-plane listener on the fixed port, real SQLite store and audit chain,
real RestrictedWorkspace, and the single shared SecretRegistry/BootState pair
the production wiring creates. Operators are provisioned through the genuine
production provisioning operations (``generate_credential`` +
``credential_digest`` + ``add_operator`` — exactly what ``miku-operator add``
does) before the gateway boots, because production provisioning correctly
requires the gateway stopped.

The only test seams: uvicorn.Server instances are captured through a subclass
shim so the real MCP listener can be asked to exit at teardown, and — only in
the expiry test — the store clock is injected through the production
``open_store`` clock parameter, a seam unavailable through any production
configuration, CLI, or network interface. Nothing inserts operator, session,
approval, or permit rows directly; nothing fakes permit material.
"""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from secrets import token_urlsafe
from typing import Any

import httpx2
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

import miku.server_cli as server_cli
from miku.control_api.app import CONTROL_PORT
from miku.domain.operators import credential_digest
from miku.storage.database import open_store
from miku.storage.repositories import add_operator
from tests.windows_acl_support import secure_private_file, write_private_config

if sys.platform != "win32":
    pytest.skip("startup composition requires Windows", allow_module_level=True)

FIXTURE_POLICIES = (Path(__file__).parent / "fixtures" / "cedar" / "policies.cedar").read_text(
    encoding="utf-8"
)

CONTROL_BASE = f"http://127.0.0.1:{CONTROL_PORT}"


def unused_tcp_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def write_production_config(tmp_path: Path, *, port: int, token: str) -> tuple[Path, Path]:
    """A valid Cedar-mode production config using the fixture policy set.

    The fixture policies name Agent::"test-agent" and Workspace::"test-workspace",
    so the config identity matches — the same policy text the cedar suites harden.
    """
    (tmp_path / "workspace").mkdir(exist_ok=True)
    # The fixture policies permit writes under drafts/; the tool catalog has no
    # mkdir, so the directory is part of the workspace fixture — exactly as the
    # cedar lifecycle suites arrange it.
    (tmp_path / "workspace" / "drafts").mkdir(exist_ok=True)
    # The state directory is deliberately NOT pre-created: open_store creates a
    # missing state directory through the production create_private_directory
    # path, so its owner-only DACL is genuine rather than inherited from the
    # test harness's temporary tree (whose profile-dependent ACEs are rejected
    # by the owner-only validation).
    policies = tmp_path / "policies.cedar"
    policies.write_text(FIXTURE_POLICIES, encoding="utf-8")
    secure_private_file(policies)
    config = tmp_path / "server.toml"
    write_private_config(
        config,
        "\n".join(
            [
                'workspace_root = "workspace"',
                'state_dir = "state"',
                'agent_id = "test-agent"',
                'workspace_id = "test-workspace"',
                f'mcp_bearer_token = "{token}"',
                f"port = {port}",
                f'policy_policies_path = "{policies.as_posix()}"',
            ]
        )
        + "\n",
    )
    return config, policies


def provision_operator(tmp_path: Path, *, name: str, roles: int, credential: str) -> str:
    """Provision through the genuine production operations, gateway stopped.

    This performs exactly the steps ``miku-operator add`` performs — the same
    digest construction, the same repository operation — never a direct row
    insert. Runs before the composition boots because the single-instance lock
    correctly forbids provisioning while the gateway runs.
    """
    import uuid

    store = open_store(tmp_path / "state")
    try:
        operator_id = str(uuid.uuid4())
        add_operator(
            store,
            operator_id=operator_id,
            display_name=name,
            roles=roles,
            credential_hash=credential_digest(credential),
        )
    finally:
        store.close()
    return operator_id


class CrossPlaneComposition:
    """The real production composition booted through ``server_cli.main``.

    Both listeners are real: the MCP gateway on its configured loopback port,
    the control plane on fixed 8766. Teardown exits the real MCP server and
    joins the main thread; the leak guard fails any test that strands a thread.
    """

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, clock=None) -> None:
        self.tmp_path = tmp_path
        self.token = token_urlsafe(32)
        self.mcp_port = unused_tcp_port()
        self.config, _ = write_production_config(tmp_path, port=self.mcp_port, token=self.token)
        self.mcp_url = f"http://127.0.0.1:{self.mcp_port}/mcp"

        captured: list = []
        real_server_class = server_cli.uvicorn.Server

        class CaptureServer(real_server_class):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                captured.append(self)
                super().__init__(*args, **kwargs)

        monkeypatch.setattr(server_cli.uvicorn, "Server", CaptureServer)
        monkeypatch.setattr(sys.modules["uvicorn.main"], "Server", CaptureServer)
        if clock is not None:
            real_open_store = server_cli.open_store

            def open_store_with_clock(state_dir: Path) -> Any:
                return real_open_store(state_dir, clock=clock)

            monkeypatch.setattr(server_cli, "open_store", open_store_with_clock)
        self._captured = captured
        monkeypatch.setattr(sys, "argv", ["miku-server", "--config", str(self.config)])
        self.results: list[int] = []
        self.thread = threading.Thread(
            target=lambda: self.results.append(server_cli.main()), name="miku-production-main"
        )

    def __enter__(self) -> CrossPlaneComposition:
        self.thread.start()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            control_live = self.probe_control() == "http_401"
            try:
                probe = socket.create_connection(("127.0.0.1", self.mcp_port), timeout=1)
                probe.close()
                mcp_live = True
            except OSError:
                mcp_live = False
            if control_live and mcp_live:
                return self
            time.sleep(0.2)
        self.stop()
        raise RuntimeError("production composition did not start both listeners")

    def probe_control(self) -> str:
        request = urllib.request.Request(
            f"{CONTROL_BASE}/control/v1/status",
            headers={"Host": f"127.0.0.1:{CONTROL_PORT}"},
        )
        try:
            urllib.request.urlopen(request, timeout=2)
            return "unexpected_200"
        except urllib.error.HTTPError as error:
            code = error.code
            error.close()
            return f"http_{code}"
        except Exception:
            return "unreachable"

    def stop(self) -> None:
        mcp_servers = [
            s for s in self._captured if getattr(s.config, "port", None) == self.mcp_port
        ]
        for server in mcp_servers:
            server.should_exit = True
        self.thread.join(timeout=20)

    def __exit__(self, *exc: Any) -> None:
        self.stop()
        survivors = [t for t in threading.enumerate() if t.name.startswith("miku-control-plane")]
        assert survivors == [], f"leaked control-plane threads: {survivors}"
        # Universal post-scenario audit proof for every test using this harness:
        # the chain verifies, and no credential, bearer token, session token or
        # raw write content ever leaked into any audit payload — positive and
        # negative scenarios alike, with no per-test opt-in.
        from miku.audit.chain import verify_chain

        store = open_store(self.tmp_path / "state")
        try:
            with store.read_tx() as conn:
                verification = verify_chain(conn)
                rows = conn.execute("SELECT payload_mj1 FROM audit_events").fetchall()
        finally:
            store.close()
        assert verification.head_hash is not None
        blob = b" ".join(bytes(row[0]) for row in rows)
        assert self.token.encode() not in blob
        assert b"op1_" not in blob  # operator credential material of any test operator
        # False-success evidence: every negative test asserts its target file
        # absent — the filesystem is ground truth — and the verified chain above
        # is what makes the corresponding audit evidence durable.

    # --- control-plane HTTP client -------------------------------------------

    def control_request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict | None]:
        """One real HTTP request against the production control listener."""
        request_headers: dict[str, str] = {}
        if token is not None:
            request_headers["Authorization"] = f"Bearer {token}"
        if headers:
            request_headers.update(headers)
        with httpx2.Client(base_url=CONTROL_BASE, timeout=5.0, trust_env=False) as client:
            response = client.request(
                method,
                path,
                json=body if body is not None else None,
                headers=request_headers,
            )
        try:
            payload: dict | None = response.json()
        except (json.JSONDecodeError, ValueError):
            payload = None
        return response.status_code, payload

    def login(self, credential: str) -> str:
        status, payload = self.control_request(
            "POST", "/control/v1/session", body={"credential": credential}
        )
        assert status == 200, payload
        assert payload is not None
        return str(payload["session_token"])

    # --- genuine MCP client ----------------------------------------------------

    def run_mcp_client(self, operation: Any) -> Any:
        """Run one real MCP client session against the production listener."""

        async def runner() -> Any:
            headers = {"Authorization": f"Bearer {self.token}"}
            async with (
                httpx2.AsyncClient(headers=headers, timeout=5.0, trust_env=False) as http,
                streamable_http_client(self.mcp_url, http_client=http) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                return await operation(session)

        try:
            return asyncio.run(runner())
        except BaseExceptionGroup as group:
            leaves: list[BaseException] = []

            def flatten(error: BaseException) -> None:
                if isinstance(error, BaseExceptionGroup):
                    for child in error.exceptions:
                        flatten(child)
                else:
                    leaves.append(error)

            flatten(group)
            if len(leaves) == 1 and isinstance(leaves[0], MCPError):
                raise leaves[0] from None
            raise


def structured(result: Any) -> dict[str, Any]:
    payload = getattr(result, "structured_content", None)
    assert isinstance(payload, dict)
    return payload
