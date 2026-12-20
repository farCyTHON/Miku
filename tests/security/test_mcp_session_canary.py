"""MCP SDK session-ID compatibility canary (Milestone 3.3).

``miku.gateway.server.sdk_transport_session_id`` reads SDK-private state
(``ctx.session._connection.session_id``) because MCP SDK 2.3.0 exposes no public
accessor. These tests pin that contract against the real installed SDK: the value
Miku puts into the trusted ``RequestContext`` must be exactly the
``Mcp-Session-Id`` the server issued. An SDK upgrade that changes the internal
contract makes these tests fail explicitly; at runtime the gateway fails closed.
"""

import asyncio
import json
import re
import tomllib
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx2

from miku.gateway.server import sdk_transport_session_id
from tests.conftest import GatewayCase, gateway_case

ROOT = Path(__file__).resolve().parents[2]
PROTOCOL_VERSION = "2025-11-25"


def _message(method: str, params: dict[str, Any], request_id: int | None) -> bytes:
    body: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        body["id"] = request_id
    return json.dumps(body, separators=(",", ":")).encode()


async def _post(
    client: httpx2.AsyncClient,
    case: GatewayCase,
    body: bytes,
    session_id: str | None = None,
) -> httpx2.Response:
    headers = {
        "Authorization": f"Bearer {case.token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if session_id is not None:
        headers["Mcp-Session-Id"] = session_id
        headers["Mcp-Protocol-Version"] = PROTOCOL_VERSION
    return await client.post(case.running.url, content=body, headers=headers)


def _session_flow(case: GatewayCase, *, tamper: bool = False) -> tuple[str, httpx2.Response]:
    async def runner() -> tuple[str, httpx2.Response]:
        async with httpx2.AsyncClient(timeout=5.0, trust_env=False) as client:
            initialize = _message(
                "initialize",
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "session-canary", "version": "0"},
                },
                1,
            )
            response = await _post(client, case, initialize)
            assert response.status_code == 200
            issued = response.headers.get("mcp-session-id")
            assert isinstance(issued, str) and issued
            response = await _post(
                client, case, _message("notifications/initialized", {}, None), issued
            )
            assert response.status_code in (200, 202)
            used = issued
            if tamper:
                used = issued[:-1] + ("0" if issued[-1] != "0" else "1")
            call = _message("tools/call", {"name": "list_files", "arguments": {"path": "."}}, 2)
            return issued, await _post(client, case, call, used)

    return asyncio.run(runner())


def test_extracted_session_id_is_the_server_issued_session_id(tmp_path):
    with gateway_case(tmp_path, permitting_policy=True) as case:
        issued, response = _session_flow(case)
        assert response.status_code == 200
        payload = response.json()
        assert payload["result"]["structuredContent"]["status"] == "ok", (
            "MCP SDK session-ID contract changed: sdk_transport_session_id no longer "
            "returns the server-issued session ID (re-verify before upgrading mcp)"
        )
        assert case.policy is not None
        # ToolExecutor authorizes, then reauthorizes before I/O: both carry the ID.
        assert len(case.policy.calls) == 2
        assert {request.context.session_id for request, _ in case.policy.calls} == {issued}
        # Server-generated, not client-chosen: an opaque identifier-safe value.
        assert re.fullmatch(r"[A-Za-z0-9_.:-]{16,128}", issued)


def test_fabricated_session_id_after_real_session_is_rejected_before_dispatch(tmp_path):
    with gateway_case(tmp_path, permitting_policy=True) as case:
        _issued, response = _session_flow(case, tamper=True)
        assert response.status_code == 404
        assert case.policy is not None
        assert case.policy.calls == []


def test_accessor_fails_closed_when_the_private_shape_is_absent():
    assert sdk_transport_session_id(SimpleNamespace(session=SimpleNamespace())) is None  # type: ignore[arg-type]
    no_id = SimpleNamespace(session=SimpleNamespace(_connection=SimpleNamespace()))
    assert sdk_transport_session_id(no_id) is None  # type: ignore[arg-type]
    wrong_type = SimpleNamespace(
        session=SimpleNamespace(_connection=SimpleNamespace(session_id=b"abc"))
    )
    assert sdk_transport_session_id(wrong_type) is None  # type: ignore[arg-type]


def test_mcp_sdk_version_is_explicitly_pinned():
    """The private accessor is verified only for this exact SDK release."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "mcp==2.3.0" in project["project"]["dependencies"]
    assert metadata.version("mcp") == "2.3.0"
