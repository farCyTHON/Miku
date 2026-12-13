import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import httpx2
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from tests.conftest import GatewayCase, gateway_case


def run_client(
    case: GatewayCase,
    operation: Callable[[ClientSession], Awaitable[Any]],
    *,
    token: str | None = None,
) -> Any:
    """Run one real MCP client session against the running loopback gateway."""

    async def runner() -> Any:
        headers = {"Authorization": f"Bearer {token if token is not None else case.token}"}
        async with (
            httpx2.AsyncClient(headers=headers, timeout=5.0, trust_env=False) as http_client,
            streamable_http_client(case.running.url, http_client=http_client) as (
                read_stream,
                write_stream,
            ),
            ClientSession(read_stream, write_stream) as session,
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


def test_mcp_discovery_and_valid_requests_are_denied_without_side_effects(tmp_path):
    with gateway_case(tmp_path) as case:
        target = case.root / "blocked.txt"
        outside_before = (case.outside / "canary.txt").read_bytes()

        async def scenario(session: ClientSession) -> tuple[list[str], Any, Any]:
            tools = await session.list_tools()
            listing = await session.call_tool("list_files", {"path": "."})
            write = await session.call_tool(
                "write_file", {"path": "blocked.txt", "content": "must not be written"}
            )
            return sorted(tool.name for tool in tools.tools), listing, write

        names, listing, write = run_client(case, scenario)
        assert names == ["list_files", "read_file", "write_file"]
        assert listing.is_error is True
        assert structured(listing)["error"] == {"code": "policy_denied"}
        assert write.is_error is True
        assert structured(write)["error"] == {"code": "policy_denied"}
        assert not target.exists()
        assert (case.outside / "canary.txt").read_bytes() == outside_before


def test_injected_policy_success_path_uses_executor_and_trusted_context(tmp_path):
    with gateway_case(tmp_path, permitting_policy=True, seed_workspace=True) as case:
        assert case.policy is not None

        async def scenario(session: ClientSession) -> tuple[Any, Any, Any]:
            # M4.4: the first identical call carries no approval authority; the
            # gateway answers with the structured approval_required error. The
            # test operator approves through the real A2 path, then the client
            # repeats the exact same call — the only authority it ever holds.
            first = await session.call_tool(
                "write_file", {"path": "created.txt", "content": "created through MCP"}
            )
            error = structured(first)
            assert error["status"] == "error"
            assert error["error"]["code"] == "approval_required"
            approval_id = error["error"]["approval_id"]
            case.approve_write(approval_id)
            write = await session.call_tool(
                "write_file", {"path": "created.txt", "content": "created through MCP"}
            )
            read = await session.call_tool("read_file", {"path": "created.txt"})
            listing = await session.call_tool("list_files", {"path": "."})
            return write, read, listing

        write, read, listing = run_client(case, scenario)
        assert structured(write) == {
            "status": "ok",
            "tool": "write_file",
            "request_id": structured(write)["request_id"],
            "result": {"bytes_written": len(b"created through MCP")},
        }
        assert structured(read)["result"] == {"content": "created through MCP"}
        names = {entry["name"] for entry in structured(listing)["result"]["entries"]}
        assert {"README.md", "created.txt"}.issubset(names)
        assert (case.root / "created.txt").read_bytes() == b"created through MCP"

        contexts = [request.context for request, _resource in case.policy.calls]
        assert contexts
        assert {context.gateway_id for context in contexts} == {"test-gateway"}
        assert {context.agent_id for context in contexts} == {"test-agent"}
        assert {context.workspace_id for context in contexts} == {"test-workspace"}
        session_ids = {context.session_id for context in contexts}
        assert len(session_ids) == 1
        session_id = next(iter(session_ids))
        assert len(session_id) == 32
        assert session_id not in {"seed-session", "client-controlled"}


def test_extra_identity_arguments_and_missing_or_wrong_fields_are_rejected(tmp_path):
    with gateway_case(tmp_path, permitting_policy=True) as case:

        async def extra_identity(session: ClientSession) -> None:
            await session.call_tool(
                "read_file", {"path": "README.md", "agent_id": "client-controlled"}
            )

        with pytest.raises(MCPError) as extra_error:
            run_client(case, extra_identity)
        assert extra_error.value.code == -32602

        async def wrong_type(session: ClientSession) -> None:
            await session.call_tool("read_file", {"path": 1})

        with pytest.raises(MCPError) as type_error:
            run_client(case, wrong_type)
        assert type_error.value.code == -32602

        async def missing_content(session: ClientSession) -> None:
            await session.call_tool("write_file", {"path": "x.txt"})

        with pytest.raises(MCPError) as missing_error:
            run_client(case, missing_content)
        assert missing_error.value.code == -32602


def test_unauthorized_path_is_closed_and_does_not_touch_outside_files(tmp_path):
    with gateway_case(tmp_path, permitting_policy=True) as case:
        before = (case.outside / "canary.txt").read_bytes()

        async def scenario(session: ClientSession) -> Any:
            return await session.call_tool("read_file", {"path": "../outside/canary.txt"})

        result = run_client(case, scenario)
        assert result.is_error is True
        assert structured(result)["error"]["code"] == "invalid_path"
        assert "OUTSIDE_SECRET_CANARY" not in str(structured(result))
        assert (case.outside / "canary.txt").read_bytes() == before
