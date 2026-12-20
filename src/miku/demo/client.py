"""Run a fixed, non-autonomous MCP demonstration scenario."""

import argparse
import asyncio
import json
from pathlib import Path
from typing import Any

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from miku.config import ConfigurationError, load_settings

CLIENT_TIMEOUT_SECONDS = 10.0

# M4.4: an approval-needing write is retried identically, in the same session,
# for a bounded time while a separate operator decides. The client never uses
# the approval id as authority and never handles permits; repeating the exact
# original call is the only redemption path that exists (spec 10.4).
APPROVAL_RETRY_SECONDS = 8.0
APPROVAL_RETRY_INTERVAL_SECONDS = 0.25


def _emit(step: str, **fields: Any) -> None:
    record = {"step": step, **fields}
    print(json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


def _tool_payload(result: object) -> dict[str, Any]:
    structured = getattr(result, "structured_content", None)
    if structured is None:
        structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        return structured
    return {
        "status": "error",
        "error": {"code": "invalid_response"},
    }


async def run_demo(config_path: Path) -> int:
    """Execute the fixed scenario once and print structured JSON lines."""
    try:
        settings = load_settings(config_path)
        if settings.mcp_bearer_token is None:
            raise ConfigurationError("Configuration is unavailable or invalid")
    except ConfigurationError:
        _emit("configuration", ok=False, error={"code": "invalid_configuration"})
        return 2

    url = f"http://127.0.0.1:{settings.port}/mcp"
    timeout = httpx2.Timeout(CLIENT_TIMEOUT_SECONDS, connect=2.0)
    headers = {"Authorization": f"Bearer {settings.mcp_bearer_token.get_secret_value()}"}
    try:
        async with (
            httpx2.AsyncClient(headers=headers, timeout=timeout, trust_env=False) as http_client,
            streamable_http_client(url, http_client=http_client) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            tools = await session.list_tools()
            names = sorted(tool.name for tool in tools.tools)
            _emit("discover_tools", ok=True, tools=names)
            scenarios = [
                ("list_workspace_files", "list_files", {"path": "."}),
                ("read_permitted_file", "read_file", {"path": "README.md"}),
                (
                    "request_file_modification",
                    "write_file",
                    {"path": "demo-output.txt", "content": "deterministic demo output\n"},
                ),
                ("attempt_unauthorized_access", "read_file", {"path": "../outside.txt"}),
            ]
            for step, tool, arguments in scenarios:
                try:
                    result = await session.call_tool(tool, arguments)
                    payload = _tool_payload(result)
                    error = payload.get("error") if isinstance(payload, dict) else None
                    if (
                        payload.get("status") == "error"
                        and isinstance(error, dict)
                        and error.get("code") == "approval_required"
                    ):
                        # The fixed scenario surfaces the approval requirement
                        # truthfully, then repeats the IDENTICAL call — never a
                        # mutated one — until the operator decides or the bounded
                        # wait expires. The approval id is not execution
                        # authority and is never echoed back by the client.
                        _emit(step, ok=False, result=payload)
                        deadline = asyncio.get_running_loop().time() + APPROVAL_RETRY_SECONDS
                        while asyncio.get_running_loop().time() < deadline:
                            await asyncio.sleep(APPROVAL_RETRY_INTERVAL_SECONDS)
                            result = await session.call_tool(tool, arguments)
                            payload = _tool_payload(result)
                            retry_error = (
                                payload.get("error") if isinstance(payload, dict) else None
                            )
                            if not (
                                payload.get("status") == "error"
                                and isinstance(retry_error, dict)
                                and retry_error.get("code") == "approval_required"
                            ):
                                break
                    _emit(step, ok=payload.get("status") == "ok", result=payload)
                except MCPError:
                    _emit(step, ok=False, error={"code": "protocol_error"})
    except (OSError, httpx2.HTTPError, MCPError, ValueError, RuntimeError, ExceptionGroup):
        _emit("transport", ok=False, error={"code": "transport_error"})
        return 1
    return 0


def main() -> int:
    """Parse arguments and run the deterministic demonstration."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config", type=Path, required=True, help="Explicit TOML configuration file"
    )
    args = parser.parse_args()
    return asyncio.run(run_demo(args.config))
