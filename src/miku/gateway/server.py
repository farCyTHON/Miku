"""Authenticated loopback MCP transport bound to Miku's sole execution boundary."""

import hmac
from collections.abc import Mapping
from functools import partial
from typing import Any
from uuid import uuid4

import anyio
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS, CallToolResult
from pydantic import AnyHttpUrl, SecretStr, TypeAdapter, ValidationError
from starlette.applications import Starlette

from miku.authorization.service import ApprovalRequiredError, ToolExecutor
from miku.config import ConfigurationError, Settings, is_bearer_token_syntax
from miku.domain.models import Identifier, RequestContext, ToolRequest
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import FileContent, FileListing, WriteReceipt

MIKU_SCOPE = "miku.tools"
SERVER_NAME = "miku-gateway"
SERVER_VERSION = "0.1.0"
MAX_SESSIONS = 16
SESSION_IDLE_TIMEOUT_SECONDS = 300.0
RESPONSE_GRACE_SECONDS = 0.25

_IDENTIFIER = TypeAdapter(Identifier)
_TOOL_ARGUMENTS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "list_files": (frozenset(), frozenset({"path"})),
    "read_file": (frozenset({"path"}), frozenset({"path"})),
    "write_file": (frozenset({"path", "content"}), frozenset({"path", "content"})),
}


class LocalBearerTokenVerifier:
    """Verify one configured high-entropy token without accepting caller identity claims."""

    def __init__(self, expected_token: SecretStr, *, agent_id: Identifier, resource: str) -> None:
        expected = expected_token.get_secret_value()
        if not is_bearer_token_syntax(expected):
            raise ConfigurationError("Configuration is unavailable or invalid")
        self._expected_token = expected.encode("ascii")
        self._agent_id = agent_id
        self._resource = resource

    async def verify_token(self, token: str) -> AccessToken | None:
        """Return server-controlled principal data only for an exact token match.

        Security-sensitive (M3.3). A candidate outside the bearer-token grammar
        (non-ASCII, whitespace, other characters, wrong length, or not a string)
        is rejected before comparison, so the SDK answers HTTP 401 instead of
        ``hmac.compare_digest`` raising ``TypeError`` (HTTP 500). Well-formed
        candidates are compared as ASCII bytes in constant time. The token is
        never logged or echoed.
        """
        if not is_bearer_token_syntax(token):
            return None
        if not hmac.compare_digest(token.encode("ascii"), self._expected_token):
            return None
        return AccessToken(
            token=token,
            client_id=self._agent_id,
            scopes=[MIKU_SCOPE],
            resource=self._resource,
            subject=self._agent_id,
            claims={"iss": "miku-local"},
        )


async def strict_tool_call_parameters(ctx: Any, call_next: Any) -> Any:
    """Reject malformed or extended raw ``tools/call`` input before SDK coercion.

    The SDK's generated argument models ignore unknown fields. Miku instead accepts
    only the exact narrow argument object for each tool. Protocol ``_meta`` is not
    tool input and is passed through; interactive-task extension fields are not
    part of this gateway and are rejected.
    """
    if ctx.method != "tools/call":
        return await call_next(ctx)
    params = ctx.params
    if not isinstance(params, Mapping) or not all(isinstance(key, str) for key in params):
        raise MCPError(INVALID_PARAMS, "Invalid tool call parameters")
    unknown_top_level = set(params) - {"name", "arguments", "_meta"}
    if unknown_top_level or not isinstance(params.get("name"), str):
        raise MCPError(INVALID_PARAMS, "Invalid tool call parameters")
    tool = params["name"]
    if tool not in _TOOL_ARGUMENTS:
        raise MCPError(INVALID_PARAMS, "Unknown tool")
    arguments = params.get("arguments", {})
    if not isinstance(arguments, Mapping) or not all(isinstance(key, str) for key in arguments):
        raise MCPError(INVALID_PARAMS, "Invalid tool arguments")
    required, allowed = _TOOL_ARGUMENTS[tool]
    keys = frozenset(arguments)
    if not keys.issubset(allowed) or not required.issubset(keys):
        raise MCPError(INVALID_PARAMS, "Invalid tool arguments")
    if "path" in arguments and not isinstance(arguments["path"], str):
        raise MCPError(INVALID_PARAMS, "Invalid tool arguments")
    if "content" in arguments and not isinstance(arguments["content"], str):
        raise MCPError(INVALID_PARAMS, "Invalid tool arguments")
    return await call_next(ctx)


def sdk_transport_session_id(ctx: Context[Any]) -> str | None:
    """Return the server-generated Streamable HTTP session ID for ``ctx``, or None.

    Security-sensitive; this is the ONLY place Miku reads SDK-private state.
    MCP Python SDK 2.3.0's public ``Context`` does not expose the transport
    session ID. ``ctx.session`` (``ServerSession``) holds the SDK ``Connection``
    in ``_connection``; its ``session_id`` is generated by
    ``StreamableHTTPSessionManager`` and ownership-checked against the
    authenticated principal before dispatch, so it is never client-chosen.

    The contract is pinned by ``mcp==2.3.0`` and verified end-to-end by
    ``tests/compatibility/test_mcp_session_canary.py``, which compares this value
    with the ``Mcp-Session-Id`` the server issued. If an SDK upgrade moves or
    renames the attribute, this returns None, every tool call fails closed
    (``policy_error``), and the canary fails explicitly.
    """
    connection = getattr(ctx.session, "_connection", None)
    value = getattr(connection, "session_id", None)
    return value if isinstance(value, str) else None


class GatewayDispatcher:
    """Translate authenticated MCP calls into typed executor requests.

    Identity and session data are read only from server-controlled authentication
    and SDK session state. Tool arguments never contribute identity, workspace,
    gateway, session, request ID, or policy context.
    """

    def __init__(self, executor: ToolExecutor, settings: Settings) -> None:
        self._executor = executor
        self._settings = settings

    def trusted_context(self, session_id: object) -> RequestContext:
        """Build trusted context after validating SDK-owned session state."""
        token = get_access_token()
        if (
            token is None
            or token.client_id != self._settings.agent_id
            or token.subject != self._settings.agent_id
            or MIKU_SCOPE not in token.scopes
            or not isinstance(session_id, str)
        ):
            raise WorkspaceError("policy_error")
        try:
            agent_id = _IDENTIFIER.validate_python(token.client_id)
            valid_session_id = _IDENTIFIER.validate_python(session_id)
        except ValidationError:
            raise WorkspaceError("policy_error") from None
        return RequestContext(
            gateway_id=self._settings.gateway_id,
            agent_id=agent_id,
            session_id=valid_session_id,
            workspace_id=self._settings.workspace_id,
        )

    @staticmethod
    def _success(tool: str, request_id: object, result: object) -> CallToolResult:
        if isinstance(result, FileListing):
            data: dict[str, Any] = {
                "entries": [{"name": entry.name, "kind": entry.kind} for entry in result.entries]
            }
        elif isinstance(result, FileContent):
            data = {"content": result.content}
        elif isinstance(result, WriteReceipt):
            data = {"bytes_written": result.bytes_written}
        else:
            return GatewayDispatcher._failure(tool, request_id, "filesystem_unavailable")
        return CallToolResult(
            content=[],
            structured_content={
                "status": "ok",
                "tool": tool,
                "request_id": str(request_id),
                "result": data,
            },
            is_error=False,
        )

    @staticmethod
    def _failure(
        tool: str, request_id: object, code: str, *, approval_id: str | None = None
    ) -> CallToolResult:
        error: dict[str, Any] = {"code": code}
        if approval_id is not None:
            # The approval UUID is not a secret and grants no authority (spec 13.2).
            error["approval_id"] = approval_id
        return CallToolResult(
            content=[],
            structured_content={
                "status": "error",
                "tool": tool,
                "request_id": str(request_id),
                "error": error,
            },
            is_error=True,
        )

    async def execute(
        self, tool: str, ctx: Context[Any], arguments: dict[str, Any]
    ) -> CallToolResult:
        """Build, authorize, and execute one typed request through ``ToolExecutor``.

        Write timeout semantics (spec 13.5): the worker is never abandoned for
        ``write_file`` once it may hold a reservation, because reporting a
        timeout while the operation can still commit would misreport the
        outcome. A dispatcher-level timeout on a write is therefore always
        ``execution_outcome_unknown``, never ``execution_timeout``.
        """
        request_id = uuid4()
        is_write = tool == "write_file"
        try:
            context = self.trusted_context(sdk_transport_session_id(ctx))
            request = ToolRequest.model_validate(
                {
                    "request_id": request_id,
                    "context": context,
                    "call": {"tool": tool, "arguments": arguments},
                }
            )
            timeout = float(self._settings.mcp_execution_timeout_seconds)
            with anyio.move_on_after(timeout + RESPONSE_GRACE_SECONDS) as scope:
                result = await anyio.to_thread.run_sync(
                    partial(
                        self._executor.execute,
                        request,
                        max_execution_seconds=timeout,
                    ),
                    abandon_on_cancel=not is_write,
                )
            if scope.cancelled_caught:
                if is_write:
                    return self._failure(tool, request_id, "execution_outcome_unknown")
                return self._failure(tool, request_id, "execution_timeout")
            return self._success(tool, request_id, result)
        except ApprovalRequiredError as error:
            return self._failure(tool, request_id, error.code, approval_id=error.approval_id)
        except WorkspaceError as error:
            return self._failure(tool, request_id, error.code)
        except (ValidationError, ValueError, TypeError):
            return self._failure(tool, request_id, "invalid_request")
        except Exception:
            # Never forward native messages, paths, payloads, or exception text.
            return self._failure(tool, request_id, "filesystem_unavailable")


def _require_token(settings: Settings) -> SecretStr:
    token = settings.mcp_bearer_token
    if token is None:
        raise ConfigurationError("Configuration is unavailable or invalid")
    return token


def create_mcp_server(executor: ToolExecutor, settings: Settings) -> MCPServer:
    """Create the narrow MCP surface; every tool body enters the same executor."""
    token = _require_token(settings)
    resource = f"http://127.0.0.1:{settings.port}/mcp"
    verifier = LocalBearerTokenVerifier(token, agent_id=settings.agent_id, resource=resource)
    auth = AuthSettings(
        issuer_url=AnyHttpUrl(f"http://127.0.0.1:{settings.port}"),
        resource_server_url=AnyHttpUrl(resource),
        required_scopes=[MIKU_SCOPE],
        validate_token_resource=True,
    )
    server = MCPServer(
        name=SERVER_NAME,
        version=SERVER_VERSION,
        token_verifier=verifier,
        auth=auth,
        middleware=[strict_tool_call_parameters],
        subscriptions=False,
        # Keep SDK transport diagnostics terse; Miku emits its own sanitized events.
        log_level="ERROR",
    )
    dispatcher = GatewayDispatcher(executor, settings)

    @server.tool(
        name="list_files",
        description="List entries in a workspace directory after policy authorization.",
        structured_output=False,
    )
    async def list_files(ctx: Context, path: str = ".") -> CallToolResult:
        return await dispatcher.execute("list_files", ctx, {"path": path})

    @server.tool(
        name="read_file",
        description="Read a UTF-8 workspace file after policy authorization.",
        structured_output=False,
    )
    async def read_file(ctx: Context, path: str) -> CallToolResult:
        return await dispatcher.execute("read_file", ctx, {"path": path})

    @server.tool(
        name="write_file",
        description="Write exact UTF-8 content in the workspace after policy authorization.",
        structured_output=False,
    )
    async def write_file(ctx: Context, path: str, content: str) -> CallToolResult:
        return await dispatcher.execute("write_file", ctx, {"path": path, "content": content})

    return server


def create_starlette_app(server: MCPServer, settings: Settings) -> Starlette:
    """Build the loopback Streamable HTTP application with explicit SDK protections."""
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[f"127.0.0.1:{settings.port}"],
        allowed_origins=[f"http://127.0.0.1:{settings.port}"],
    )
    return server.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=False,
        max_request_body_size=settings.mcp_max_request_bytes,
        session_idle_timeout=SESSION_IDLE_TIMEOUT_SECONDS,
        max_sessions=MAX_SESSIONS,
        transport_security=transport_security,
        host="127.0.0.1",
    )
