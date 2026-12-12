"""Shared Cedar test helpers: synthetic bundles and request builders only."""

from pathlib import Path
from uuid import uuid4

from miku.domain.models import RequestContext, Resource, ToolRequest, resource_for
from miku.policy.cedar import CedarPolicyBundle, CedarPolicyEngine, default_schema_text
from miku.workspace.paths import validate_path

FIXTURES = Path(__file__).parent / "fixtures" / "cedar"
TEST_POLICIES = (FIXTURES / "policies.cedar").read_text(encoding="utf-8")


def bundle(policies: str = TEST_POLICIES, schema: str | None = None) -> CedarPolicyBundle:
    return CedarPolicyBundle(
        schema_text=default_schema_text() if schema is None else schema,
        policies_text=policies,
    )


def engine(policies: str = TEST_POLICIES, schema: str | None = None) -> CedarPolicyEngine:
    return CedarPolicyEngine(bundle(policies, schema))


def context(workspace_id: str = "test-workspace", agent_id: str = "test-agent") -> RequestContext:
    return RequestContext(
        gateway_id="test-gateway",
        agent_id=agent_id,
        session_id="test-session",
        workspace_id=workspace_id,
    )


def request(
    tool: str, path: str, *, ctx: RequestContext | None = None, content: str = "x"
) -> ToolRequest:
    arguments = {"path": path}
    if tool == "write_file":
        arguments["content"] = content
    return ToolRequest.model_validate(
        {
            "request_id": uuid4(),
            "context": ctx if ctx is not None else context(),
            "call": {"tool": tool, "arguments": arguments},
        }
    )


def derived(tool: str, path: str, workspace_id: str = "test-workspace") -> Resource:
    """The resource ToolExecutor would derive for this request."""
    parts = validate_path(path, allow_root=tool == "list_files")
    return resource_for(tool, workspace_id, parts)  # type: ignore[arg-type]


def evaluate(cedar: CedarPolicyEngine, tool: str, path: str, *, ctx: RequestContext | None = None):
    valid_ctx = ctx if ctx is not None else context()
    return cedar.evaluate(
        request(tool, path, ctx=valid_ctx), derived(tool, path, valid_ctx.workspace_id)
    )
