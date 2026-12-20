from uuid import UUID

import pytest

from miku.domain.models import DirectoryResource, FileResource, ToolRequest, WorkspaceResource
from miku.policy.deny import DenyAllPolicyEngine
from miku.policy.interface import PolicyEngine


@pytest.mark.parametrize(
    "call",
    [
        {"tool": "list_files", "arguments": {}},
        {"tool": "read_file", "arguments": {"path": "notes.txt"}},
        {"tool": "read_file", "arguments": {"path": "../../outside.txt"}},
        {
            "tool": "write_file",
            "arguments": {"path": "notes.txt", "content": "SECRET_CANARY"},
        },
    ],
)
@pytest.mark.parametrize("resource_kind", ["file", "workspace", "directory"])
def test_runtime_engine_denies_every_operation_without_io(
    request_context, call, resource_kind, monkeypatch
):
    request = ToolRequest.model_validate(
        {
            "request_id": UUID("00000000-0000-4000-8000-000000000001"),
            "context": request_context,
            "call": call,
        }
    )
    resource = {
        "file": FileResource(workspace_id="test-workspace", path="notes.txt"),
        "workspace": WorkspaceResource(workspace_id="test-workspace"),
        "directory": DirectoryResource(workspace_id="test-workspace", path="nested"),
    }[resource_kind]

    def forbidden_io(*args, **kwargs):
        pytest.fail("The deny placeholder must not perform filesystem I/O")

    monkeypatch.setattr("builtins.open", forbidden_io)
    monkeypatch.setattr("pathlib.Path.open", forbidden_io)
    engine: PolicyEngine = DenyAllPolicyEngine()
    decision = engine.evaluate(request, resource)
    assert decision.effect == "deny"
    assert decision.reason == "policy_unavailable"
    assert decision.policy_revision is None


def test_placeholder_cannot_authorize_a_different_workspace(tool_request):
    decision = DenyAllPolicyEngine().evaluate(
        tool_request, FileResource(workspace_id="other-workspace", path="notes.txt")
    )
    assert decision.effect == "deny"
