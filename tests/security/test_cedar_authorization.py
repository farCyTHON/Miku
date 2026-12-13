"""Cedar through the real ToolExecutor and MCP gateway: decisions and zero side effects.

These compositions inject CedarPolicyEngine explicitly; production never does.
Windows-only because they use the real handle-based workspace backend.
"""

import asyncio
import os
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from miku.authorization.service import ToolExecutor
from miku.domain.models import DirectoryResource, FileResource, WorkspaceResource
from miku.policy.cedar import CedarPolicyEngine
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import FileContent, FileListing, WriteReceipt
from tests.cedar_support import engine, request
from tests.conftest import gateway_case


def snapshot(root: Path) -> dict[str, bytes | None]:
    """Every entry (including hidden staging names) and file content under root."""
    state: dict[str, bytes | None] = {}
    for directory, names, files in os.walk(root):
        for name in names:
            state[os.path.relpath(os.path.join(directory, name), root)] = None
        for name in files:
            path = os.path.join(directory, name)
            with open(path, "rb") as source:
                state[os.path.relpath(path, root)] = source.read()
    return state


def seed(root: Path) -> None:
    for directory in ["public/nested", "private", "drafts", "publicity"]:
        (root / directory).mkdir(parents=True, exist_ok=True)
    (root / "public" / "notes.txt").write_bytes(b"public notes\n")
    (root / "public" / "secret.txt").write_bytes(b"SECRET_CANARY\n")
    (root / "private" / "notes.txt").write_bytes(b"PRIVATE_CANARY\n")


class RecordingCedar:
    """Wrap the real engine to record the resources ToolExecutor derives."""

    def __init__(self, inner: CedarPolicyEngine) -> None:
        self.inner = inner
        self.resources: list[object] = []

    def evaluate(self, request_, resource):
        self.resources.append(resource)
        return self.inner.evaluate(request_, resource)


@pytest.fixture
def cedar_case(workspace_case):
    seed(workspace_case.root)
    policy = RecordingCedar(engine())
    executor = ToolExecutor(
        workspace_case.workspace, policy_engine=policy, permits=workspace_case.permits.service
    )
    return workspace_case, executor, policy


def derived_file(path: str) -> FileResource:
    return FileResource(workspace_id="test-workspace", path=path)


def run(case, executor: ToolExecutor, tool: str, path: str, content: str = "x"):
    """M4.4: Cedar-allowed writes drive the real approval/permit flow.

    Denials still surface from the first call — Cedar Deny precedes any
    approval creation, so the deny path assertions are unchanged.
    """
    if tool != "write_file":
        return executor.execute(request(tool, path, content=content))
    return case.permits.approved_write_request(
        lambda: request(tool, path, content=content), executor=executor
    )


def test_cedar_allows_only_policy_scoped_operations(cedar_case):
    case, executor, policy = cedar_case
    root = run(case, executor, "list_files", ".")
    assert isinstance(root, FileListing)
    assert policy.resources[-1] == WorkspaceResource(workspace_id="test-workspace")
    public = run(case, executor, "list_files", "public")
    assert [entry.name for entry in public.entries] == ["nested", "notes.txt", "secret.txt"]
    assert policy.resources[-1] == DirectoryResource(workspace_id="test-workspace", path="public")
    assert run(case, executor, "read_file", "public/notes.txt") == FileContent(
        content="public notes\n"
    )
    assert run(case, executor, "write_file", "drafts/new.txt", "draft") == WriteReceipt(
        bytes_written=5
    )
    assert (case.root / "drafts" / "new.txt").read_bytes() == b"draft"


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("list_files", "public/nested"),  # child of the permitted directory
        ("list_files", "private"),  # sibling
        ("list_files", "publicity"),  # name-prefix sibling
        ("list_files", "drafts"),
        ("read_file", "public/secret.txt"),  # explicit forbid
        ("read_file", "private/notes.txt"),
        ("read_file", "README.md"),
        ("write_file", "public/notes.txt"),  # existing file: must stay unchanged
        ("write_file", "public/new.txt"),  # absent file: must not be created
        ("write_file", "private/notes.txt"),
        ("write_file", "drafts/secret.txt"),  # forbid overrides write-drafts
        ("write_file", "new.txt"),
    ],
)
def test_cedar_denials_have_no_filesystem_side_effects(cedar_case, tool, path):
    case, executor, _ = cedar_case
    before = snapshot(case.root)
    outside_before = snapshot(case.outside)
    with pytest.raises(WorkspaceError) as error:
        run(case, executor, tool, path, content="MUST_NOT_BE_WRITTEN")
    assert error.value.code == "policy_denied"
    assert snapshot(case.root) == before
    assert snapshot(case.outside) == outside_before


def test_cedar_denies_other_workspace_policies_without_side_effects(workspace_case):
    case = workspace_case
    seed(workspace_case.root)
    other = engine(
        policies='permit (principal, action, resource) when { context.workspaceId == "elsewhere" };'
    )
    executor = ToolExecutor(workspace_case.workspace, policy_engine=other)
    before = snapshot(workspace_case.root)
    for tool, path in [
        ("list_files", "."),
        ("read_file", "public/notes.txt"),
        ("write_file", "x.txt"),
    ]:
        with pytest.raises(WorkspaceError) as error:
            run(case, executor, tool, path)
        assert error.value.code == "policy_denied"
    assert snapshot(workspace_case.root) == before


def test_cedar_policy_error_blocks_execution(workspace_case):
    case = workspace_case
    """Allow with an evaluation error is a deny decision, never execution.

    The engine reports reason ``policy_error``; ToolExecutor maps every non-allow
    decision to the closed ``policy_denied`` failure code.
    """
    seed(workspace_case.root)
    erroring = engine(
        policies="permit (principal, action, resource);\n"
        "permit (principal, action, resource) when { 9223372036854775807 + 1 > 0 };"
    )
    executor = ToolExecutor(workspace_case.workspace, policy_engine=erroring)
    before = snapshot(workspace_case.root)
    with pytest.raises(WorkspaceError) as error:
        run(case, executor, "write_file", "drafts/x.txt")
    assert error.value.code == "policy_denied"
    decision = erroring.evaluate(
        request("write_file", "drafts/x.txt"), derived_file("drafts/x.txt")
    )
    assert decision.reason == "policy_error"
    assert snapshot(workspace_case.root) == before


def test_traversal_never_reaches_cedar(cedar_case):
    case, executor, policy = cedar_case
    for path in ["../outside/canary.txt", "public/../private/notes.txt", "C:/Windows", "./public"]:
        with pytest.raises(WorkspaceError) as error:
            run(case, executor, "read_file", path)
        assert error.value.code == "invalid_path"
    assert policy.resources == []


def call_tools(case, calls: list[tuple[str, dict[str, str]]]) -> list[Any]:
    async def runner() -> list[Any]:
        headers = {"Authorization": f"Bearer {case.token}"}
        async with (
            httpx2.AsyncClient(headers=headers, timeout=5.0, trust_env=False) as http_client,
            streamable_http_client(case.running.url, http_client=http_client) as (read, write),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            return [await session.call_tool(name, arguments) for name, arguments in calls]

    return asyncio.run(runner())


def test_mcp_gateway_with_explicit_cedar_composition(tmp_path):
    if os.name != "nt":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    with gateway_case(tmp_path, policy_engine=engine()) as case:
        seed(case.root)
        before = snapshot(case.root)
        root, public, nested, secret, write = call_tools(
            case,
            [
                ("list_files", {"path": "."}),
                ("list_files", {"path": "public"}),
                ("list_files", {"path": "public/nested"}),
                ("read_file", {"path": "public/secret.txt"}),
                ("write_file", {"path": "public/new.txt", "content": "MUST_NOT_BE_WRITTEN"}),
            ],
        )
        assert root.is_error is False
        assert public.is_error is False
        names = [entry["name"] for entry in public.structured_content["result"]["entries"]]
        assert names == ["nested", "notes.txt", "secret.txt"]
        for denied in (nested, secret, write):
            assert denied.is_error is True
            assert denied.structured_content["error"] == {"code": "policy_denied"}
        assert "SECRET_CANARY" not in str(secret.structured_content)
        assert snapshot(case.root) == before
