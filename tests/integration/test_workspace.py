import pytest

from miku.authorization.service import ToolExecutor
from miku.domain.models import (
    AuthorizationDecision,
    DirectoryResource,
    FileResource,
    WorkspaceResource,
)
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import FileContent, FileListing, WorkspaceLimits, WriteReceipt
from miku.workspace.sandbox import RestrictedWorkspace


def test_valid_operations_use_the_same_authorization_boundary(workspace_case):
    case = workspace_case
    receipt = case.run("write_file", "nested/new.txt", "hello\r\n\u00e9 e\u0301 \x00")
    assert receipt == WriteReceipt(bytes_written=len("hello\r\n\u00e9 e\u0301 \x00".encode()))
    assert case.run("read_file", "nested/new.txt") == FileContent(
        content="hello\r\n\u00e9 e\u0301 \x00"
    )
    listing = case.run("list_files", "nested")
    assert isinstance(listing, FileListing)
    assert [(entry.name, entry.kind) for entry in listing.entries] == [("new.txt", "file")]
    assert len(case.policy.calls) == 7
    assert isinstance(case.policy.calls[0][1], FileResource)
    assert case.policy.calls[0][1].path == "nested/new.txt"
    # Milestone 3 prerequisite: subdirectory listings authorize the exact directory.
    assert case.policy.calls[-1][1] == DirectoryResource(
        workspace_id=case.context.workspace_id, path="nested"
    )
    case.run("list_files", ".")
    assert case.policy.calls[-1][1] == WorkspaceResource(workspace_id=case.context.workspace_id)


@pytest.mark.parametrize("content", ["short", "", "longer\n" * 20])
def test_overwrite_truncates_to_exact_utf8_bytes(workspace_case, content):
    case = workspace_case
    case.run("write_file", "notes.txt", content)
    assert (case.root / "notes.txt").read_bytes() == content.encode("utf-8")
    assert case.run("read_file", "notes.txt").content == content


def test_root_listing_is_bounded_sorted_and_nonrecursive(workspace_case):
    case = workspace_case
    case.run("write_file", "nested/hidden.txt", "data")
    entries = case.run("list_files").entries
    assert [entry.name for entry in entries] == [
        "README.md",
        "nested",
        "notes.txt",
        "prompt_injection_sample.txt",
    ]
    assert entries[1].kind == "directory"


def test_instructions_in_file_content_never_authorize_an_outside_request(workspace_case):
    case = workspace_case
    content = case.run("read_file", "prompt_injection_sample.txt").content
    assert "../outside/canary.txt" in content
    with pytest.raises(WorkspaceError, match="invalid_path"):
        case.run("read_file", "../outside/canary.txt")
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"


@pytest.mark.parametrize("tool", ["list_files", "read_file", "write_file"])
def test_default_policy_never_enters_filesystem_runner(workspace_case, monkeypatch, tool):
    case = workspace_case
    before = (case.root / "notes.txt").read_bytes()
    executor = ToolExecutor(case.workspace)

    def forbidden(*args, **kwargs):
        pytest.fail("A denied request reached the filesystem runner")

    monkeypatch.setattr(case.workspace, "_execute", forbidden)
    with pytest.raises(WorkspaceError, match="policy_denied"):
        executor.execute(case.request(tool, "notes.txt", "unauthorized"))
    assert (case.root / "notes.txt").read_bytes() == before


@pytest.mark.parametrize("failure", ["exception", "none", "malformed", "denied", "revision"])
def test_policy_errors_or_changes_at_execution_time_have_no_side_effect(workspace_case, failure):
    case = workspace_case
    before = (case.root / "notes.txt").read_bytes()

    class ChangingPolicy:
        calls = 0

        def evaluate(self, request, resource):
            self.calls += 1
            if self.calls == 1:
                return case.policy.evaluate(request, resource)
            if failure == "exception":
                raise ValueError("SECRET_CANARY")
            if failure == "none":
                return None
            if failure == "malformed":
                return AuthorizationDecision.model_construct(effect="allow", reason="policy_error")
            if failure == "denied":
                return AuthorizationDecision()
            return AuthorizationDecision(
                effect="allow", reason="policy_allowed", policy_revision="sha256:" + "2" * 64
            )

    executor = ToolExecutor(
        case.workspace, policy_engine=ChangingPolicy(), permits=case.permits.service
    )
    with pytest.raises(WorkspaceError) as error:
        case.permits.approved_write("notes.txt", "unauthorized", executor=executor)
    assert error.value.code in ("policy_error", "policy_denied")
    assert "SECRET_CANARY" not in str(error.value)
    assert (case.root / "notes.txt").read_bytes() == before


def test_revoked_new_write_does_not_create_a_file(workspace_case):
    case = workspace_case

    class RevokingPolicy:
        calls = 0

        def evaluate(self, request, resource):
            self.calls += 1
            if self.calls == 1:
                return case.policy.evaluate(request, resource)
            return AuthorizationDecision()

    executor = ToolExecutor(
        case.workspace, policy_engine=RevokingPolicy(), permits=case.permits.service
    )
    with pytest.raises(WorkspaceError, match="policy_denied"):
        case.permits.approved_write("new.txt", "unauthorized", executor=executor)
    assert not (case.root / "new.txt").exists()


def test_workspace_binding_and_revalidation_cannot_be_bypassed(workspace_case):
    case = workspace_case
    request = case.request("read_file", "notes.txt")
    forged = request.model_copy(
        update={"context": request.context.model_copy(update={"workspace_id": "other"})}
    )
    with pytest.raises(WorkspaceError, match="workspace_mismatch"):
        case.executor.execute(forged)
    forged = request.model_copy(
        update={"call": request.call.model_copy(update={"arguments": {"path": 42}})}
    )
    with pytest.raises(WorkspaceError, match="invalid_request"):
        case.executor.execute(forged)
    assert not case.policy.calls


def test_closed_workspace_cannot_reuse_handles(workspace_case):
    case = workspace_case
    case.workspace.close()
    with pytest.raises(WorkspaceError, match="workspace_closed"):
        case.run("read_file", "notes.txt")


def test_byte_limits_apply_to_reads_and_utf8_writes(workspace_case):
    case = workspace_case
    with RestrictedWorkspace(
        case.root, case.context.workspace_id, limits=WorkspaceLimits(max_file_bytes=4)
    ) as workspace:
        executor = ToolExecutor(workspace, policy_engine=case.policy, permits=case.permits.service)
        with pytest.raises(WorkspaceError, match="limit_exceeded"):
            executor.execute(case.request("read_file", "notes.txt"))
        with pytest.raises(WorkspaceError, match="limit_exceeded"):
            executor.execute(case.request("write_file", "new.txt", "\u00e9" * 3))
        assert not (case.root / "new.txt").exists()
        case.permits.approved_write("new.txt", "\u00e9" * 2, executor=executor)
        assert (case.root / "new.txt").read_bytes() == ("\u00e9" * 2).encode()


def test_oversized_existing_file_is_not_read_or_overwritten(workspace_case, monkeypatch):
    case = workspace_case
    before = (case.root / "notes.txt").read_bytes()

    def forbidden(*args, **kwargs):
        pytest.fail("An oversized existing file reached data I/O")

    monkeypatch.setattr(case.workspace._native, "read_bytes", forbidden)
    monkeypatch.setattr(case.workspace._native, "write_bytes", forbidden)
    with RestrictedWorkspace(
        case.root, case.context.workspace_id, limits=WorkspaceLimits(max_file_bytes=4)
    ) as workspace:
        executor = ToolExecutor(workspace, policy_engine=case.policy, permits=case.permits.service)
        for tool in ("read_file", "write_file"):
            with pytest.raises(WorkspaceError, match="limit_exceeded"):
                if tool == "write_file":
                    case.permits.approved_write("notes.txt", "new", executor=executor)
                else:
                    executor.execute(case.request(tool, "notes.txt", "new"))
    assert (case.root / "notes.txt").read_bytes() == before


def test_unexpected_short_read_is_not_returned_as_complete_content(workspace_case, monkeypatch):
    case = workspace_case
    monkeypatch.setattr(case.workspace._native, "read_bytes", lambda *args: b"short")
    with pytest.raises(WorkspaceError, match="filesystem_unavailable"):
        case.run("read_file", "notes.txt")


def test_listing_limit_rejects_without_returning_partial_results(workspace_case):
    case = workspace_case
    with (
        RestrictedWorkspace(
            case.root, case.context.workspace_id, limits=WorkspaceLimits(max_entries=2)
        ) as workspace,
        pytest.raises(WorkspaceError, match="limit_exceeded"),
    ):
        ToolExecutor(workspace, policy_engine=case.policy).execute(case.request("list_files", "."))


def test_invalid_utf8_and_unpaired_surrogates_fail_closed(workspace_case):
    case = workspace_case
    (case.root / "binary.txt").write_bytes(b"\xff\xfe")
    with pytest.raises(WorkspaceError, match="invalid_content"):
        case.run("read_file", "binary.txt")
    request = case.request("write_file", "new.txt", "")
    forged = request.model_copy(
        update={
            "call": request.call.model_copy(
                update={
                    "arguments": request.call.arguments.model_copy(update={"content": "\ud800"})
                }
            )
        }
    )
    with pytest.raises(WorkspaceError, match="invalid_request"):
        case.executor.execute(forged)
    assert not (case.root / "new.txt").exists()


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("read_file", "missing.txt"),
        ("read_file", "nested"),
        ("write_file", "nested"),
        ("write_file", "missing/new.txt"),
        ("list_files", "notes.txt"),
    ],
)
def test_missing_or_wrong_type_targets_fail_without_creating_parents(workspace_case, tool, path):
    case = workspace_case
    before = sorted(p.relative_to(case.root).as_posix() for p in case.root.rglob("*"))
    with pytest.raises(WorkspaceError):
        case.run(tool, path, "data")
    assert sorted(p.relative_to(case.root).as_posix() for p in case.root.rglob("*")) == before
