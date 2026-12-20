import os
import stat
import sys

import pytest

from miku.authorization.service import ToolExecutor
from miku.config import load_settings
from miku.workspace.errors import WorkspaceError
from miku.workspace.sandbox import RestrictedWorkspace
from tests.windows_acl_support import write_private_config


@pytest.mark.parametrize("tool", ["list_files", "read_file", "write_file"])
@pytest.mark.parametrize(
    "path",
    [
        "../outside/canary.txt",
        "nested/../../outside/canary.txt",
        "/outside/canary.txt",
        "C:/Windows/win.ini",
        "C:canary.txt",
        "\\\\localhost\\C$\\Windows\\win.ini",
        "\\\\?\\C:\\Windows\\win.ini",
        "\\\\.\\NUL",
        "notes.txt:secret",
        "notes.txt::$DATA",
        "NUL",
        "con.txt",
        "COM1.txt",
        "LPT1",
        "notes.txt.",
        "notes.txt ",
        "nested\\notes.txt",
        "%2e%2e/outside/canary.txt",
        "notes\x00.txt",
        "SHORTN~1.TXT",
    ],
)
def test_malicious_paths_never_reach_native_operations(workspace_case, monkeypatch, tool, path):
    case = workspace_case
    before = (case.outside / "canary.txt").read_bytes()
    files_before = sorted(p.name for p in case.root.iterdir())

    def forbidden(*args, **kwargs):
        pytest.fail("Lexically unsafe input reached native I/O")

    monkeypatch.setattr(case.workspace, "_execute", forbidden)
    with pytest.raises(WorkspaceError, match="invalid_path"):
        case.run(tool, path, "unauthorized")
    assert not case.policy.calls
    assert (case.outside / "canary.txt").read_bytes() == before
    assert sorted(p.name for p in case.root.iterdir()) == files_before


@pytest.mark.parametrize("tool", ["read_file", "write_file"])
def test_absolute_actual_canary_path_is_rejected(workspace_case, tool):
    case = workspace_case
    with pytest.raises(WorkspaceError):
        case.run(tool, str(case.outside / "canary.txt"), "unauthorized")
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"


@pytest.mark.parametrize(
    ("tool", "path"),
    [("read_file", "readme.md"), ("write_file", "readme.md"), ("list_files", "NESTED")],
)
def test_case_aliases_are_rejected_instead_of_rebound(workspace_case, tool, path):
    case = workspace_case
    before = (case.root / "README.md").read_bytes()
    with pytest.raises(WorkspaceError):
        case.run(tool, path, "unauthorized")
    assert (case.root / "README.md").read_bytes() == before


def make_symlink(link, target, *, directory=False):
    try:
        os.symlink(target, link, target_is_directory=directory)
    except OSError as error:
        if getattr(error, "winerror", None) == 1314:
            pytest.skip("Windows symlink privilege/Developer Mode is unavailable")
        raise


@pytest.mark.parametrize("tool", ["list_files", "read_file", "write_file"])
@pytest.mark.parametrize("link_kind", ["directory_symlink", "junction"])
def test_directory_links_never_access_the_outside_target(workspace_case, tool, link_kind):
    case = workspace_case
    link = case.root / "escape"
    if link_kind == "junction":
        import _winapi

        _winapi.CreateJunction(str(case.outside), str(link))
    else:
        make_symlink(link, case.outside, directory=True)
    path = "escape" if tool == "list_files" else "escape/canary.txt"
    with pytest.raises(WorkspaceError):
        case.run(tool, path, "unauthorized")
    with pytest.raises(WorkspaceError):
        case.run("list_files", ".")
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"
    assert sorted(p.name for p in case.outside.iterdir()) == ["canary.txt"]


@pytest.mark.parametrize("tool", ["read_file", "write_file", "list_files"])
def test_file_symlink_is_rejected(workspace_case, tool):
    case = workspace_case
    make_symlink(case.root / "escape.txt", case.outside / "canary.txt")
    with pytest.raises(WorkspaceError):
        case.run(tool, "." if tool == "list_files" else "escape.txt", "unauthorized")
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"


@pytest.mark.parametrize("tool", ["read_file", "write_file", "list_files"])
def test_hard_link_is_rejected(workspace_case, tool):
    case = workspace_case
    # Pre-provision a hostile entry before acquiring the workspace's root handle.
    case.workspace.close()
    os.link(case.outside / "canary.txt", case.root / "linked.txt")
    with (
        RestrictedWorkspace(case.root, case.context.workspace_id) as workspace,
        pytest.raises(WorkspaceError, match="unsafe_entry"),
    ):
        executor = ToolExecutor(workspace, policy_engine=case.policy, permits=case.permits.service)
        if tool == "write_file":
            case.permits.approved_write("linked.txt", "unauthorized", executor=executor)
        else:
            executor.execute(
                case.request(tool, "." if tool == "list_files" else "linked.txt", "unauthorized")
            )
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"


@pytest.mark.parametrize("ancestor", [False, True])
def test_workspace_root_cannot_be_a_junction_or_below_one(workspace_case, ancestor):
    import _winapi

    case = workspace_case
    (case.outside / "child").mkdir()
    link = case.root.parent / "linked-root"
    _winapi.CreateJunction(str(case.outside), str(link))
    root = link / "child" if ancestor else link
    with pytest.raises(WorkspaceError):
        RestrictedWorkspace(root, case.context.workspace_id)


def test_config_does_not_resolve_away_a_workspace_junction(workspace_case):
    import _winapi

    case = workspace_case
    link = case.root.parent / "config-link"
    _winapi.CreateJunction(str(case.outside), str(link))
    config = case.root.parent / "config.toml"
    write_private_config(config, 'workspace_root = "config-link"\nstate_dir = "state"\n')
    settings = load_settings(config)
    assert settings.workspace_root == link
    with pytest.raises(WorkspaceError):
        RestrictedWorkspace(settings.workspace_root, case.context.workspace_id)


def test_policy_time_parent_swap_is_blocked_by_held_handles(workspace_case):
    case = workspace_case

    class SwapPolicy:
        calls = 0
        blocked = False

        def evaluate(self, request, resource):
            self.calls += 1
            if self.calls == 3:
                try:
                    (case.root / "nested").rename(case.outside / "moved")
                except OSError:
                    self.blocked = True
            return case.policy.evaluate(request, resource)

    policy = SwapPolicy()
    executor = ToolExecutor(case.workspace, policy_engine=policy, permits=case.permits.service)
    case.permits.approved_write("nested/new.txt", "authorized", executor=executor)
    assert policy.blocked
    assert not (case.outside / "moved").exists()
    assert (case.root / "nested" / "new.txt").read_text() == "authorized"


def test_existing_file_swap_is_blocked_between_authorization_and_write(workspace_case):
    case = workspace_case

    class SwapPolicy:
        calls = 0
        blocked = False

        def evaluate(self, request, resource):
            self.calls += 1
            if self.calls == 3:
                try:
                    (case.root / "notes.txt").unlink()
                except OSError:
                    self.blocked = True
            return case.policy.evaluate(request, resource)

    policy = SwapPolicy()
    executor = ToolExecutor(case.workspace, policy_engine=policy, permits=case.permits.service)
    case.permits.approved_write("notes.txt", "authorized", executor=executor)
    assert policy.blocked
    assert (case.root / "notes.txt").read_text() == "authorized"


def test_new_target_race_does_not_replace_an_intervening_file(workspace_case):
    case = workspace_case

    class RacePolicy:
        calls = 0

        def evaluate(self, request, resource):
            self.calls += 1
            if self.calls == 3:
                (case.root / "new.txt").write_bytes(b"INTERVENING")
            return case.policy.evaluate(request, resource)

    executor = ToolExecutor(
        case.workspace, policy_engine=RacePolicy(), permits=case.permits.service
    )
    with pytest.raises(WorkspaceError):
        case.permits.approved_write("new.txt", "must not overwrite", executor=executor)
    assert (case.root / "new.txt").read_bytes() == b"INTERVENING"


def test_new_target_junction_race_is_not_followed(workspace_case):
    import _winapi

    case = workspace_case

    class RacePolicy:
        calls = 0

        def evaluate(self, request, resource):
            self.calls += 1
            if self.calls == 3:
                _winapi.CreateJunction(str(case.outside), str(case.root / "new.txt"))
            return case.policy.evaluate(request, resource)

    executor = ToolExecutor(
        case.workspace, policy_engine=RacePolicy(), permits=case.permits.service
    )
    with pytest.raises(WorkspaceError):
        case.permits.approved_write("new.txt", "must not follow", executor=executor)
    assert (case.root / "new.txt").lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"
    assert sorted(p.name for p in case.outside.iterdir()) == ["canary.txt"]


def test_validation_targets_a_junction_introduced_after_initial_policy_check(workspace_case):
    import _winapi

    case = workspace_case

    class RacePolicy:
        def evaluate(self, request, resource):
            _winapi.CreateJunction(str(case.outside), str(case.root / "escape"))
            return case.policy.evaluate(request, resource)

    with pytest.raises(WorkspaceError):
        ToolExecutor(case.workspace, policy_engine=RacePolicy()).execute(
            case.request("read_file", "escape/canary.txt")
        )
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"


def test_workspace_root_cannot_be_renamed_while_pinned(workspace_case):
    case = workspace_case
    with pytest.raises(OSError):
        case.root.rename(case.outside / "moved-root")
    assert case.root.is_dir()
    assert not (case.outside / "moved-root").exists()


def test_new_hard_link_after_preparation_is_detected_before_data_access(workspace_case):
    case = workspace_case

    class LinkPolicy:
        calls = 0

        def evaluate(self, request, resource):
            self.calls += 1
            if self.calls == 3:
                os.link(case.root / "notes.txt", case.outside / "alias.txt")
            return case.policy.evaluate(request, resource)

    policy = LinkPolicy()
    executor = ToolExecutor(case.workspace, policy_engine=policy, permits=case.permits.service)
    with pytest.raises(WorkspaceError, match="unsafe_entry"):
        case.permits.approved_write("notes.txt", "must not write", executor=executor)
    assert (case.outside / "alias.txt").read_bytes() == b"Synthetic notes.\n"
    assert (case.root / "notes.txt").read_bytes() == b"Synthetic notes.\n"


def test_late_hard_link_to_old_target_is_not_modified_by_staged_write(workspace_case, monkeypatch):
    case = workspace_case
    original_write = case.workspace._native.write_bytes

    def link_during_staging(handle, content):
        # Reproduce the previously observed sharing-mode limitation after metadata checks.
        os.link(case.root / "notes.txt", case.outside / "alias.txt")
        original_write(handle, content)

    monkeypatch.setattr(case.workspace._native, "write_bytes", link_during_staging)
    case.run("write_file", "notes.txt", "authorized replacement")
    assert (case.outside / "alias.txt").read_bytes() == b"Synthetic notes.\n"
    assert (case.root / "notes.txt").read_bytes() == b"authorized replacement"


def test_commit_does_not_follow_a_substituted_destination_link(workspace_case, monkeypatch):
    case = workspace_case
    original_rename = case.workspace._native.rename_created

    def swap_at_commit(handle, parent, name, *, replace):
        (case.root / name).unlink()
        os.link(case.outside / "canary.txt", case.root / name)
        original_rename(handle, parent, name, replace=replace)

    monkeypatch.setattr(case.workspace._native, "rename_created", swap_at_commit)
    case.run("write_file", "notes.txt", "authorized replacement")
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"
    assert (case.root / "notes.txt").read_bytes() == b"authorized replacement"


def test_failed_commit_preserves_target_and_removes_staging_file(workspace_case, monkeypatch):
    case = workspace_case

    def fail_commit(*args, **kwargs):
        raise OSError("SECRET_CANARY")

    monkeypatch.setattr(case.workspace._native, "rename_created", fail_commit)
    with pytest.raises(WorkspaceError, match="filesystem_unavailable"):
        case.run("write_file", "notes.txt", "must not commit")
    assert (case.root / "notes.txt").read_bytes() == b"Synthetic notes.\n"
    assert not list(case.root.glob(".miku-*"))


def test_write_failure_cleans_only_the_new_file_handle(workspace_case, monkeypatch):
    case = workspace_case

    def fail_write(handle, content):
        raise OSError("SECRET_CANARY")

    monkeypatch.setattr(case.workspace._native, "write_bytes", fail_write)
    with pytest.raises(WorkspaceError) as error:
        case.run("write_file", "new.txt", "authorized")
    assert str(error.value) == "filesystem_unavailable"
    assert not (case.root / "new.txt").exists()
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"


@pytest.mark.parametrize("new_file", [False, True])
def test_partial_write_failure_is_confined_and_new_file_cleanup_is_by_handle(
    workspace_case, monkeypatch, new_file
):
    case = workspace_case
    original = case.workspace._native.write_bytes

    def partial_write(handle, content):
        original(handle, content[:3])
        raise OSError("SECRET_CANARY")

    monkeypatch.setattr(case.workspace._native, "write_bytes", partial_write)
    path = "new.txt" if new_file else "notes.txt"
    with pytest.raises(WorkspaceError, match="filesystem_unavailable"):
        case.run("write_file", path, "authorized")
    if new_file:
        assert not (case.root / path).exists()
    else:
        assert (case.root / path).read_bytes() == b"Synthetic notes.\n"
    assert not list(case.root.glob(".miku-*"))
    assert (case.outside / "canary.txt").read_bytes() == b"OUTSIDE_SECRET_CANARY"


def test_denied_hostile_content_is_never_logged(workspace_case, caplog):
    case = workspace_case
    from miku.logging import configure_logging

    configure_logging()
    with pytest.raises(WorkspaceError, match="policy_denied"):
        ToolExecutor(case.workspace).execute(
            case.request("write_file", "notes.txt", "CONTENT_SECRET_CANARY")
        )
    assert "CONTENT_SECRET_CANARY" not in caplog.text
    assert (case.root / "notes.txt").read_bytes() == b"Synthetic notes.\n"


def test_unsafe_listing_name_is_rejected_without_returning_partial_results(workspace_case):
    case = workspace_case
    (case.root / "\u00e9.txt").write_bytes(b"data")
    with pytest.raises(WorkspaceError):
        case.run("list_files", ".")


def test_orphan_staging_file_is_not_exposed_or_automatically_deleted(workspace_case):
    case = workspace_case
    orphan = case.root / ".miku-stage-orphan.tmp"
    orphan.write_bytes(b"SENSITIVE_STAGED_CONTENT")
    for tool, path in (
        ("list_files", "."),
        ("read_file", orphan.name),
        ("write_file", orphan.name),
    ):
        with pytest.raises(WorkspaceError):
            case.run(tool, path, "must not touch")
    assert orphan.read_bytes() == b"SENSITIVE_STAGED_CONTENT"


def test_locked_file_fails_without_changes(workspace_case):
    case = workspace_case
    before = (case.root / "notes.txt").read_bytes()
    with (case.root / "notes.txt").open("rb"), pytest.raises(WorkspaceError):
        case.run("write_file", "notes.txt", "unauthorized")
    assert (case.root / "notes.txt").read_bytes() == before


def test_unsupported_platform_fails_closed(tmp_path, monkeypatch):
    import miku.workspace.sandbox as sandbox

    monkeypatch.setattr(sys, "platform", "unsupported")
    with pytest.raises(WorkspaceError, match="unsupported_platform"):
        sandbox.RestrictedWorkspace(tmp_path, "test-workspace")
