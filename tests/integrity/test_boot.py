"""Boot registration, startup verification, holder semantics and audit tests."""

import shutil
import sys

import pytest
from pydantic import ValidationError

from miku.audit.chain import WorkspaceMismatchReason
from miku.integrity.boot import (
    IntegrityError,
    VerifiedIntegrityHolder,
    mismatch_reason,
    verify_startup_integrity,
)
from miku.policy.deny import DENY_ALL_POLICY_REVISION
from miku.storage.errors import StoreError, StoreFailure

if sys.platform != "win32":
    pytest.skip("boot verification requires the Windows backend", allow_module_level=True)

from tests.integrity.support import IntegrityCase, audit_events, boot_count, run_async


def boot(case: IntegrityCase):
    return run_async(
        verify_startup_integrity(case.store, case.workspace, case.server, case.settings)
    )


# --- successful boot --------------------------------------------------------------


def test_successful_boot_registers_and_audits_atomically(tmp_path):
    with IntegrityCase(tmp_path) as case:
        state = boot(case)
        assert state.workspace_instance.startswith("sha256:")
        assert state.policy_revision == DENY_ALL_POLICY_REVISION
        assert state.tool_server == "miku-gateway/0.1.0"
        events = [event for event, _ in audit_events(case.store)]
        assert events == [
            "workspace_instance_registered",
            "tool_fingerprints_verified",
            "boot_started",
        ]
        conn = case.store.connect(read_only=True)
        row = conn.execute("SELECT * FROM boots WHERE boot_id = ?", (state.boot_id,)).fetchone()
        assert row is not None
        tool_rows = conn.execute(
            "SELECT tool, fingerprint FROM tool_fingerprints WHERE boot_id = ? ORDER BY tool",
            (state.boot_id,),
        ).fetchall()
        conn.close()
        assert [r[0] for r in tool_rows] == ["list_files", "read_file", "write_file"]
        assert {r[0]: r[1] for r in tool_rows} == dict(state.tool_fingerprints.model_dump())
        assert boot_count(case.store) == 1


def test_boot_ids_are_fresh_uuids(tmp_path):
    with IntegrityCase(tmp_path) as case:
        first = boot(case)
        case.reopen_store()
        second = boot(case)
        assert first.boot_id != second.boot_id


def test_unchanged_workspace_passes_second_boot(tmp_path):
    with IntegrityCase(tmp_path) as case:
        first = boot(case)
        case.reopen_store()
        case.reopen_workspace()
        second = boot(case)
        # same workspace instance identity
        assert first.workspace_instance == second.workspace_instance
        events = [event for event, _ in audit_events(case.store)]
        # no second registration event; two verified + two boot_started
        assert events.count("workspace_instance_registered") == 1
        assert events.count("tool_fingerprints_verified") == 2
        assert events.count("boot_started") == 2
        # registry retained with updated last_seen
        conn = case.store.connect(read_only=True)
        row = conn.execute("SELECT first_seen_at, last_seen_at FROM workspace_registry").fetchone()
        conn.close()
        assert row[1] >= row[0]


# --- workspace mismatch -------------------------------------------------------------


def test_recreated_workspace_fails_startup_and_audits(tmp_path):
    with IntegrityCase(tmp_path) as case:
        first = boot(case)
        case.close()
        shutil.rmtree(case.root)
        case.root.mkdir()
        # reopen everything against the recreated directory
        from miku.authorization.service import ToolExecutor
        from miku.gateway.server import create_mcp_server
        from miku.storage.database import open_store
        from miku.workspace.sandbox import RestrictedWorkspace

        case.workspace = RestrictedWorkspace(case.root, "demo-workspace")
        case.server = create_mcp_server(ToolExecutor(case.workspace), case.settings)
        case.store = open_store(case.state_dir, clock=case.clock)
        with pytest.raises(IntegrityError) as error:
            boot(case)
        assert error.value.code == StoreFailure.WORKSPACE_MISMATCH
        events = audit_events(case.store)
        mismatch = [payload for event, payload in events if event == "workspace_instance_mismatch"]
        assert len(mismatch) == 1
        assert b'"reason":"identity_mismatch"' in mismatch[0]
        # no new boot, registry not overwritten
        assert boot_count(case.store) == 1
        conn = case.store.connect(read_only=True)
        row = conn.execute("SELECT workspace_instance_id FROM workspace_registry").fetchone()
        conn.close()
        assert row[0] == first.workspace_instance


def test_moved_workspace_fails_startup_with_path_reason(tmp_path):
    with IntegrityCase(tmp_path) as case:
        boot(case)
        case.close()
        moved = case.tmp / "workspace_moved"
        case.root.rename(moved)
        from secrets import token_urlsafe

        from pydantic import SecretStr

        from miku.authorization.service import ToolExecutor
        from miku.config import Settings
        from miku.gateway.server import create_mcp_server
        from miku.storage.database import open_store
        from miku.workspace.sandbox import RestrictedWorkspace

        case.workspace = RestrictedWorkspace(moved, "demo-workspace")
        case.settings = Settings(
            mcp_bearer_token=SecretStr(token_urlsafe(32)),
            workspace_root=moved,
            state_dir=case.state_dir,
        )
        case.server = create_mcp_server(ToolExecutor(case.workspace), case.settings)
        case.store = open_store(case.state_dir, clock=case.clock)
        with pytest.raises(IntegrityError) as error:
            boot(case)
        assert error.value.code == StoreFailure.WORKSPACE_MISMATCH
        events = audit_events(case.store)
        mismatch = [payload for event, payload in events if event == "workspace_instance_mismatch"]
        assert len(mismatch) == 1
        assert b'"reason":"path_mismatch"' in mismatch[0]
        assert boot_count(case.store) == 1


def test_mismatch_reason_classification(tmp_path):
    """Pure substitution logic: move vs replacement vs both."""
    from miku.integrity.workspace_identity import (
        canonical_root_path,
        document_for,
        workspace_instance_id,
    )
    from miku.storage.repositories import WorkspaceRegistryRow

    with IntegrityCase(tmp_path) as case:
        identity = case.workspace.root_identity
        path = canonical_root_path(case.root)
        registered_instance = workspace_instance_id(document_for("demo-workspace", path, identity))
        row = WorkspaceRegistryRow(
            workspace_id="demo-workspace",
            workspace_instance_id=registered_instance,
            root_path=path,
            first_seen_at=0,
            last_seen_at=0,
        )
        # same identity, different path → move
        assert mismatch_reason(row, "demo-workspace", identity, path + "_elsewhere") == (
            WorkspaceMismatchReason.PATH_MISMATCH
        )
        # different identity, same path → replacement
        other_identity = (identity[0], identity[1], identity[2] + 1)
        assert mismatch_reason(row, "demo-workspace", other_identity, path) == (
            WorkspaceMismatchReason.IDENTITY_MISMATCH
        )
        # both different
        assert mismatch_reason(row, "demo-workspace", other_identity, path + "_x") == (
            WorkspaceMismatchReason.IDENTITY_AND_PATH_MISMATCH
        )


# --- tool manifest mismatch ---------------------------------------------------------


def test_manifest_mismatch_fails_startup_and_audits(tmp_path, monkeypatch):
    import miku.integrity.boot as boot_module

    with IntegrityCase(tmp_path) as case:
        valid = "sha256:" + "0" * 64
        monkeypatch.setattr(
            boot_module,
            "load_manifest",
            lambda: {
                "v": "miku-tool-manifest/1",
                "tool_set_fingerprint": valid,
                "tools": {"list_files": valid, "read_file": valid, "write_file": valid},
            },
        )
        with pytest.raises(IntegrityError) as error:
            boot(case)
        assert error.value.code == StoreFailure.TOOL_CONTRACT_MISMATCH
        events = audit_events(case.store)
        mismatch = [payload for event, payload in events if event == "tool_fingerprint_mismatch"]
        assert len(mismatch) == 1
        assert b"mismatched_tools" in mismatch[0]
        assert b"write_file" in mismatch[0]
        assert boot_count(case.store) == 0


def test_unloadable_manifest_fails_closed_without_comparison(tmp_path, monkeypatch):
    import miku.integrity.boot as boot_module
    from miku.integrity.manifest import ManifestError

    def broken() -> dict:
        raise ManifestError()

    with IntegrityCase(tmp_path) as case:
        monkeypatch.setattr(boot_module, "load_manifest", broken)
        with pytest.raises(IntegrityError) as error:
            boot(case)
        assert error.value.code == StoreFailure.TOOL_CONTRACT_MISMATCH
        # no mismatch audit (nothing meaningful to compare) and no boot
        events = [event for event, _ in audit_events(case.store)]
        assert "tool_fingerprint_mismatch" not in events
        assert boot_count(case.store) == 0


# --- audit atomicity ---------------------------------------------------------------


def test_audit_failure_prevents_successful_boot(tmp_path, monkeypatch):
    """If the audit insert fails inside the registration transaction, the whole
    boot — registry, boot row, tool rows — rolls back."""
    import miku.storage.repositories as repositories

    original_append = repositories.append_event

    def failing_append(conn, **kwargs):
        if kwargs.get("event_type").value == "boot_started":
            raise ValueError("injected audit failure")
        return original_append(conn, **kwargs)

    with IntegrityCase(tmp_path) as case:
        monkeypatch.setattr(repositories, "append_event", failing_append)
        with pytest.raises(StoreError):
            boot(case)
        monkeypatch.undo()
        assert boot_count(case.store) == 0
        conn = case.store.connect(read_only=True)
        registry_rows = conn.execute("SELECT count(*) FROM workspace_registry").fetchone()[0]
        tool_rows = conn.execute("SELECT count(*) FROM tool_fingerprints").fetchone()[0]
        conn.close()
        assert registry_rows == 0
        assert tool_rows == 0
        # chain remains consistent
        case.store.verify_chain_read_only()


# --- holder ------------------------------------------------------------------------


def test_holder_set_once_semantics(tmp_path):
    with IntegrityCase(tmp_path) as case:
        state = boot(case)
        holder = VerifiedIntegrityHolder()
        assert holder.initialized is False
        with pytest.raises(IntegrityError):
            _ = holder.state  # uninitialized access fails closed
        holder.initialize(state)
        assert holder.initialized is True
        assert holder.state == state
        holder.initialize(state)  # idempotent same values
        case.reopen_store()
        second = boot(case)
        with pytest.raises(IntegrityError):
            holder.initialize(second)


def test_holder_rejects_non_bootstate_input(tmp_path):
    holder = VerifiedIntegrityHolder()
    for bad in (None, {}, "boot", 42):
        with pytest.raises(IntegrityError):
            holder.initialize(bad)  # type: ignore[arg-type]


def test_boot_state_is_immutable(tmp_path):
    with IntegrityCase(tmp_path) as case:
        state = boot(case)
        with pytest.raises(ValidationError):
            state.boot_id = "00000000-0000-4000-8000-000000000000"  # type: ignore[misc]
        with pytest.raises(ValidationError):
            state.policy_revision = "sha256:" + "0" * 64  # type: ignore[misc]
