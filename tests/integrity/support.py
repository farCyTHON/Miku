"""Test support for startup integrity: real server, workspace and store compositions."""

import asyncio
import sys
from pathlib import Path
from secrets import token_urlsafe
from typing import Any

import pytest
from pydantic import SecretStr

from miku.authorization.service import ToolExecutor
from miku.config import Settings
from miku.gateway.server import create_mcp_server
from miku.storage.database import StateStore, open_store
from miku.workspace.sandbox import RestrictedWorkspace
from tests.storage.support import Clock


class IntegrityCase:
    """One real composition: workspace, server, store and settings together."""

    def __init__(
        self,
        tmp_path: Path,
        clock: Clock | None = None,
        workspace_id: str = "demo-workspace",
        gateway_id: str = "miku-local",
    ) -> None:
        if sys.platform != "win32":
            pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
        self.tmp = tmp_path
        self.root = tmp_path / "workspace"
        self.root.mkdir()
        self.state_dir = tmp_path / "state"
        self.clock = clock or Clock()
        self.workspace = RestrictedWorkspace(self.root, workspace_id)
        self.settings = Settings(
            mcp_bearer_token=SecretStr(token_urlsafe(32)),
            workspace_root=self.root,
            state_dir=self.state_dir,
            gateway_id=gateway_id,
        )
        self.executor = ToolExecutor(self.workspace)
        self.server = create_mcp_server(self.executor, self.settings)
        self.store = open_store(self.state_dir, clock=self.clock)

    def close(self) -> None:
        self.store.close()
        self.workspace.close()

    def reopen_store(self) -> None:
        """Simulate a restart: close and reopen the durable store."""
        self.store.close()
        self.store = open_store(self.state_dir, clock=self.clock)

    def reopen_workspace(self, root: Path | None = None) -> None:
        """Simulate a restart: close and reopen the pinned workspace."""
        self.workspace.close()
        self.workspace = RestrictedWorkspace(root or self.root, "demo-workspace")
        self.executor = ToolExecutor(self.workspace)
        self.server = create_mcp_server(self.executor, self.settings)

    def __enter__(self) -> "IntegrityCase":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def run_async(operation: Any) -> Any:
    """Run one async integrity operation the way tests/conftest runs clients."""
    return asyncio.run(operation)


def audit_events(store: StateStore) -> list[tuple[str, bytes]]:
    conn = store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT event_type, payload_mj1 FROM audit_events ORDER BY seq"
        ).fetchall()
        return [(str(row[0]), bytes(row[1])) for row in rows]
    finally:
        conn.close()


def boot_count(store: StateStore) -> int:
    conn = store.connect(read_only=True)
    try:
        return int(conn.execute("SELECT count(*) FROM boots").fetchone()[0])
    finally:
        conn.close()
