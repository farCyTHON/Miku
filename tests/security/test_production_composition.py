"""Milestone 3 must not change production authorization: it stays DenyAllPolicyEngine."""

import json
import os
import subprocess
import sys
from pathlib import Path
from secrets import token_urlsafe

import pytest

import miku.server_cli
from miku.app import create_policy_engine
from miku.authorization.service import ToolExecutor
from miku.config import Settings
from miku.policy.deny import DenyAllPolicyEngine


def test_app_composition_selects_deny_all():
    assert type(create_policy_engine()) is DenyAllPolicyEngine


def test_executor_default_is_deny_all():
    class Workspace:
        workspace_id = "test-workspace"

    executor = ToolExecutor(Workspace())  # type: ignore[arg-type]
    assert type(executor._policy) is DenyAllPolicyEngine


def test_configuration_cannot_select_a_policy_engine():
    names = {name.lower() for name in Settings.model_fields}
    assert not any("policy" in name or "cedar" in name or "auth" in name for name in names)


def test_production_entry_points_do_not_import_cedar():
    script = (
        "import sys, miku.app, miku.server_cli, miku.gateway.server, miku.authorization.service;"
        "print(json.dumps(sorted(m for m in sys.modules if 'cedar' in m)))"
    )
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    result = subprocess.run(
        [sys.executable, "-c", "import json;" + script],
        capture_output=True,
        text=True,
        env=environment,
        timeout=60,
        check=True,
    )
    assert json.loads(result.stdout) == []


def test_server_cli_composes_deny_all(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    captured: list[object] = []

    class RecordingExecutor(ToolExecutor):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            captured.append(self._policy)

    monkeypatch.setattr(miku.server_cli, "ToolExecutor", RecordingExecutor)
    monkeypatch.setattr(miku.server_cli.uvicorn, "run", lambda *args, **kwargs: None)
    config = tmp_path / "miku.toml"
    config.write_text(
        "\n".join(
            [
                f'workspace_root = "{(tmp_path / "workspace").as_posix()}"',
                f'state_dir = "{(tmp_path / "state").as_posix()}"',
                f'mcp_bearer_token = "{token_urlsafe(32)}"',
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["miku-server", "--config", str(config)])
    assert miku.server_cli.main() == 0
    assert len(captured) == 1
    assert type(captured[0]) is DenyAllPolicyEngine


def test_no_runtime_switch_mentions_cedar():
    source = Path(miku.server_cli.__file__).read_text(encoding="utf-8")
    source += Path(sys.modules["miku.app"].__file__).read_text(encoding="utf-8")
    assert "cedar" not in source.lower()
    assert "environ" not in source and "getenv" not in source
