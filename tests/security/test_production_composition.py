"""Production composition invariants — ADR-055 successors to the ADR-022 suite.

ADR-022 (production stays deny-all) was deliberately superseded by ADR-055 in
M4.6.2: Cedar may compose in production only with the full durable-audit gate,
only from explicit valid operator configuration. This suite pins the new
invariants; nothing from the old suite was dropped without a successor at least
as strong.
"""

import sys
from pathlib import Path
from secrets import token_urlsafe

import pytest

import miku.app
import miku.server_cli
from miku.authorization.deferred import DeferredPermitGate
from miku.authorization.service import ToolExecutor
from miku.config import Settings
from miku.policy.deny import DenyAllPolicyEngine
from tests.windows_acl_support import secure_private_file, write_private_config


def test_executor_default_is_deny_all():
    class Workspace:
        workspace_id = "test-workspace"

    executor = ToolExecutor(Workspace())  # type: ignore[arg-type]
    assert type(executor._policy) is DenyAllPolicyEngine


def test_configuration_surface_is_only_inert_paths():
    """No enablement switch exists anywhere in Settings — only the path pair."""
    names = {name.lower() for name in Settings.model_fields}
    forbidden_prefixes = ("enable", "disable", "use_cedar", "policy_engine", "auth")
    assert not any(any(prefix in name for prefix in forbidden_prefixes) for name in names), names
    policy_fields = {name for name in names if "policy" in name or "cedar" in name}
    assert policy_fields == {"policy_policies_path", "policy_schema_path"}
    import typing

    for field_name in policy_fields:
        annotation = Settings.model_fields[field_name].annotation
        assert typing.get_origin(annotation) is typing.Union
        assert type(None) in typing.get_args(annotation)
        assert Settings.model_fields[field_name].default is None


def test_no_environment_or_cli_policy_bypass():
    """Policy selection must be impossible outside explicit TOML configuration."""
    source = Path(miku.server_cli.__file__).read_text(encoding="utf-8")
    source += Path(sys.modules["miku.app"].__file__).read_text(encoding="utf-8")
    assert "environ" not in source and "getenv" not in source


def _write_config(tmp_path: Path, *, policy_lines: list[str] | None = None) -> Path:
    lines = [
        f'workspace_root = "{(tmp_path / "workspace").as_posix()}"',
        f'state_dir = "{(tmp_path / "state").as_posix()}"',
        f'mcp_bearer_token = "{token_urlsafe(32)}"',
    ]
    lines.extend(policy_lines or [])
    config = tmp_path / "miku.toml"
    write_private_config(config, "\n".join(lines) + "\n")
    return config


def _write_valid_policy(tmp_path: Path, workspace_id: str = "demo-workspace") -> Path:
    policies = tmp_path / "policies.cedar"
    policies.write_text(
        f'permit (principal == Agent::"demo-agent", action == Action::"list_files",'
        f' resource == Workspace::"{workspace_id}");\n',
        encoding="utf-8",
    )
    secure_private_file(policies)
    return policies


def _run_server_cli(tmp_path, monkeypatch, config: Path):
    """Drive server_cli.main with the listener stubbed; capture composition."""
    captured: list[tuple[object, object]] = []
    uvicorn_ran: list[bool] = []

    class RecordingExecutor(ToolExecutor):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            captured.append((self._policy, self._permits))

    monkeypatch.setattr(miku.server_cli, "ToolExecutor", RecordingExecutor)
    monkeypatch.setattr(
        miku.server_cli.uvicorn, "run", lambda *args, **kwargs: uvicorn_ran.append(True)
    )
    monkeypatch.setattr(sys, "argv", ["miku-server", "--config", str(config)])
    result = miku.server_cli.main()
    return result, captured, uvicorn_ran


def test_unconfigured_startup_composes_exact_deny_all(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    config = _write_config(tmp_path)
    result, captured, uvicorn_ran = _run_server_cli(tmp_path, monkeypatch, config)
    assert result == 0
    assert len(captured) == 1
    policy, permits = captured[0]
    assert type(policy) is DenyAllPolicyEngine
    assert permits is None
    assert uvicorn_ran == [True]


def test_valid_cedar_startup_composes_engine_and_gate(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    policies = _write_valid_policy(tmp_path)
    config = _write_config(
        tmp_path, policy_lines=[f'policy_policies_path = "{policies.as_posix()}"']
    )
    result, captured, uvicorn_ran = _run_server_cli(tmp_path, monkeypatch, config)
    assert result == 0
    assert len(captured) == 1
    policy, permits = captured[0]
    from miku.policy.cedar import CedarPolicyEngine

    assert type(policy) is CedarPolicyEngine
    # The gate must be present AND initialized — a Cedar-only composition is
    # forbidden absolutely (CRITICAL SECURITY REQUIREMENT).
    assert type(permits) is DeferredPermitGate
    assert permits._service is not None
    assert uvicorn_ran == [True]


def test_boot_row_records_cedar_revision(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    policies = _write_valid_policy(tmp_path)
    config = _write_config(
        tmp_path, policy_lines=[f'policy_policies_path = "{policies.as_posix()}"']
    )
    result, _captured, _ran = _run_server_cli(tmp_path, monkeypatch, config)
    assert result == 0
    from miku.policy.bundle_files import read_validated_policy_files
    from miku.policy.cedar import CedarPolicyBundle, CedarPolicyEngine, default_schema_text
    from miku.storage.database import open_store

    validated = read_validated_policy_files(policies)
    bundle = CedarPolicyBundle(
        schema_text=default_schema_text(), policies_text=validated.policies_text
    )
    expected = CedarPolicyEngine(bundle, workspace_ids={"demo-workspace"}).revision
    store = open_store(tmp_path / "state")
    try:
        conn = store.connect(read_only=True)
        try:
            rows = conn.execute("SELECT policy_revision FROM boots").fetchall()
        finally:
            conn.close()
    finally:
        store.close()
    assert len(rows) == 1
    assert rows[0][0] == expected
    assert rows[0][0].startswith("sha256:")


def test_deny_all_boot_row_records_sentinel_revision(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    from miku.policy.deny import DENY_ALL_POLICY_REVISION
    from miku.storage.database import open_store

    config = _write_config(tmp_path)
    result, _captured, _ran = _run_server_cli(tmp_path, monkeypatch, config)
    assert result == 0
    store = open_store(tmp_path / "state")
    try:
        conn = store.connect(read_only=True)
        try:
            rows = conn.execute("SELECT policy_revision FROM boots").fetchall()
        finally:
            conn.close()
    finally:
        store.close()
    assert len(rows) == 1
    assert rows[0][0] == DENY_ALL_POLICY_REVISION


def test_missing_policy_file_refuses_startup_before_listener(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    config = _write_config(
        tmp_path,
        policy_lines=[f'policy_policies_path = "{(tmp_path / "absent.cedar").as_posix()}"'],
    )
    result, captured, uvicorn_ran = _run_server_cli(tmp_path, monkeypatch, config)
    assert result == 2
    assert captured == []
    assert uvicorn_ran == []


def test_invalid_cedar_syntax_refuses_startup_before_listener(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    policies = tmp_path / "policies.cedar"
    policies.write_text("this is not cedar syntax at all {{{\n", encoding="utf-8")
    secure_private_file(policies)
    config = _write_config(
        tmp_path, policy_lines=[f'policy_policies_path = "{policies.as_posix()}"']
    )
    result, captured, uvicorn_ran = _run_server_cli(tmp_path, monkeypatch, config)
    assert result == 2
    assert captured == []
    assert uvicorn_ran == []


def test_unknown_workspace_in_policy_refuses_startup(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    policies = tmp_path / "policies.cedar"
    policies.write_text(
        'permit (principal == Agent::"demo-agent", action == Action::"list_files",'
        ' resource == Workspace::"somebody-elses-workspace");\n',
        encoding="utf-8",
    )
    secure_private_file(policies)
    config = _write_config(
        tmp_path, policy_lines=[f'policy_policies_path = "{policies.as_posix()}"']
    )
    result, captured, uvicorn_ran = _run_server_cli(tmp_path, monkeypatch, config)
    assert result == 2
    assert captured == []
    assert uvicorn_ran == []


def test_gate_initialized_before_listener_starts(tmp_path, monkeypatch):
    """Ordering proof: DeferredPermitGate.initialize completes before uvicorn.run."""
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    policies = _write_valid_policy(tmp_path)
    config = _write_config(
        tmp_path, policy_lines=[f'policy_policies_path = "{policies.as_posix()}"']
    )
    order: list[str] = []
    original_initialize = DeferredPermitGate.initialize

    def recording_initialize(self, service):
        order.append("initialize")
        return original_initialize(self, service)

    monkeypatch.setattr(DeferredPermitGate, "initialize", recording_initialize)
    monkeypatch.setattr(
        miku.server_cli.uvicorn, "run", lambda *args, **kwargs: order.append("listener")
    )
    monkeypatch.setattr(sys, "argv", ["miku-server", "--config", str(config)])
    assert miku.server_cli.main() == 0
    assert order == ["initialize", "listener"]


def test_exactly_one_server_is_constructed(tmp_path, monkeypatch):
    """No probe server exists: the serving instance is the fingerprinted one."""
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    policies = _write_valid_policy(tmp_path)
    config = _write_config(
        tmp_path, policy_lines=[f'policy_policies_path = "{policies.as_posix()}"']
    )
    constructions: list[object] = []
    original = miku.server_cli.create_mcp_server

    def counting_create(executor, settings):
        server = original(executor, settings)
        constructions.append(server)
        return server

    monkeypatch.setattr(miku.server_cli, "create_mcp_server", counting_create)
    monkeypatch.setattr(miku.server_cli.uvicorn, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["miku-server", "--config", str(config)])
    assert miku.server_cli.main() == 0
    assert len(constructions) == 1


def test_control_plane_composed_only_in_cedar_mode():
    """M4.7.1 successor to the retired absence invariant (D1, ADR-056 draft).

    Module-level abstinence died by design: production now composes the control
    plane. What remains invariant and is pinned here: the control application
    and listener are constructed ONLY inside the Cedar+gate branch — the deny-all
    branch contains no control-plane construction, and there is no independent
    configuration switch that could decouple the two.
    """
    source = Path(miku.server_cli.__file__).read_text(encoding="utf-8")
    # Exactly one construction site for each piece — inside the cedar branch.
    assert source.count("create_control_app(") == 1
    assert source.count("ControlPlaneListener(") == 1
    # The deny-all branch: between 'executor = ToolExecutor(workspace)' and the
    # shared server construction, no control-plane code exists.
    deny_branch = source.split("executor = ToolExecutor(workspace)")[1]
    shared_tail = deny_branch.split("create_mcp_server")[0]
    assert "control" not in shared_tail.lower()
    # No independent enablement switch exists anywhere in the configuration surface.
    assert "control_enabled" not in source
    config_source = Path(miku.config.__file__).read_text(encoding="utf-8")
    assert "control_enabled" not in config_source


def test_no_hot_reload_surface():
    """Nothing in production composition watches, reloads, or re-reads policy files."""
    source = Path(miku.server_cli.__file__).read_text(encoding="utf-8")
    assert "reload" not in source.lower()
    # Exactly one validated read entry point exists in the composition.
    assert source.count("read_validated_policy_files(") == 1


def test_engine_never_constructed_without_configuration(tmp_path, monkeypatch):
    """The behavioral successor to the retired no-cedar-import assertion (ADR-055).

    Module-import abstinence died with M4.6.2 by design: production entry points
    legitimately import the policy machinery. What remains invariant, and is
    pinned here directly: without explicit policy configuration, no
    CedarPolicyEngine is ever constructed — the constructor itself is witness.
    """
    if sys.platform != "win32":
        pytest.skip("The handle backend currently supports Windows x64/local NTFS only")
    from miku.policy.cedar import CedarPolicyEngine

    constructions: list[object] = []
    original_init = CedarPolicyEngine.__init__

    def recording_init(self, *args, **kwargs):
        constructions.append(self)
        return original_init(self, *args, **kwargs)

    monkeypatch.setattr(CedarPolicyEngine, "__init__", recording_init)
    config = _write_config(tmp_path)
    result, _captured, _ran = _run_server_cli(tmp_path, monkeypatch, config)
    assert result == 0
    assert constructions == []
