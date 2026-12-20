import json
import os
import subprocess
import sys

from tests.windows_acl_support import secure_private_file, write_private_config


def run_cli(directory, *args):
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    environment.pop("PYTHONHOME", None)
    environment["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "miku", *args],
        cwd=directory,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )


def test_installed_command_reports_inactive_foundation_without_creating_data(tmp_path):
    result = run_cli(tmp_path)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "status": "foundation_only",
        "policy": "deny_all",
        "execution_enabled": False,
    }
    assert json.loads(result.stderr)["event"] == "application_started"
    assert list(tmp_path.iterdir()) == []


def test_invalid_config_stops_startup_without_leaking_values(tmp_path):
    config = tmp_path / "config.toml"
    write_private_config(config, 'host = "SECRET_CANARY"\n')
    result = run_cli(tmp_path, "--config", str(config))
    assert result.returncode == 2
    assert result.stdout == ""
    assert "SECRET_CANARY" not in result.stderr
    assert json.loads(result.stderr)["event"] == "configuration_rejected"
    assert list(tmp_path.iterdir()) == [config]


def test_explicit_missing_config_fails_closed(tmp_path):
    result = run_cli(tmp_path, "--config", str(tmp_path / "missing.toml"))
    assert result.returncode == 2
    assert result.stdout == ""
    assert json.loads(result.stderr)["event"] == "configuration_rejected"


def run_server_cli(directory, *args):
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    environment.pop("PYTHONHOME", None)
    environment["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "from miku.server_cli import main; raise SystemExit(main())",
            *args,
        ],
        cwd=directory,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )


def test_mcp_server_requires_explicit_high_entropy_bearer_token(tmp_path):
    config = tmp_path / "server.toml"
    write_private_config(config, 'workspace_root = "workspace"\nstate_dir = "state"\n')
    result = run_server_cli(tmp_path, "--config", str(config))
    assert result.returncode == 2
    assert result.stdout == ""
    assert json.loads(result.stderr)["event"] == "configuration_rejected"

    write_private_config(
        config,
        'workspace_root = "workspace"\nstate_dir = "state"\nmcp_bearer_token = "short"\n',
    )
    result = run_server_cli(tmp_path, "--config", str(config))
    assert result.returncode == 2
    assert "short" not in result.stderr
    assert json.loads(result.stderr)["event"] == "configuration_rejected"


def write_policy_for_cli(tmp_path):
    policies = tmp_path / "policies.cedar"
    policies.write_text(
        'permit (principal == Agent::"demo-agent", action == Action::"list_files",'
        ' resource == Workspace::"demo-workspace");\n',
        encoding="utf-8",
    )
    secure_private_file(policies)
    return policies


def test_status_command_reports_cedar_posture_with_revision(tmp_path):
    config = tmp_path / "config.toml"
    policies = write_policy_for_cli(tmp_path)
    write_private_config(config, f'policy_policies_path = "{policies.as_posix()}"\n')
    result = run_cli(tmp_path, "--config", str(config))
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    assert output["status"] == "policy_active"
    assert output["policy"] == "cedar"
    assert output["policy_revision"].startswith("sha256:")
    assert output["execution_enabled"] is True
    assert output["control_plane"] == "loopback_only"


def test_status_command_deny_all_and_invalid_posture_carry_no_control_plane_field(tmp_path):
    """U3 resolution: the control-plane posture field exists only where the
    composition can exist. Deny-all and invalid-policy outputs keep their exact
    pre-M4.7 shapes — no field, no ambiguity, no weakened contract."""
    result = run_cli(tmp_path)
    assert result.returncode == 0, result.stderr
    deny_all = json.loads(result.stdout)
    assert deny_all == {
        "status": "foundation_only",
        "policy": "deny_all",
        "execution_enabled": False,
    }
    assert "control_plane" not in deny_all


def test_status_command_reports_invalid_policy_safely(tmp_path):
    config = tmp_path / "config.toml"
    policies = tmp_path / "policies.cedar"
    policies.write_text("not valid cedar {{{\n", encoding="utf-8")
    secure_private_file(policies)
    write_private_config(config, f'policy_policies_path = "{policies.as_posix()}"\n')
    result = run_cli(tmp_path, "--config", str(config))
    assert result.returncode == 2
    output = json.loads(result.stdout)
    assert output == {"status": "error", "policy": "policy_invalid", "execution_enabled": False}
    assert str(policies) not in result.stderr


def test_status_command_missing_policy_file_is_error_posture(tmp_path):
    config = tmp_path / "config.toml"
    write_private_config(
        config,
        f'policy_policies_path = "{(tmp_path / "absent.cedar").as_posix()}"\n',
    )
    result = run_cli(tmp_path, "--config", str(config))
    assert result.returncode == 2
    assert json.loads(result.stdout)["policy"] == "policy_invalid"
