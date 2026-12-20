"""M4.6.1 policy configuration surface: parsing, consistency, resolution.

These tests cover inert configuration data only. Nothing here enables an engine;
the composition regressions live in tests/security/test_production_composition.py.
"""

from pathlib import Path

import pytest
from pydantic import ValidationError

from miku.config import Settings, load_settings


def test_policy_fields_default_to_absent(tmp_path):
    settings = Settings(workspace_root=tmp_path / "ws", state_dir=tmp_path / "st")
    assert settings.policy_policies_path is None
    assert settings.policy_schema_path is None


def test_toml_without_policy_fields_loads_unchanged(tmp_path):
    config = tmp_path / "config.toml"
    config.write_text('workspace_root = "workspace"\nstate_dir = "state"\n', encoding="utf-8")
    settings = load_settings(config)
    assert settings.policy_policies_path is None
    assert settings.policy_schema_path is None
    assert settings.workspace_root == tmp_path / "workspace"


def test_valid_policies_only_configuration(tmp_path):
    policies = tmp_path / "policies.cedar"
    config = tmp_path / "config.toml"
    config.write_text(f'policy_policies_path = "{policies.as_posix()}"\n', encoding="utf-8")
    settings = load_settings(config)
    assert settings.policy_policies_path == policies
    # An absent schema path means the packaged Miku schema at composition time.
    assert settings.policy_schema_path is None


def test_valid_full_policy_configuration(tmp_path):
    policies = tmp_path / "policies.cedar"
    schema = tmp_path / "schema.cedarschema"
    settings = Settings(
        workspace_root=tmp_path / "ws",
        state_dir=tmp_path / "st",
        policy_policies_path=policies,
        policy_schema_path=schema,
    )
    assert settings.policy_policies_path == policies
    assert settings.policy_schema_path == schema


def test_relative_policy_paths_resolve_against_config_parent(tmp_path):
    config = tmp_path / "config.toml"
    config.write_text(
        'policy_policies_path = "bundle/policies.cedar"\n'
        'policy_schema_path = "bundle/schema.cedarschema"\n',
        encoding="utf-8",
    )
    settings = load_settings(config)
    assert settings.policy_policies_path == tmp_path / "bundle" / "policies.cedar"
    assert settings.policy_schema_path == tmp_path / "bundle" / "schema.cedarschema"


def test_schema_without_policies_is_rejected(tmp_path):
    with pytest.raises(ValidationError, match="requires a policies path"):
        Settings(
            workspace_root=tmp_path / "ws",
            state_dir=tmp_path / "st",
            policy_schema_path=tmp_path / "schema.cedarschema",
        )


def test_identical_schema_and_policies_paths_are_rejected(tmp_path):
    same = tmp_path / "same.cedar"
    with pytest.raises(ValidationError, match="distinct"):
        Settings(
            workspace_root=tmp_path / "ws",
            state_dir=tmp_path / "st",
            policy_policies_path=same,
            policy_schema_path=same,
        )


def test_relative_policy_paths_in_direct_construction_are_rejected(tmp_path):
    with pytest.raises(ValidationError, match="must be absolute"):
        Settings(
            workspace_root=tmp_path / "ws",
            state_dir=tmp_path / "st",
            policy_policies_path=Path("relative/policies.cedar"),
        )


@pytest.mark.parametrize("location", ["workspace", "state"])
def test_policy_files_must_not_lie_inside_data_locations(tmp_path, location):
    anchor = tmp_path / location
    with pytest.raises(ValidationError, match="must not lie inside"):
        Settings(
            workspace_root=tmp_path / "workspace",
            state_dir=tmp_path / "state",
            policy_policies_path=anchor / "policies.cedar",
        )


def test_policy_path_errors_do_not_echo_input(tmp_path):
    config = tmp_path / "config.toml"
    config.write_text('policy_schema_path = "SECRET_CANARY_schema.cedarschema"\n', encoding="utf-8")
    from miku.config import ConfigurationError

    with pytest.raises(ConfigurationError) as error:
        load_settings(config)
    assert "SECRET_CANARY" not in str(error.value)
