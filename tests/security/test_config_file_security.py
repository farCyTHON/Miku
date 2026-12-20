"""AUD-06: ``miku-server`` refuses a configuration file other accounts can access.

The file holds the MCP bearer token. These tests use real NTFS ACLs set with
``icacls`` on real files; only the foreign-owner case is simulated (changing an
owner to another account needs a privilege ordinary test processes lack).
"""

import os
import subprocess
import sys
from pathlib import Path
from secrets import token_urlsafe

import pytest

from miku import config as config_module
from miku import server_cli
from miku.config import (
    MAX_CONFIG_FILE_BYTES,
    ConfigurationError,
    load_private_settings,
    read_private_config_bytes,
)
from tests.windows_acl_support import (
    secure_private_directory_for_inheritance,
    secure_private_file,
    write_private_config,
)

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows ACL semantics")

EVERYONE = "*S-1-1-0"
USERS = "*S-1-5-32-545"
AUTHENTICATED_USERS = "*S-1-5-11"
FOREIGN_OWNER = "S-1-5-21-1111111111-2222222222-3333333333-1099"


def _icacls(path: Path, *arguments: str) -> None:
    result = subprocess.run(["icacls", str(path), *arguments], capture_output=True, check=False)
    assert result.returncode == 0, result.stdout


def _write_config(directory: Path, token: str | None = None) -> tuple[Path, str]:
    """A secured configuration: fixtures must never depend on inherited temp ACLs.

    On a workstation the temp tree grants the user explicitly, but CI runner
    profiles may not — several tests below exercise validation stages ordered
    after the permission check, so their files must be genuinely private.
    """
    token = token if token is not None else token_urlsafe(32)
    path = directory / "miku.toml"
    write_private_config(
        path,
        f'workspace_root = "workspace"\nstate_dir = "state"\nmcp_bearer_token = "{token}"\n',
    )
    return path, token


def _private(path: Path) -> None:
    secure_private_file(path)


def _code(path: Path) -> str | None:
    with pytest.raises(ConfigurationError) as caught:
        load_private_settings(path)
    # The public message is fixed: no path, no token, no native text.
    assert str(caught.value) == "Configuration is unavailable or invalid"
    return caught.value.code


# --- legitimate private setups keep working ---------------------------------


def test_explicitly_private_file_loads(tmp_path):
    path, token = _write_config(tmp_path)
    _private(path)
    settings = load_private_settings(path)
    assert settings.mcp_bearer_token is not None
    assert settings.mcp_bearer_token.get_secret_value() == token
    assert settings.workspace_root == tmp_path / "workspace"


def test_file_inheriting_compliant_parent_entries_loads(tmp_path):
    """Inherited entries are accepted when their trustees are restricted.

    The machine's own temp tree is not evidence either way — a workstation
    profile grants the user while a provisioned CI profile may not — so the
    parent is secured with inheritable entries and the file inside is left
    completely untouched, proving acceptance comes from compliant inheritance
    rather than explicit per-file grants or machine posture.
    """
    directory = tmp_path / "operator-private"
    directory.mkdir()
    secure_private_directory_for_inheritance(directory)
    token = token_urlsafe(32)
    path = directory / "miku.toml"
    path.write_text(
        f'workspace_root = "workspace"\nstate_dir = "state"\nmcp_bearer_token = "{token}"\n',
        encoding="utf-8",
    )
    settings = load_private_settings(path)
    assert settings.mcp_bearer_token is not None
    assert settings.mcp_bearer_token.get_secret_value() == token


def test_relative_path_is_accepted_and_resolved_without_following_links(tmp_path, monkeypatch):
    path, _token = _write_config(tmp_path)
    monkeypatch.chdir(tmp_path)
    assert load_private_settings(Path("miku.toml")).state_dir == tmp_path / "state"


# --- other accounts with access: refused ------------------------------------


@pytest.mark.parametrize("trustee", [EVERYONE, USERS, AUTHENTICATED_USERS])
@pytest.mark.parametrize("right", ["R", "F"])
def test_file_readable_by_other_principals_is_refused(tmp_path, trustee, right):
    path, _token = _write_config(tmp_path)
    _private(path)
    _icacls(path, "/grant", f"{trustee}:{right}")
    assert _code(path) == "config_file_permissions"


def test_deny_entries_are_not_accepted_as_protection(tmp_path):
    """Only allow entries for trusted principals pass; a deny ACE fails closed."""
    path, _token = _write_config(tmp_path)
    _private(path)
    _icacls(path, "/deny", f"{EVERYONE}:W")
    try:
        assert _code(path) == "config_file_permissions"
    finally:
        _icacls(path, "/remove:d", EVERYONE)


def test_foreign_owned_file_is_refused_despite_a_private_dacl(tmp_path, monkeypatch):
    from miku.storage import _win32

    path, _token = _write_config(tmp_path)
    _private(path)
    real = _win32._string_sid
    calls = {"count": 0}

    def render(address: int) -> str:
        # Rendering order: current user, object owner, then each ACE trustee.
        calls["count"] += 1
        return FOREIGN_OWNER if calls["count"] == 2 else real(address)

    monkeypatch.setattr(_win32, "_string_sid", render)
    assert _code(path) == "config_file_permissions"


# --- file type and redirection ----------------------------------------------


def test_missing_file_is_refused(tmp_path):
    assert _code(tmp_path / "absent.toml") == "config_file_missing"


def test_directory_is_refused(tmp_path):
    target = tmp_path / "miku.toml"
    target.mkdir()
    assert _code(target) == "config_file_type"


def test_symlink_to_a_private_file_is_refused(tmp_path):
    real, _token = _write_config(tmp_path)
    _private(real)
    link = tmp_path / "link.toml"
    try:
        os.symlink(real, link)
    except OSError:
        pytest.skip("creating symbolic links requires a privilege this account lacks")
    assert _code(link) == "config_file_reparse"


def test_oversized_file_is_refused_before_parsing(tmp_path):
    path = tmp_path / "miku.toml"
    path.write_bytes(b"#" * (MAX_CONFIG_FILE_BYTES + 1))
    # Secured so the size check — ordered after the permission check — is what fires.
    secure_private_file(path)
    assert _code(path) == "config_file_size"


# --- check/read replacement races -------------------------------------------


def test_object_swapped_between_validation_and_open_is_refused(tmp_path, monkeypatch):
    """The opened object must be the validated one (volume + file index)."""
    path, _token = _write_config(tmp_path)
    decoy = tmp_path / "decoy.toml"
    decoy.write_text("x = 1\n", encoding="utf-8")
    real = config_module._lstat
    calls = {"count": 0}

    def swapped(candidate: Path) -> os.stat_result:
        calls["count"] += 1
        return real(decoy) if calls["count"] == 1 else real(candidate)

    monkeypatch.setattr(config_module, "_lstat", swapped)
    assert _code(path) == "config_file_substituted"


def test_path_repointed_after_the_read_is_refused(tmp_path, monkeypatch):
    path, _token = _write_config(tmp_path)
    decoy = tmp_path / "decoy.toml"
    decoy.write_text("x = 1\n", encoding="utf-8")
    real = config_module._lstat
    calls = {"count": 0}

    def repointed(candidate: Path) -> os.stat_result:
        calls["count"] += 1
        return real(decoy) if calls["count"] == 2 else real(candidate)

    monkeypatch.setattr(config_module, "_lstat", repointed)
    assert _code(path) == "config_file_substituted"


def test_permissions_loosened_during_the_read_are_refused(tmp_path, monkeypatch):
    path, _token = _write_config(tmp_path)
    answers = iter([True, False])
    monkeypatch.setattr(config_module, "_is_private", lambda candidate: next(answers))
    assert _code(path) == "config_file_permissions"


def test_nothing_is_parsed_from_a_refused_file(tmp_path, monkeypatch):
    path, _token = _write_config(tmp_path)
    _private(path)
    _icacls(path, "/grant", f"{EVERYONE}:R")

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("TOML must not be parsed before validation passes")

    monkeypatch.setattr(config_module.tomllib, "loads", forbidden)
    assert _code(path) == "config_file_permissions"


def test_non_absolute_low_level_input_is_refused(tmp_path):
    with pytest.raises(ConfigurationError) as caught:
        read_private_config_bytes(Path("miku.toml"))
    assert caught.value.code == "config_file_unreadable"


# --- the production entry point ---------------------------------------------


def _run_server(monkeypatch, config: Path) -> int:
    def must_not_serve(*args: object, **kwargs: object) -> None:
        raise AssertionError("no listener may start for a refused configuration")

    monkeypatch.setattr(server_cli.uvicorn, "run", must_not_serve)
    monkeypatch.setattr(sys, "argv", ["miku-server", "--config", str(config)])
    return server_cli.main()


def test_server_refuses_a_shared_configuration_without_leaking_it(tmp_path, monkeypatch, capsys):
    path, token = _write_config(tmp_path)
    _private(path)
    _icacls(path, "/grant", f"{EVERYONE}:R")
    # No environment variable is consulted; setting plausible ones changes nothing.
    for name in ("MIKU_ALLOW_INSECURE_CONFIG", "MIKU_SKIP_CONFIG_ACL", "MIKU_CONFIG_INSECURE"):
        monkeypatch.setenv(name, "1")

    assert _run_server(monkeypatch, path) == 2

    output = capsys.readouterr()
    text = output.out + output.err
    assert '"event":"configuration_rejected"' in text
    assert '"reason_code":"config_file_permissions"' in text
    assert token not in text
    assert str(tmp_path) not in text and tmp_path.name not in text
    # Nothing from the file was acted on: no state store, no workspace.
    assert not (tmp_path / "state").exists()
    assert not (tmp_path / "workspace").exists()


def test_server_cli_has_no_bypass_option(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["miku-server", "--help"])
    with pytest.raises(SystemExit):
        server_cli.main()
    options = capsys.readouterr().out
    assert "--config" in options
    for forbidden in ("insecure", "skip", "no-acl", "allow", "unsafe"):
        assert forbidden not in options.lower()
