"""M4.3 operator session and CLI tests: expiry, boot binding, disable, provisioning."""

import subprocess
import sys
import uuid
from secrets import token_urlsafe

import pytest

from miku.control_api.auth import AuthError, AuthFailure, LoginRateLimiter, authenticate, login
from miku.domain.operators import OPERATOR_SESSION_IDLE_MS, credential_digest
from miku.storage.repositories import disable_operator, get_operator
from tests.control.support import composition
from tests.windows_acl_support import write_private_config


@pytest.fixture()
def env(tmp_path):
    case, boot, registry, service, credentials = composition(tmp_path)
    yield case, boot, credentials
    case.close()


def _operator_id(case, credential: str) -> str:
    conn = case.store.connect(read_only=True)
    try:
        row = conn.execute(
            "SELECT operator_id FROM operators WHERE credential_hash = ?",
            (credential_digest(credential),),
        ).fetchone()
        return str(row[0])
    finally:
        conn.close()


def test_session_idle_and_absolute_expiry(env):
    case, boot, credentials = env
    outcome = login(
        case.store,
        credential=credentials["viewer"][1],
        boot_id=boot.boot_id,
        limiter=LoginRateLimiter(),
    )
    auth = authenticate(case.store, token=outcome.session_token, boot_id=boot.boot_id)
    assert auth.roles == 1
    # Idle: advancing past 15 idle minutes expires the session.
    case.clock.advance(OPERATOR_SESSION_IDLE_MS + 1)
    with pytest.raises(AuthError):
        authenticate(case.store, token=outcome.session_token, boot_id=boot.boot_id)
    conn = case.store.connect(read_only=True)
    expired = conn.execute(
        "SELECT count(*) FROM audit_events WHERE event_type = 'operator_session_expired'"
    ).fetchone()[0]
    conn.close()
    assert expired == 1
    # Absolute: a fresh session dies after 8 hours regardless of activity.
    second = login(
        case.store,
        credential=credentials["viewer"][1],
        boot_id=boot.boot_id,
        limiter=LoginRateLimiter(),
    )
    case.clock.advance(8 * 60 * 60 * 1000 + 1)
    with pytest.raises(AuthError):
        authenticate(case.store, token=second.session_token, boot_id=boot.boot_id)


def test_session_bound_to_boot(env):
    case, boot, credentials = env
    outcome = login(
        case.store,
        credential=credentials["viewer"][1],
        boot_id=boot.boot_id,
        limiter=LoginRateLimiter(),
    )
    with pytest.raises(AuthError):
        authenticate(case.store, token=outcome.session_token, boot_id=str(uuid.uuid4()))


def test_disabled_operator_rejected_and_sessions_revoked(env):
    case, boot, credentials = env
    outcome = login(
        case.store,
        credential=credentials["approver"][1],
        boot_id=boot.boot_id,
        limiter=LoginRateLimiter(),
    )
    operator_id = _operator_id(case, credentials["approver"][1])
    revoked = disable_operator(case.store, operator_id=operator_id)
    assert revoked == 1
    with pytest.raises(AuthError):
        authenticate(case.store, token=outcome.session_token, boot_id=boot.boot_id)
    # And the disabled operator can never log in again.
    with pytest.raises(AuthError) as caught:
        login(
            case.store,
            credential=credentials["approver"][1],
            boot_id=boot.boot_id,
            limiter=LoginRateLimiter(),
        )
    assert caught.value.code is AuthFailure.OPERATOR_DISABLED


def test_login_success_audited(env):
    case, boot, credentials = env
    login(
        case.store,
        credential=credentials["auditor"][1],
        boot_id=boot.boot_id,
        limiter=LoginRateLimiter(),
    )
    conn = case.store.connect(read_only=True)
    count = conn.execute(
        "SELECT count(*) FROM audit_events WHERE event_type = 'operator_login_succeeded'"
    ).fetchone()[0]
    conn.close()
    assert count == 1


def test_operator_cli_add_and_disable(tmp_path):
    """The real CLI end to end: provision prints once, store holds only the digest."""

    case, boot, registry, service, credentials = composition(tmp_path)
    case.close()  # the CLI must acquire the instance lock: gateway stopped
    config = tmp_path / "config.toml"
    write_private_config(
        config,
        f'mcp_bearer_token = "{token_urlsafe(32)}"\n'
        f'workspace_root = "{str(case.root).replace(chr(92), "/")}"\n'
        f'state_dir = "{str(case.state_dir).replace(chr(92), "/")}"\n',
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "miku.operator_cli",
            "--config",
            str(config),
            "add",
            "--name",
            "cli-op",
            "--roles",
            "approver,auditor",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    credential = next(
        line.split("credential: ")[1]
        for line in result.stdout.splitlines()
        if line.startswith("credential: op1_")
    )
    assert credential.startswith("op1_") and len(credential) == 47
    # The plaintext credential is nowhere in the database file.
    db_bytes = (case.state_dir / "miku.sqlite3").read_bytes()
    assert credential.encode() not in db_bytes
    # The operator exists with the union of exactly the given roles.
    from miku.storage.database import open_store

    store = open_store(case.state_dir)
    try:
        operator_id = result.stdout.splitlines()[0].split("operator_id: ")[1]
        row = get_operator(store, operator_id=operator_id)
        assert row is not None and row.roles == (2 | 4) and row.display_name == "cli-op"
        # Disable through the CLI in a second invocation.
    finally:
        store.close()
    again = subprocess.run(
        [
            sys.executable,
            "-m",
            "miku.operator_cli",
            "--config",
            str(config),
            "disable",
            "--id",
            operator_id,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert again.returncode == 0, again.stderr
    assert "operator disabled" in again.stdout


def test_provisioning_while_gateway_running_refused(tmp_path):
    case, boot, registry, service, credentials = composition(tmp_path)
    # The store is open (gateway running): the CLI must fail to take the lock.
    config = tmp_path / "config.toml"
    write_private_config(
        config,
        f'mcp_bearer_token = "{token_urlsafe(32)}"\n'
        f'workspace_root = "{str(case.root).replace(chr(92), "/")}"\n'
        f'state_dir = "{str(case.state_dir).replace(chr(92), "/")}"\n',
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "miku.operator_cli",
            "--config",
            str(config),
            "add",
            "--name",
            "blocked",
            "--roles",
            "viewer",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 2
    assert "running" in result.stderr
    case.close()
