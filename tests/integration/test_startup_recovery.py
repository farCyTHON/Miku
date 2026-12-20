"""Startup-order integration tests for M4.5 recovery."""

import sys
from secrets import token_urlsafe

import pytest

if sys.platform != "win32":
    pytest.skip("startup recovery integration requires Windows", allow_module_level=True)

import miku.server_cli as server_cli
from miku.authorization.recovery import RecoveryError, RecoveryFailure
from tests.windows_acl_support import write_private_config


def write_server_config(tmp_path):
    config = tmp_path / "server.toml"
    token = token_urlsafe(32)
    write_private_config(
        config,
        f'workspace_root = "workspace"\nstate_dir = "state"\nmcp_bearer_token = "{token}"\n',
    )
    return config


def run_main(monkeypatch, config):
    monkeypatch.setattr(
        sys,
        "argv",
        ["miku-server", "--config", str(config)],
    )
    return server_cli.main()


def test_recovery_completes_before_uvicorn_listener_starts(tmp_path, monkeypatch):
    config = write_server_config(tmp_path)
    order = []

    def recovery(store, workspace, boot, **_kwargs):
        order.append("recovery")

    def uvicorn_run(*args, **kwargs):
        order.append("uvicorn")

    monkeypatch.setattr(server_cli, "recover_interrupted_boot", recovery)
    monkeypatch.setattr(server_cli.uvicorn, "run", uvicorn_run)

    assert run_main(monkeypatch, config) == 0
    assert order == ["recovery", "uvicorn"]


def test_recovery_failure_prevents_listener_startup(tmp_path, monkeypatch):
    config = write_server_config(tmp_path)
    called = []

    def failing_recovery(store, workspace, boot, **_kwargs):
        raise RecoveryError(RecoveryFailure.WORKSPACE_UNAVAILABLE)

    def uvicorn_run(*args, **kwargs):
        called.append("uvicorn")

    monkeypatch.setattr(server_cli, "recover_interrupted_boot", failing_recovery)
    monkeypatch.setattr(server_cli.uvicorn, "run", uvicorn_run)

    assert run_main(monkeypatch, config) == 2
    assert called == []


def migrated_v1_state(tmp_path, monkeypatch):
    """The config's state dir holding a real schema-v1 store with chained events."""
    from tests.storage.test_post_migration_chain import make_v1_store

    make_v1_store(tmp_path / "state", monkeypatch)


def record_startup_order(monkeypatch, order, *, fail_post_migration=False):
    import miku.storage.database as dbmod
    from miku.audit import chain as audit_chain

    original_verify = audit_chain.verify_chain
    original_apply = dbmod._apply_migration
    original_integrity = server_cli.verify_startup_integrity
    original_app = server_cli.create_starlette_app

    def verify(conn):
        order.append("verify_chain")
        if fail_post_migration and "apply_migration_2" in order:
            raise audit_chain.ChainVerificationError(
                1, audit_chain.ChainFailure.EVENT_HASH_MISMATCH
            )
        return original_verify(conn)

    def apply(conn, version, name, now_ms):
        order.append(f"apply_migration_{version}")
        return original_apply(conn, version, name, now_ms)

    async def integrity(*args, **kwargs):
        order.append("startup_integrity")
        return await original_integrity(*args, **kwargs)

    def recovery(store, workspace, boot, **_kwargs):
        order.append("recovery")

    def app(*args, **kwargs):
        order.append("create_app")
        return original_app(*args, **kwargs)

    def uvicorn_run(*args, **kwargs):
        order.append("uvicorn")

    monkeypatch.setattr(audit_chain, "verify_chain", verify)
    monkeypatch.setattr(dbmod, "_apply_migration", apply)
    monkeypatch.setattr(server_cli, "verify_startup_integrity", integrity)
    monkeypatch.setattr(server_cli, "recover_interrupted_boot", recovery)
    monkeypatch.setattr(server_cli, "create_starlette_app", app)
    monkeypatch.setattr(server_cli.uvicorn, "run", uvicorn_run)


def test_migrated_store_startup_order_verifies_chain_after_migration(tmp_path, monkeypatch):
    """M4.5-001/RA-1: verify → migrate → verify in-tx → verify committed → integrity
    → recovery → listener."""
    config = write_server_config(tmp_path)
    migrated_v1_state(tmp_path, monkeypatch)
    order = []
    record_startup_order(monkeypatch, order)

    assert run_main(monkeypatch, config) == 0
    assert order == [
        "verify_chain",
        "apply_migration_2",
        "apply_migration_3",
        "apply_migration_4",
        "verify_chain",
        "verify_chain",
        "startup_integrity",
        "recovery",
        "create_app",
        "uvicorn",
    ]


def test_post_migration_chain_failure_aborts_before_any_listener(tmp_path, monkeypatch):
    config = write_server_config(tmp_path)
    migrated_v1_state(tmp_path, monkeypatch)
    order = []
    record_startup_order(monkeypatch, order, fail_post_migration=True)

    assert run_main(monkeypatch, config) == 2
    assert order == [
        "verify_chain",
        "apply_migration_2",
        "apply_migration_3",
        "apply_migration_4",
        "verify_chain",
    ]
    for later in ("startup_integrity", "recovery", "create_app", "uvicorn"):
        assert later not in order


def test_truncating_migration_aborts_startup_before_any_listener(tmp_path, monkeypatch):
    """RA-1: a migration that drops the newest audit events never commits and the
    gateway exits before integrity verification, recovery, the app or uvicorn."""
    from tests.storage.test_post_migration_chain import (
        TRUNCATE_LAST_TWO,
        applied_versions,
        extra_migration,
    )

    config = write_server_config(tmp_path)
    migrated_v1_state(tmp_path, monkeypatch)
    order = []
    record_startup_order(monkeypatch, order)

    with extra_migration(TRUNCATE_LAST_TWO):
        assert run_main(monkeypatch, config) == 2

    for later in ("startup_integrity", "recovery", "create_app", "uvicorn"):
        assert later not in order
    assert applied_versions(tmp_path / "state") == [1]


def test_durable_checkpoint_mismatch_keeps_every_restart_offline(tmp_path, monkeypatch):
    """RA-1: after a post-commit identity failure, consecutive gateway starts keep
    refusing; the shortened chain is never accepted and no listener starts."""
    from miku.storage.database import open_store
    from miku.storage.errors import StoreError
    from tests.storage.test_post_migration_chain import (
        checkpoint,
        instrument,
        truncate_tail,
    )

    config = write_server_config(tmp_path)
    migrated_v1_state(tmp_path, monkeypatch)
    state = tmp_path / "state"

    def on_verify(n, conn, original):
        if n == 3:
            truncate_tail(state, keep=3)
        return None

    instrument(monkeypatch, [], on_verify=on_verify)
    with pytest.raises(StoreError):
        open_store(state)
    monkeypatch.undo()
    expected = checkpoint(state)
    assert expected is not None and expected.startswith("5:")

    for _ in range(2):
        order = []
        record_startup_order(monkeypatch, order)
        assert run_main(monkeypatch, config) == 2
        monkeypatch.undo()
        for later in ("startup_integrity", "recovery", "create_app", "uvicorn"):
            assert later not in order
    assert checkpoint(state) == expected
