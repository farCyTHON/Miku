"""M4.6.3 Section 4: actual server startup, restart and recovery with a valid
Cedar policy bundle — the production composition, not the executor level alone.

Restart simulation: ``uvicorn.run`` is stubbed to return immediately (no
listener), so ``main()`` completes the full startup, closes the boot cleanly
and returns. Interrupted-boot scenarios are prepared with the genuine permit
composition (real approval admission, real operator approval transaction),
then closed WITHOUT close_boot — exactly the unclean-boot state a crash leaves.
"""

from __future__ import annotations

import sys
from secrets import token_urlsafe

import pytest

if sys.platform != "win32":
    pytest.skip("startup recovery integration requires Windows", allow_module_level=True)

import miku.server_cli as server_cli
from miku.authorization.recovery import RecoveryError, RecoveryFailure
from miku.policy.cedar import CedarPolicyBundle, CedarPolicyEngine, default_schema_text
from miku.storage.database import open_store
from tests.permit_support import permit_case, permit_id_for_approval
from tests.windows_acl_support import secure_private_file, write_private_config

POLICIES_V1 = """permit (
  principal == Agent::"demo-agent",
  action == Action::"write_file",
  resource is File
) when { resource.workspaceId == context.workspaceId };

permit (
  principal == Agent::"demo-agent",
  action == Action::"read_file",
  resource is File
) when { resource.workspaceId == context.workspaceId };
"""

POLICIES_V2 = (
    POLICIES_V1
    + """
permit (
  principal == Agent::"demo-agent",
  action == Action::"list_files",
  resource == Workspace::"demo-workspace"
);
"""
)


def write_config(tmp_path, policies) -> object:
    config = tmp_path / "server.toml"
    write_private_config(
        config,
        'workspace_root = "workspace"\n'
        'state_dir = "state"\n'
        f'mcp_bearer_token = "{token_urlsafe(32)}"\n'
        f'policy_policies_path = "{policies.as_posix()}"\n',
    )
    return config


def write_policies(tmp_path, text: str = POLICIES_V1):
    policies = tmp_path / "policies.cedar"
    policies.write_text(text, encoding="utf-8")
    secure_private_file(policies)
    return policies


def revision_of(text: str) -> str:
    engine = CedarPolicyEngine(
        CedarPolicyBundle(schema_text=default_schema_text(), policies_text=text),
        workspace_ids={"demo-workspace"},
    )
    return engine.revision


# Captured before any test monkeypatches it: probes must wrap the genuine
# function, never a previous probe (monkeypatch reverts only at test end).
REAL_RECOVERY = server_cli.recover_interrupted_boot


def run_main(monkeypatch, config, *, failing_recovery=None):
    events: list[str] = []
    real_recovery = REAL_RECOVERY

    def recovery_probe(*args, **kwargs):
        events.append("recovery")
        if failing_recovery is not None:
            raise failing_recovery
        return real_recovery(*args, **kwargs)

    monkeypatch.setattr(server_cli, "recover_interrupted_boot", recovery_probe)
    monkeypatch.setattr(server_cli.uvicorn, "run", lambda *a, **k: events.append("uvicorn"))
    monkeypatch.setattr(sys, "argv", ["miku-server", "--config", str(config)])
    result = server_cli.main()
    return result, events


def boot_rows(tmp_path):
    store = open_store(tmp_path / "state")
    try:
        conn = store.connect(read_only=True)
        try:
            return conn.execute(
                "SELECT boot_id, policy_revision FROM boots ORDER BY rowid"
            ).fetchall()
        finally:
            conn.close()
    finally:
        store.close()


def test_cedar_restart_boot_rows_record_validated_revision(tmp_path, monkeypatch):
    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    result1, events1 = run_main(monkeypatch, config)
    assert result1 == 0
    result2, events2 = run_main(monkeypatch, config)
    assert result2 == 0
    rows = boot_rows(tmp_path)
    assert len(rows) == 2
    expected = revision_of(POLICIES_V1)
    assert all(row[1] == expected for row in rows), rows
    assert rows[0][0] != rows[1][0]  # distinct boot identities
    # Recovery ran before the listener in BOTH boots.
    assert events1 == ["recovery", "uvicorn"]
    assert events2 == ["recovery", "uvicorn"]


def test_changed_policy_produces_new_boot_revision(tmp_path, monkeypatch):
    policies = write_policies(tmp_path, POLICIES_V1)
    config = write_config(tmp_path, policies)
    assert run_main(monkeypatch, config)[0] == 0
    # Operator edits the policy bundle; restart must bind the new revision.
    policies.write_text(POLICIES_V2, encoding="utf-8")
    secure_private_file(policies)
    assert run_main(monkeypatch, config)[0] == 0
    rows = boot_rows(tmp_path)
    assert len(rows) == 2
    assert rows[0][1] == revision_of(POLICIES_V1)
    assert rows[1][1] == revision_of(POLICIES_V2)
    assert rows[0][1] != rows[1][1]


def test_recovery_failure_prevents_listener_in_cedar_mode(tmp_path, monkeypatch):
    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    result, events = run_main(
        monkeypatch, config, failing_recovery=RecoveryError(RecoveryFailure.WORKSPACE_UNAVAILABLE)
    )
    assert result == 2
    assert events == ["recovery"]  # uvicorn never starts


def test_interrupted_approvals_and_permits_cancelled_by_cedar_restart(tmp_path, monkeypatch):
    """End-to-end: genuine approval state left by an unclean boot is cancelled
    and revoked by the Cedar-configured production startup recovery."""
    case = permit_case(tmp_path)  # genuine admission/approval rows, unclean boot
    pending_approval = case.approval_id_for_first_call("pending.txt", "pending")
    issued_approval = case.approval_id_for_first_call("issued.txt", "issued")
    case.approve(issued_approval)
    issued_permit = permit_id_for_approval(case, issued_approval)
    case.close()  # close WITHOUT close_boot: the crash state

    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    result, events = run_main(monkeypatch, config)
    assert result == 0
    assert events == ["recovery", "uvicorn"]

    store = open_store(tmp_path / "state")
    try:
        conn = store.connect(read_only=True)
        try:
            approval = conn.execute(
                "SELECT state, reason_code FROM approval_requests WHERE approval_id = ?",
                (pending_approval,),
            ).fetchone()
            assert tuple(approval) == ("CANCELLED", "boot_changed")
            permit = conn.execute(
                "SELECT state FROM permits WHERE permit_id = ?", (issued_permit,)
            ).fetchone()
            assert permit[0] == "REVOKED"
            events_rows = [
                r[0] for r in conn.execute("SELECT event_type FROM audit_events").fetchall()
            ]
            assert "approval_cancelled" in events_rows
            assert "permit_revoked" in events_rows
        finally:
            conn.close()
        assert store.verify_chain_read_only().events == len(events_rows)
    finally:
        store.close()


def test_redemption_after_restart_is_impossible(tmp_path, monkeypatch):
    """A permit issued before the restart redeems nothing after it — even though
    the policy would still allow the write."""
    case = permit_case(tmp_path)
    approval_id = case.approval_id_for_first_call("restart.txt", "pre-restart")
    case.approve(approval_id)
    case.close()

    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    assert run_main(monkeypatch, config)[0] == 0

    # The new boot's composition: any redemption attempt of the pre-restart
    # permit finds it REVOKED — and the file was never written.
    assert not (tmp_path / "workspace" / "restart.txt").exists()
    store = open_store(tmp_path / "state")
    try:
        conn = store.connect(read_only=True)
        try:
            permit = conn.execute(
                "SELECT state FROM permits WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            assert permit[0] == "REVOKED"
        finally:
            conn.close()
    finally:
        store.close()


def test_corrupted_state_fails_closed_in_cedar_mode(tmp_path, monkeypatch):
    policies = write_policies(tmp_path)
    config = write_config(tmp_path, policies)
    assert run_main(monkeypatch, config)[0] == 0
    # Corrupt the database file itself; the next startup must refuse.
    db = tmp_path / "state" / "miku.sqlite3"
    assert db.exists(), list((tmp_path / "state").iterdir())
    original = db.read_bytes()
    db.write_bytes(b"\x00" * 100 + original[100:])
    result, events = run_main(monkeypatch, config)
    assert result == 2
    assert events == []  # neither recovery nor the listener ran
