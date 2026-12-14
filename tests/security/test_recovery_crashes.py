"""Real-process M4.5 crash tests.

Every scenario terminates a separate Python process with ``os._exit`` at a
critical durable boundary. The parent then reopens the real on-disk SQLite store,
pins the same NTFS workspace, performs startup verification and recovery, and
checks durable state, filesystem state, audit evidence and chain validity.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from secrets import token_urlsafe

import pytest
from pydantic import SecretStr

if sys.platform != "win32":
    pytest.skip("crash recovery requires the Windows handle backend", allow_module_level=True)

from miku.authorization.recovery import recover_interrupted_boot
from miku.authorization.service import ToolExecutor
from miku.config import Settings
from miku.gateway.server import create_mcp_server
from miku.integrity.boot import verify_startup_integrity
from miku.storage.database import open_store
from miku.workspace.sandbox import RestrictedWorkspace
from tests.integrity.support import audit_events, run_async

CRASH_EXIT = 42

CHILD_PROGRAM = r"""
import json
import os
import sys
from pathlib import Path

from miku.authorization import permits as permit_module
from miku.storage import repositories
from miku.workspace import _windows
from tests.permit_support import permit_case, permit_id_for_approval

scenario = sys.argv[1]
base = Path(sys.argv[2])
case = permit_case(base)
path = "crashed.txt"
content = "crash matrix content"
approval_id = case.approval_id_for_first_call(path, content)
case.approve(approval_id)
permit_id = permit_id_for_approval(case, approval_id)
print(json.dumps({"permit_id": permit_id, "approval_id": approval_id, "path": path}), flush=True)

original_open_child = _windows.open_child
original_write_bytes = _windows.write_bytes
original_rename_created = _windows.rename_created
original_append_event = repositories.append_event
original_finalize_committed = permit_module.PermitService.finalize_committed


def crash():
    os._exit(42)


if scenario == "before_reservation_commit":
    def append(conn, **kwargs):
        if kwargs.get("event_type").value == "permit_reserved":
            crash()
        return original_append_event(conn, **kwargs)
    repositories.append_event = append
elif scenario == "after_reservation_before_staging":
    def open_child(parent, name, **kwargs):
        if kwargs.get("create") and name.startswith(".miku-stage-"):
            crash()
        return original_open_child(parent, name, **kwargs)
    _windows.open_child = open_child
elif scenario == "during_staging_write":
    def write_bytes(handle, data):
        crash()
    _windows.write_bytes = write_bytes
elif scenario == "after_staging_flush_before_commit_gate":
    def write_bytes_after_flush(handle, data):
        original_write_bytes(handle, data)
        crash()
    _windows.write_bytes = write_bytes_after_flush
elif scenario == "commit_gate_transaction_crash":
    def append(conn, **kwargs):
        if kwargs.get("event_type").value == "commit_issued":
            crash()
        return original_append_event(conn, **kwargs)
    repositories.append_event = append
elif scenario == "after_commit_before_rename":
    def rename_crash(*args, **kwargs):
        crash()
    _windows.rename_created = rename_crash
elif scenario == "after_rename_before_postinspect":
    def rename_then_crash(*args, **kwargs):
        original_rename_created(*args, **kwargs)
        crash()
    _windows.rename_created = rename_then_crash
elif scenario == "after_postinspect_before_final_tx":
    def finalize_crash(self, reservation):
        crash()
    permit_module.PermitService.finalize_committed = finalize_crash
elif scenario == "during_finalization_transaction":
    def append(conn, **kwargs):
        if kwargs.get("event_type").value == "execution_committed":
            crash()
        return original_append_event(conn, **kwargs)
    repositories.append_event = append
elif scenario == "issued_permit":
    crash()
else:
    raise SystemExit("unknown scenario")

try:
    case.executor.execute(case.request("write_file", path, content))
except BaseException:
    pass
# Reaching this line means the injected crash did not happen at the requested point.
os._exit(3)
"""


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def run_crash_child(tmp_path: Path, scenario: str) -> tuple[Path, dict[str, str]]:
    base = tmp_path / scenario
    base.mkdir()
    env = os.environ.copy()
    root = str(repo_root())
    env["PYTHONPATH"] = root + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-c", CHILD_PROGRAM, scenario, str(base)],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert result.returncode == CRASH_EXIT, (result.returncode, result.stdout, result.stderr)
    metadata = json.loads(result.stdout.strip().splitlines()[-1])
    return base, metadata


class RecoveredCrash:
    def __init__(self, base: Path) -> None:
        self.base = base
        self.root = base / "workspace"
        self.state_dir = base / "state"
        self.workspace = RestrictedWorkspace(self.root, "demo-workspace")
        self.settings = Settings(
            mcp_bearer_token=SecretStr(token_urlsafe(32)),
            workspace_root=self.root,
            state_dir=self.state_dir,
            gateway_id="test-gateway",
        )
        self.executor = ToolExecutor(self.workspace)
        self.server = create_mcp_server(self.executor, self.settings)
        self.store = open_store(self.state_dir)
        self.boot = run_async(
            verify_startup_integrity(self.store, self.workspace, self.server, self.settings)
        )
        self.summary = recover_interrupted_boot(self.store, self.workspace, self.boot)

    def close(self) -> None:
        self.store.close()
        self.workspace.close()

    def row(self, sql: str, *args: str):
        conn = self.store.connect(read_only=True)
        try:
            row = conn.execute(sql, args).fetchone()
            assert row is not None
            return row
        finally:
            conn.close()

    def attempt(self, permit_id: str):
        return self.row(
            "SELECT phase, outcome, outcome_source, error_code, staging_name"
            " FROM execution_attempts WHERE permit_id = ?",
            permit_id,
        )

    def permit(self, permit_id: str):
        return self.row("SELECT state FROM permits WHERE permit_id = ?", permit_id)[0]

    def events(self) -> list[str]:
        return [event for event, _ in audit_events(self.store)]

    def verify_chain(self) -> None:
        assert self.store.verify_chain_read_only().events == len(self.events())


def recover_child(base: Path) -> RecoveredCrash:
    return RecoveredCrash(base)


def assert_failed_recovery(recovered: RecoveredCrash, permit_id: str, target: str) -> None:
    attempt = recovered.attempt(permit_id)
    assert attempt[:4] == ("DONE", "FAILED", "recovery", "recovery_no_rename")
    assert recovered.permit(permit_id) == "FAILED"
    assert not (recovered.root / target).exists()
    assert not (recovered.root / str(attempt[4])).exists()
    assert "execution_failed" in recovered.events()
    recovered.verify_chain()


def assert_committed_recovery(recovered: RecoveredCrash, permit_id: str, target: str) -> None:
    attempt = recovered.attempt(permit_id)
    assert attempt[:4] == ("DONE", "COMMITTED", "recovery", None)
    assert recovered.permit(permit_id) == "COMMITTED"
    assert (recovered.root / target).read_bytes() == b"crash matrix content"
    assert not (recovered.root / str(attempt[4])).exists()
    assert "execution_committed" in recovered.events()
    recovered.verify_chain()


def test_real_crash_before_reservation_commit_recovers_issued_permit(tmp_path):
    base, meta = run_crash_child(tmp_path, "before_reservation_commit")
    recovered = recover_child(base)
    try:
        assert recovered.summary.revoked_permits == 1
        assert recovered.permit(meta["permit_id"]) == "REVOKED"
        conn = recovered.store.connect(read_only=True)
        try:
            count = conn.execute("SELECT count(*) FROM execution_attempts").fetchone()[0]
        finally:
            conn.close()
        assert count == 0
        assert not (recovered.root / meta["path"]).exists()
        recovered.verify_chain()
    finally:
        recovered.close()


def test_real_crash_after_reservation_before_staging_recovers_failed(tmp_path):
    base, meta = run_crash_child(tmp_path, "after_reservation_before_staging")
    recovered = recover_child(base)
    try:
        assert recovered.summary.attempts_failed == 1
        assert_failed_recovery(recovered, meta["permit_id"], meta["path"])
    finally:
        recovered.close()


def test_real_crash_during_staging_write_deletes_only_verified_staging(tmp_path):
    base, meta = run_crash_child(tmp_path, "during_staging_write")
    recovered = recover_child(base)
    try:
        assert recovered.summary.attempts_failed == 1
        assert_failed_recovery(recovered, meta["permit_id"], meta["path"])
    finally:
        recovered.close()


def test_real_crash_after_staging_flush_before_commit_gate_recovers_failed(tmp_path):
    base, meta = run_crash_child(tmp_path, "after_staging_flush_before_commit_gate")
    recovered = recover_child(base)
    try:
        assert recovered.summary.attempts_failed == 1
        assert_failed_recovery(recovered, meta["permit_id"], meta["path"])
    finally:
        recovered.close()


def test_real_crash_inside_commit_gate_transaction_rolls_back_and_recovers_failed(tmp_path):
    base, meta = run_crash_child(tmp_path, "commit_gate_transaction_crash")
    recovered = recover_child(base)
    try:
        assert recovered.summary.attempts_failed == 1
        assert_failed_recovery(recovered, meta["permit_id"], meta["path"])
    finally:
        recovered.close()


def test_real_crash_after_commit_issued_before_rename_recovers_failed(tmp_path):
    base, meta = run_crash_child(tmp_path, "after_commit_before_rename")
    recovered = recover_child(base)
    try:
        assert recovered.summary.attempts_failed == 1
        assert_failed_recovery(recovered, meta["permit_id"], meta["path"])
    finally:
        recovered.close()


def test_real_crash_after_rename_before_postinspect_recovers_committed(tmp_path):
    base, meta = run_crash_child(tmp_path, "after_rename_before_postinspect")
    recovered = recover_child(base)
    try:
        assert recovered.summary.attempts_committed == 1
        assert_committed_recovery(recovered, meta["permit_id"], meta["path"])
    finally:
        recovered.close()


def test_real_crash_after_postinspect_before_finalization_recovers_committed(tmp_path):
    base, meta = run_crash_child(tmp_path, "after_postinspect_before_final_tx")
    recovered = recover_child(base)
    try:
        assert recovered.summary.attempts_committed == 1
        assert_committed_recovery(recovered, meta["permit_id"], meta["path"])
    finally:
        recovered.close()


def test_real_crash_inside_finalization_transaction_rolls_back_and_recovers_committed(tmp_path):
    base, meta = run_crash_child(tmp_path, "during_finalization_transaction")
    recovered = recover_child(base)
    try:
        assert recovered.summary.attempts_committed == 1
        assert_committed_recovery(recovered, meta["permit_id"], meta["path"])
    finally:
        recovered.close()


def test_real_crash_with_never_redeemed_issued_permit_revokes_on_recovery(tmp_path):
    base, meta = run_crash_child(tmp_path, "issued_permit")
    recovered = recover_child(base)
    try:
        assert recovered.summary.revoked_permits == 1
        assert recovered.permit(meta["permit_id"]) == "REVOKED"
        assert not (recovered.root / meta["path"]).exists()
        recovered.verify_chain()
    finally:
        recovered.close()
