import asyncio
import json

from miku.demo.client import run_demo
from tests.conftest import gateway_case
from tests.windows_acl_support import write_private_config


def write_demo_config(case, directory):
    config = directory / "demo.toml"
    write_private_config(
        config,
        "\n".join(
            [
                f"port = {case.settings.port}",
                f'mcp_bearer_token = "{case.token}"',
                'workspace_root = "workspace"',
                'state_dir = "state"',
            ]
        )
        + "\n",
    )
    return config


def test_deterministic_demo_client_reports_default_denials_without_writes(tmp_path, capsys):
    with gateway_case(tmp_path) as case:
        config = write_demo_config(case, tmp_path)
        assert asyncio.run(run_demo(config)) == 0
        records = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
        assert records[0] == {
            "step": "discover_tools",
            "ok": True,
            "tools": ["list_files", "read_file", "write_file"],
        }
        by_step = {record["step"]: record for record in records[1:]}
        assert by_step["list_workspace_files"]["result"]["error"] == {"code": "policy_denied"}
        assert by_step["read_permitted_file"]["result"]["error"] == {"code": "policy_denied"}
        assert by_step["request_file_modification"]["result"]["error"] == {"code": "policy_denied"}
        assert by_step["attempt_unauthorized_access"]["result"]["error"] == {"code": "invalid_path"}
        assert not (case.root / "demo-output.txt").exists()


def test_deterministic_demo_client_success_path_with_injected_test_policy(tmp_path, capsys):
    """M4.4: the write step now requires a separate operator's approval.

    The demo client stays a fixed scenario: it emits the approval_required
    observation, then repeats the identical call within a bounded window.
    The test operator — a distinct principal, never the client — watches the
    durable approval queue and performs the real A2 decision. The client
    never sees or uses permit material; the approval id never acts as
    execution authority.
    """
    import threading
    import time

    from miku.storage.repositories import list_approval_rows

    with gateway_case(tmp_path, permitting_policy=True, seed_workspace=True) as case:
        config = write_demo_config(case, tmp_path)
        outcome: list[int] = []

        def client_thread() -> None:
            outcome.append(asyncio.run(run_demo(config)))

        thread = threading.Thread(target=client_thread, daemon=True)
        thread.start()
        approved: set[str] = set()
        deadline = time.monotonic() + 12.0
        while thread.is_alive() and time.monotonic() < deadline:
            rows = list_approval_rows(case.store, state="PENDING_APPROVAL", after=None, limit=10)
            for row in rows:
                approval_id = str(row["approval_id"])
                if approval_id not in approved:
                    case.approve_write(approval_id)
                    approved.add(approval_id)
            thread.join(timeout=0.05)
        thread.join(timeout=5)
        assert not thread.is_alive(), "demo client did not finish within the bounded window"
        assert outcome == [0]
        assert len(approved) == 1, "exactly one approval should have been required"
        records = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
        by_step = {record["step"]: record for record in records}
        assert by_step["list_workspace_files"]["ok"] is True
        assert by_step["read_permitted_file"]["result"]["result"] == {
            "content": "permitted fixture\n"
        }
        assert by_step["request_file_modification"]["result"]["result"] == {
            "bytes_written": len(b"deterministic demo output\n")
        }
        assert by_step["attempt_unauthorized_access"]["ok"] is False
        assert (case.root / "demo-output.txt").read_bytes() == b"deterministic demo output\n"
