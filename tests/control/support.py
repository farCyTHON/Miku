"""M4.3 test support: real boot-verified compositions and a real loopback listener.

Test helpers only — nothing here exists under ``src/`` and nothing auto-approves.
"""

import threading
import time
import uuid
from pathlib import Path

import uvicorn

from miku.authorization.permits import ApprovalService, SecretRegistry
from miku.control_api.app import control_asgi_app, create_control_app
from miku.domain.models import (
    RequestContext,
    ToolRequest,
    WriteFileArguments,
    WriteFileCall,
)
from miku.domain.operators import (
    ROLE_ADMIN,
    ROLE_APPROVER,
    ROLE_AUDITOR,
    ROLE_VIEWER,
    credential_digest,
)
from miku.integrity.boot import verify_startup_integrity
from miku.storage.repositories import add_operator
from tests.integrity.support import IntegrityCase, run_async

OP_CREDENTIAL = "op1_" + "A" * 43


def make_boot(case: IntegrityCase):
    """A real verified boot state for one composition."""
    return run_async(
        verify_startup_integrity(case.store, case.workspace, case.server, case.settings)
    )


def write_request(
    case: IntegrityCase,
    boot,
    *,
    path: str = "a.txt",
    content: str = "hello",
    session_id: str = "sess-1",
) -> ToolRequest:
    """A typed write request with trusted-style context identities."""
    return ToolRequest(
        request_id=uuid.uuid4(),
        context=RequestContext(
            gateway_id=boot.gateway_id,
            agent_id="demo-agent",
            session_id=session_id,
            workspace_id=boot.workspace_id,
        ),
        call=WriteFileCall(
            tool="write_file", arguments=WriteFileArguments(path=path, content=content)
        ),
    )


def provision_operators(case: IntegrityCase) -> dict[str, str]:
    """One operator per role combination, keyed by label; credentials are fixed
    test constants so tests can log in repeatedly (never production values)."""
    operators = {}
    for index, (label, roles) in enumerate(
        (
            ("viewer", ROLE_VIEWER),
            ("approver", ROLE_APPROVER),
            ("auditor", ROLE_AUDITOR),
            ("admin", ROLE_ADMIN),
            ("multi", ROLE_VIEWER | ROLE_AUDITOR),
        )
    ):
        operator_id = str(uuid.uuid4())
        credential = "op1_" + chr(ord("A") + index) * 43
        add_operator(
            case.store,
            operator_id=operator_id,
            display_name=label,
            roles=roles,
            credential_hash=credential_digest(credential),
        )
        operators[label] = (operator_id, credential)
    return operators


def composition(tmp_path: Path):
    """A full M4.3 composition: verified boot, service, registry and operators."""
    case = IntegrityCase(tmp_path)
    boot = make_boot(case)
    registry = SecretRegistry()
    service = ApprovalService(case.store, registry=registry)
    credentials = provision_operators(case)
    return case, boot, registry, service, credentials


class LiveControlServer:
    """A real uvicorn loopback listener in a thread; no mocked transport."""

    def __init__(self, case: IntegrityCase, boot, registry: SecretRegistry, port: int) -> None:
        self.port = port
        app = create_control_app(case.store, boot, registry, port=port)
        config = uvicorn.Config(
            control_asgi_app(app),
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "LiveControlServer":
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("control listener did not start")
            time.sleep(0.02)
        return self

    def __exit__(self, *args: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


def free_port() -> int:
    """A loopback port that was free a moment ago; fine for serial tests."""
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


ROLE_ADMIN_BIT = ROLE_ADMIN
