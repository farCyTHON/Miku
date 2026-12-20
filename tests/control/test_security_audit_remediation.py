"""Regression tests for the M0-M4.7 security audit findings on the control plane.

Each test reproduces the originally observed behaviour over a real loopback
listener (AUD-01, AUD-02, AUD-05) or through the genuine login path (AUD-02),
and pins the corrected behaviour. AUD-04 is a truth pin: it records what the
echo binding does and does not prove, so documentation cannot overclaim again.
"""

import logging

import httpx2 as httpx
import pytest

from miku.control_api import app as control_app
from miku.control_api.auth import AuthError, AuthFailure, LoginRateLimiter, login
from tests.control.support import (
    LiveControlServer,
    composition,
    free_port,
    write_request,
)

CANARY = "audit-canary-must-never-reach-a-client-or-a-log"


@pytest.fixture()
def env(tmp_path):
    case, boot, registry, service, credentials = composition(tmp_path)
    port = free_port()
    with LiveControlServer(case, boot, registry, port):
        yield case, boot, service, credentials, port
    case.close()


def _base(port: int) -> str:
    return f"http://127.0.0.1:{port}"


def _headers(port: int, credential: str) -> dict[str, str]:
    response = httpx.post(
        f"{_base(port)}/control/v1/session",
        json={"credential": credential},
        headers={"host": f"127.0.0.1:{port}"},
        timeout=10,
    )
    assert response.status_code == 200, response.text
    token = response.json()["session_token"]
    return {"authorization": f"Bearer {token}", "host": f"127.0.0.1:{port}"}


def _count(case, event_type: str) -> int:
    conn = case.store.connect(read_only=True)
    try:
        return int(
            conn.execute(
                "SELECT count(*) FROM audit_events WHERE event_type = ?", (event_type,)
            ).fetchone()[0]
        )
    finally:
        conn.close()


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture()
def server_log():
    """Everything uvicorn's own error logger emits while a test runs."""
    capture = _Capture()
    logger = logging.getLogger("uvicorn.error")
    logger.addHandler(capture)
    try:
        yield capture
    finally:
        logger.removeHandler(capture)


def _tracebacks(capture: _Capture) -> list[logging.LogRecord]:
    return [record for record in capture.records if record.exc_info]


# --- AUD-01: every control-plane failure is a closed code ----------------------


def test_malformed_approval_id_on_content_is_a_closed_404(env, server_log):
    case, boot, service, credentials, port = env
    headers = _headers(port, credentials["approver"][1])
    response = httpx.get(
        f"{_base(port)}/control/v1/approvals/not-a-uuid/content", headers=headers, timeout=10
    )
    assert response.status_code == 404
    assert response.json() == {"error": "not_found"}
    assert _tracebacks(server_log) == []


def test_unexpected_endpoint_failure_is_closed_and_never_logged_raw(env, server_log, monkeypatch):
    case, boot, service, credentials, port = env
    headers = _headers(port, credentials["approver"][1])

    def explode(*args: object, **kwargs: object) -> None:
        raise RuntimeError(CANARY)

    monkeypatch.setattr(control_app, "list_permit_rows", explode)
    response = httpx.get(f"{_base(port)}/control/v1/permits", headers=headers, timeout=10)
    assert response.status_code == 500
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {"error": "internal_error"}
    assert CANARY not in response.text
    # No traceback and no exception text reaches the server's unstructured log.
    assert _tracebacks(server_log) == []
    assert all(CANARY not in record.getMessage() for record in server_log.records)
    # The listener survives and keeps answering closed codes.
    monkeypatch.undo()
    again = httpx.get(f"{_base(port)}/control/v1/permits", headers=headers, timeout=10)
    assert again.status_code == 200


# --- AUD-05: caller mistakes are 400s, never a false store outage ---------------


@pytest.mark.parametrize(
    "path",
    [
        "/control/v1/approvals?state=bogus",
        "/control/v1/approvals?after=garbage",
        "/control/v1/permits?state=bogus",
    ],
)
def test_invalid_query_parameters_are_invalid_request(env, path):
    case, boot, service, credentials, port = env
    headers = _headers(port, credentials["approver"][1])
    response = httpx.get(f"{_base(port)}{path}", headers=headers, timeout=10)
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_request"}


# --- AUD-02: unauthenticated callers cannot grow the audit chain without bound --


def test_rate_limited_logins_do_not_append_one_event_per_request(env):
    case, boot, service, credentials, port = env
    bad = "op1_" + "Z" * 43
    statuses = []
    for _ in range(40):
        response = httpx.post(
            f"{_base(port)}/control/v1/session",
            json={"credential": bad},
            headers={"host": f"127.0.0.1:{port}"},
            timeout=10,
        )
        statuses.append(response.status_code)
    assert statuses[:5] == [401] * 5
    assert set(statuses[5:]) == {429}
    # Five audited failures plus exactly one audited rate-limit marker.
    assert _count(case, "operator_login_failed") == 6
    assert case.store.verify_chain_read_only().events >= 6


def test_each_saturation_episode_is_audited_exactly_once(env):
    case, boot, service, credentials, port = env
    now = [0.0]
    limiter = LoginRateLimiter(clock=lambda: now[0])
    bad = "op1_" + "Y" * 43

    def attempt() -> AuthFailure:
        with pytest.raises(AuthError) as caught:
            login(case.store, credential=bad, boot_id=boot.boot_id, limiter=limiter)
        return caught.value.code

    assert [attempt() for _ in range(5)] == [AuthFailure.INVALID_CREDENTIAL] * 5
    assert [attempt() for _ in range(10)] == [AuthFailure.RATE_LIMITED] * 10
    assert _count(case, "operator_login_failed") == 6
    # The window rolls over: the limiter opens, saturates again, and the new
    # episode is audited again — evidence is bounded, never suppressed.
    now[0] = 61.0
    assert [attempt() for _ in range(5)] == [AuthFailure.INVALID_CREDENTIAL] * 5
    assert [attempt() for _ in range(10)] == [AuthFailure.RATE_LIMITED] * 10
    assert _count(case, "operator_login_failed") == 12


# AUD-04 is now enforced, not merely pinned: see
# tests/control/test_content_retrieval_before_approval.py (ADR-058).
def test_echoes_are_metadata_and_echo_identity_is_not_content_review(env):
    """AUD-04 truth pin, re-expressed after ADR-058.

    Both echo values remain approval metadata visible to every role, and the
    content never is — so echo binding proves *which* request a decision
    names, never that its content was reviewed. What now forces the exact
    bytes to be produced for the approver's session is the retrieval
    requirement, and this test pins the separation: metadata-only echoes are
    refused with ``content_not_retrieved``, and the role control is unchanged.
    """
    case, boot, service, credentials, port = env
    outcome = service.request_approval(write_request(case, boot, content="reviewed?"), boot)
    viewer = _headers(port, credentials["viewer"][1])
    listed = httpx.get(f"{_base(port)}/control/v1/approvals", headers=viewer, timeout=10).json()
    row = next(item for item in listed["approvals"] if item["approval_id"] == outcome.approval_id)
    # The echoes are metadata any role can read; the content is not metadata at all.
    assert "content" not in row
    assert row["intent_hash"] and row["content_sha256"]
    approver = _headers(port, credentials["approver"][1])
    refused = httpx.post(
        f"{_base(port)}/control/v1/approvals/{outcome.approval_id}/approve",
        headers=approver,
        json={"intent_hash": row["intent_hash"], "content_sha256": row["content_sha256"]},
        timeout=10,
    )
    # Metadata-only echoes no longer suffice: retrieval is the missing evidence.
    assert refused.status_code == 409
    assert refused.json()["error"] == "content_not_retrieved"
    # A viewer holding the same echoes still cannot decide: the role is the control.
    denied = httpx.post(
        f"{_base(port)}/control/v1/approvals/{outcome.approval_id}/approve",
        headers=viewer,
        json={"intent_hash": row["intent_hash"], "content_sha256": row["content_sha256"]},
        timeout=10,
    )
    assert denied.status_code == 403
