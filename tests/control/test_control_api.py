"""M4.3 control API tests over a real loopback uvicorn listener."""

import httpx2 as httpx
import pytest

from tests.control.support import (
    LiveControlServer,
    composition,
    free_port,
    write_request,
)


@pytest.fixture()
def env(tmp_path):
    case, boot, registry, service, credentials = composition(tmp_path)
    port = free_port()
    with LiveControlServer(case, boot, registry, port):
        yield case, boot, registry, service, credentials, port
    case.close()


def _base(port: int) -> str:
    return f"http://127.0.0.1:{port}"


def _login(port: int, credential: str) -> httpx.Response:
    return httpx.post(
        f"{_base(port)}/control/v1/session",
        json={"credential": credential},
        headers={"host": f"127.0.0.1:{port}"},
        timeout=10,
    )


def _token(port: int, credential: str) -> str:
    response = _login(port, credential)
    assert response.status_code == 200, response.text
    return str(response.json()["session_token"])


def _headers(port: int, token: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}", "host": f"127.0.0.1:{port}"}


def test_login_success_and_logout(env):
    case, boot, registry, service, credentials, port = env
    _operator_id, credential = credentials["approver"]
    response = _login(port, credential)
    assert response.status_code == 200
    body = response.json()
    assert body["roles"] == 2 and body["session_token"]
    token = body["session_token"]
    out = httpx.delete(
        f"{_base(port)}/control/v1/session", headers=_headers(port, token), timeout=10
    )
    assert out.status_code == 204
    # The revoked session is useless immediately.
    status = httpx.get(
        f"{_base(port)}/control/v1/status", headers=_headers(port, token), timeout=10
    )
    assert status.status_code == 401


def test_wrong_credential_rejected_and_rate_limited(env):
    case, boot, registry, service, credentials, port = env
    bad = "op1_" + "Z" * 43
    for _ in range(5):
        response = _login(port, bad)
        assert response.status_code == 401
    response = _login(port, bad)
    assert response.status_code == 429
    # Even a correct credential is refused while the window is saturated.
    _operator_id, good = credentials["approver"]
    assert _login(port, good).status_code == 429
    conn = case.store.connect(read_only=True)
    failures = conn.execute(
        "SELECT count(*) FROM audit_events WHERE event_type = 'operator_login_failed'"
    ).fetchone()[0]
    conn.close()
    assert failures >= 6


def test_mcp_bearer_token_rejected_on_control(env):
    case, boot, registry, service, credentials, port = env
    mcp_token = case.settings.mcp_bearer_token.get_secret_value()
    response = httpx.get(
        f"{_base(port)}/control/v1/status",
        headers={"authorization": f"Bearer {mcp_token}", "host": f"127.0.0.1:{port}"},
        timeout=10,
    )
    assert response.status_code == 401
    # Nor can it log in as an operator credential.
    login = httpx.post(
        f"{_base(port)}/control/v1/session",
        json={"credential": mcp_token},
        headers={"host": f"127.0.0.1:{port}"},
        timeout=10,
    )
    assert login.status_code == 401


def test_host_and_origin_rules(env):
    case, boot, registry, service, credentials, port = env
    _id, credential = credentials["viewer"]
    token = _token(port, credential)
    wrong_host = httpx.get(
        f"{_base(port)}/control/v1/status",
        headers={"authorization": f"Bearer {token}", "host": "evil.example.com"},
        timeout=10,
    )
    assert wrong_host.status_code == 421
    wrong_origin = httpx.get(
        f"{_base(port)}/control/v1/status",
        headers={**_headers(port, token), "origin": "http://attacker.local"},
        timeout=10,
    )
    assert wrong_origin.status_code == 403
    exact_origin = httpx.get(
        f"{_base(port)}/control/v1/status",
        headers={**_headers(port, token), "origin": f"http://127.0.0.1:{port}"},
        timeout=10,
    )
    assert exact_origin.status_code == 200
    missing_origin = httpx.get(
        f"{_base(port)}/control/v1/status", headers=_headers(port, token), timeout=10
    )
    assert missing_origin.status_code == 200


def test_duplicate_authorization_rejected(env):
    case, boot, registry, service, credentials, port = env
    _id, credential = credentials["viewer"]
    token = _token(port, credential)
    with httpx.Client() as client:
        request = httpx.Request(
            "GET",
            f"{_base(port)}/control/v1/status",
            headers=[
                ("authorization", f"Bearer {token}"),
                ("authorization", f"Bearer {token}"),
                ("host", f"127.0.0.1:{port}"),
            ],
        )
        response = client.send(request)
    assert response.status_code == 401


def test_oversized_and_non_json_bodies_rejected(env):
    case, boot, registry, service, credentials, port = env
    big = httpx.post(
        f"{_base(port)}/control/v1/session",
        content=b"x" * (64 * 1024 + 1),
        headers={"content-type": "application/json", "host": f"127.0.0.1:{port}"},
        timeout=10,
    )
    assert big.status_code in (400, 413, 415)
    text = httpx.post(
        f"{_base(port)}/control/v1/session",
        content=b"not json at all",
        headers={"content-type": "text/plain", "host": f"127.0.0.1:{port}"},
        timeout=10,
    )
    assert text.status_code == 415


def _pending(env) -> tuple[str, dict[str, str], int]:
    case, boot, registry, service, credentials, port = env
    service.request_approval(write_request(case, boot), boot)
    _id, credential = credentials["approver"]
    token = _token(port, credential)
    return case, _headers(port, token), port, boot, service, registry


def test_full_approve_flow_through_api(env):
    case, headers, port, boot, service, registry = _pending(env)
    listed = httpx.get(f"{case and _base(port)}/control/v1/approvals", headers=headers, timeout=10)
    assert listed.status_code == 200
    approvals = listed.json()["approvals"]
    assert len(approvals) == 1
    approval_id = approvals[0]["approval_id"]
    detail = httpx.get(
        f"{_base(port)}/control/v1/approvals/{approval_id}", headers=headers, timeout=10
    )
    assert detail.status_code == 200
    intent_hash = detail.json()["approval"]["intent_hash"]
    assert "intent_mj1" in detail.json()["approval"]
    content = httpx.get(
        f"{_base(port)}/control/v1/approvals/{approval_id}/content", headers=headers, timeout=10
    )
    assert content.status_code == 200
    assert content.json()["content"] == "hello"
    echo = content.json()["content_sha256"]
    decision = httpx.post(
        f"{_base(port)}/control/v1/approvals/{approval_id}/approve",
        json={"intent_hash": intent_hash, "content_sha256": echo},
        headers={**headers, "content-type": "application/json"},
        timeout=10,
    )
    assert decision.status_code == 200, decision.text
    permit_id = decision.json()["permit_id"]
    permits = httpx.get(f"{_base(port)}/control/v1/permits", headers=headers, timeout=10)
    assert permits.status_code == 200
    permit_rows = permits.json()["permits"]
    assert len(permit_rows) == 1 and permit_rows[0]["permit_id"] == permit_id
    # No secret material anywhere in API responses.
    assert "secret" not in permits.text and "secret_hash" not in permits.text
    # Registry holds the only copy; revocation removes it.
    assert registry.contains(permit_id)
    revoke = httpx.post(
        f"{_base(port)}/control/v1/permits/{permit_id}/revoke",
        json={},
        headers={**headers, "content-type": "application/json"},
        timeout=10,
    )
    assert revoke.status_code == 200
    assert not registry.contains(permit_id)


def test_wrong_echo_returns_409_without_mutation(env):
    case, headers, port, boot, service, registry = _pending(env)
    listed = httpx.get(f"{_base(port)}/control/v1/approvals", headers=headers, timeout=10)
    approval_id = listed.json()["approvals"][0]["approval_id"]
    decision = httpx.post(
        f"{_base(port)}/control/v1/approvals/{approval_id}/approve",
        json={"intent_hash": "sha256:" + "0" * 64, "content_sha256": "sha256:" + "0" * 64},
        headers={**headers, "content-type": "application/json"},
        timeout=10,
    )
    assert decision.status_code == 409
    after = httpx.get(
        f"{_base(port)}/control/v1/approvals/{approval_id}", headers=headers, timeout=10
    )
    assert after.json()["approval"]["state"] == "PENDING_APPROVAL"
    assert after.json()["approval"]["decided_at"] is None


def test_reject_flow_through_api(env):
    case, headers, port, boot, service, registry = _pending(env)
    listed = httpx.get(f"{_base(port)}/control/v1/approvals", headers=headers, timeout=10)
    approval_id = listed.json()["approvals"][0]["approval_id"]
    detail = httpx.get(
        f"{_base(port)}/control/v1/approvals/{approval_id}", headers=headers, timeout=10
    )
    intent_hash = detail.json()["approval"]["intent_hash"]
    content = httpx.get(
        f"{_base(port)}/control/v1/approvals/{approval_id}/content", headers=headers, timeout=10
    )
    decision = httpx.post(
        f"{_base(port)}/control/v1/approvals/{approval_id}/reject",
        json={
            "intent_hash": intent_hash,
            "content_sha256": content.json()["content_sha256"],
            "reason_code": "content_unsafe",
        },
        headers={**headers, "content-type": "application/json"},
        timeout=10,
    )
    assert decision.status_code == 200
    after = httpx.get(
        f"{_base(port)}/control/v1/approvals/{approval_id}", headers=headers, timeout=10
    )
    assert after.json()["approval"]["state"] == "REJECTED"
    bad_reason = httpx.post(
        f"{_base(port)}/control/v1/approvals/{approval_id}/reject",
        json={
            "intent_hash": intent_hash,
            "content_sha256": content.json()["content_sha256"],
            "reason_code": "because-i-said-so",
        },
        headers={**headers, "content-type": "application/json"},
        timeout=10,
    )
    assert bad_reason.status_code == 400


def test_roles_enforced_exactly(env):
    case, boot, registry, service, credentials, port = env
    service.request_approval(write_request(case, boot), boot)
    viewer_token = _token(port, credentials["viewer"][1])
    listed = httpx.get(
        f"{_base(port)}/control/v1/approvals", headers=_headers(port, viewer_token), timeout=10
    )
    approval_id = listed.json()["approvals"][0]["approval_id"]
    # Viewer can read metadata but never content.
    content = httpx.get(
        f"{_base(port)}/control/v1/approvals/{approval_id}/content",
        headers=_headers(port, viewer_token),
        timeout=10,
    )
    assert content.status_code == 403
    # Viewer cannot approve.
    approve = httpx.post(
        f"{_base(port)}/control/v1/approvals/{approval_id}/approve",
        json={"intent_hash": "x", "content_sha256": "y"},
        headers={**_headers(port, viewer_token), "content-type": "application/json"},
        timeout=10,
    )
    assert approve.status_code == 403
    # Admin is not an approver (no inheritance).
    admin_token = _token(port, credentials["admin"][1])
    admin_approve = httpx.post(
        f"{_base(port)}/control/v1/approvals/{approval_id}/approve",
        json={"intent_hash": "x", "content_sha256": "y"},
        headers={**_headers(port, admin_token), "content-type": "application/json"},
        timeout=10,
    )
    assert admin_approve.status_code == 403
    # Auditor cannot approve either.
    auditor_token = _token(port, credentials["auditor"][1])
    auditor_approve = httpx.post(
        f"{_base(port)}/control/v1/approvals/{approval_id}/approve",
        json={"intent_hash": "x", "content_sha256": "y"},
        headers={**_headers(port, auditor_token), "content-type": "application/json"},
        timeout=10,
    )
    assert auditor_approve.status_code == 403
    # Denials are audited.
    conn = case.store.connect(read_only=True)
    denied = conn.execute(
        "SELECT count(*) FROM audit_events WHERE event_type = 'operator_access_denied'"
    ).fetchone()[0]
    conn.close()
    assert denied >= 4
    # Viewer cannot read the audit log; auditor can.
    audit_as_viewer = httpx.get(
        f"{_base(port)}/control/v1/audit", headers=_headers(port, viewer_token), timeout=10
    )
    assert audit_as_viewer.status_code == 403
    audit = httpx.get(
        f"{_base(port)}/control/v1/audit", headers=_headers(port, auditor_token), timeout=10
    )
    assert audit.status_code == 200 and audit.json()["events"]
    verify = httpx.get(
        f"{_base(port)}/control/v1/audit/verify", headers=_headers(port, auditor_token), timeout=10
    )
    assert verify.status_code == 200 and verify.json()["valid"] is True


def test_secret_canary_never_leaks(env):
    case, headers, port, boot, service, registry = _pending(env)
    canary = "CANARY-CONTENT-7f3d9e"
    service.request_approval(write_request(case, boot, path="canary.txt", content=canary), boot)
    # Scan the database file: the only permitted occurrence is inside the protected
    # blob — which DPAPI encrypts, so the plaintext canary must not appear at all.
    db_bytes = (case.state_dir / "miku.sqlite3").read_bytes()
    assert canary.encode() not in db_bytes
    wal = case.state_dir / "miku.sqlite3-wal"
    if wal.exists():
        assert canary.encode() not in wal.read_bytes()
    # API responses: only the approver content endpoint may ever carry content,
    # and never secrets or secret hashes.
    permits = httpx.get(f"{_base(port)}/control/v1/permits", headers=headers, timeout=10)
    assert "secret" not in permits.text.lower()
    audit_token = _token(port, "op1_" + "C" * 43)
    audit = httpx.get(
        f"{_base(port)}/control/v1/audit?limit=500", headers=_headers(port, audit_token), timeout=10
    )
    assert canary not in audit.text
    assert "secret_hash" not in audit.text


def test_non_loopback_binding_rejected():
    from miku.control_api.app import validate_loopback_binding

    with pytest.raises(ValueError):
        validate_loopback_binding("0.0.0.0")
    assert validate_loopback_binding("127.0.0.1") == "127.0.0.1"


def test_session_token_cannot_be_used_as_credential(env):
    case, boot, registry, service, credentials, port = env
    token = _token(port, credentials["viewer"][1])
    response = httpx.post(
        f"{_base(port)}/control/v1/session",
        json={"credential": token},
        headers={"host": f"127.0.0.1:{port}"},
        timeout=10,
    )
    assert response.status_code == 401


def test_credential_cannot_be_used_as_session_token(env):
    case, boot, registry, service, credentials, port = env
    response = httpx.get(
        f"{_base(port)}/control/v1/status",
        headers={
            "authorization": f"Bearer {credentials['viewer'][1]}",
            "host": f"127.0.0.1:{port}",
        },
        timeout=10,
    )
    assert response.status_code == 401
