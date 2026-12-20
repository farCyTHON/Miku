"""ADR-058: an approval needs the deciding operator's recorded content retrieval.

The invariant is enforced inside the A2 repository transaction. These tests
attack it at three levels — the HTTP route, the approval service and the
repository transition itself — and check that every binding in the evidence
(event kind, approval, operator, boot) is load-bearing.

What the evidence means: the gateway produced this approval's exact,
digest-verified content for this operator's authenticated session. It is not,
and cannot be, proof that a human read or understood it.
"""

import uuid

import httpx2 as httpx
import pytest

import miku.storage.repositories as repos
from miku.audit.chain import (
    ActorKind,
    AuditEventType,
    ControlReadPayload,
    ControlResource,
    RejectReason,
    append_event,
)
from miku.authorization import permits as permits_module
from miku.authorization.permits import ApprovalFailure, ApprovalServiceError
from miku.domain.operators import ROLE_APPROVER, credential_digest
from miku.storage.errors import StoreError, StoreFailure
from miku.storage.repositories import (
    PermitInsertFields,
    add_operator,
    get_approval_row,
    list_permit_rows,
)
from tests.control.support import (
    LiveControlServer,
    composition,
    free_port,
    make_boot,
    write_request,
)

SECOND_APPROVER = "op1_" + "S" * 43


@pytest.fixture()
def env(tmp_path):
    case, boot, registry, service, credentials = composition(tmp_path)
    second_id = str(uuid.uuid4())
    add_operator(
        case.store,
        operator_id=second_id,
        display_name="second-approver",
        roles=ROLE_APPROVER,
        credential_hash=credential_digest(SECOND_APPROVER),
    )
    yield {
        "case": case,
        "boot": boot,
        "registry": registry,
        "service": service,
        "credentials": credentials,
        "approver_id": credentials["approver"][0],
        "second_id": second_id,
    }
    case.close()


@pytest.fixture()
def live(env):
    port = free_port()
    with LiveControlServer(env["case"], env["boot"], env["registry"], port):
        yield {**env, "port": port}


def _pending(env, *, path: str = "a.txt", content: str = "hello") -> str:
    request = write_request(env["case"], env["boot"], path=path, content=content)
    return str(env["service"].request_approval(request, env["boot"]).approval_id)


def _echoes(env, approval_id: str) -> tuple[str, str]:
    row = get_approval_row(env["case"].store, approval_id=approval_id)
    assert row is not None
    return str(row["intent_hash"]), str(row["content_sha256"])


def _approve(env, approval_id: str, operator_id: str, boot=None) -> str:
    intent, content = _echoes(env, approval_id)
    return str(
        env["service"].approve(
            approval_id,
            operator_id=operator_id,
            boot=boot if boot is not None else env["boot"],
            echo_intent_hash=intent,
            echo_content_sha256=content,
        )
    )


def _assert_untouched(env, approval_id: str) -> None:
    row = get_approval_row(env["case"].store, approval_id=approval_id)
    assert row is not None and row["state"] == "PENDING_APPROVAL"
    assert list_permit_rows(env["case"].store, state=None, limit=10) == []
    assert env["case"].store.verify_chain_read_only().events > 0


def _refused(env, approval_id: str, operator_id: str, boot=None) -> None:
    with pytest.raises(ApprovalServiceError) as caught:
        _approve(env, approval_id, operator_id, boot)
    assert caught.value.code is ApprovalFailure.CONTENT_NOT_RETRIEVED
    _assert_untouched(env, approval_id)


def _events(env, event_type: str) -> list[tuple]:
    conn = env["case"].store.connect(read_only=True)
    try:
        return list(
            conn.execute(
                "SELECT actor_id, approval_id, payload_mj1 FROM audit_events"
                " WHERE event_type = ? ORDER BY seq",
                (event_type,),
            ).fetchall()
        )
    finally:
        conn.close()


# --- service level ------------------------------------------------------------


def test_approval_without_any_retrieval_is_refused(env):
    approval_id = _pending(env)
    _refused(env, approval_id, env["approver_id"])


def test_retrieval_then_correct_echo_approves(env):
    approval_id = _pending(env)
    content, digest = env["service"].retrieve_content_for_review(
        approval_id, operator_id=env["approver_id"], boot=env["boot"]
    )
    assert content == b"hello" and digest == _echoes(env, approval_id)[1]
    permit_id = _approve(env, approval_id, env["approver_id"])
    assert get_approval_row(env["case"].store, approval_id=approval_id)["state"] == "APPROVED"
    assert env["registry"].contains(permit_id)
    evidence = [row for row in _events(env, "control_read") if row[1] == approval_id]
    assert [(row[0], bytes(row[2])) for row in evidence] == [
        (env["approver_id"], b'{"resource":"approval_content","result_count":1}')
    ]


def test_another_operators_retrieval_does_not_authorize_this_operator(env):
    approval_id = _pending(env)
    env["service"].retrieve_content_for_review(
        approval_id, operator_id=env["second_id"], boot=env["boot"]
    )
    _refused(env, approval_id, env["approver_id"])
    # The operator who did retrieve it can decide.
    _approve(env, approval_id, env["second_id"])


def test_retrieval_for_one_approval_does_not_authorize_another(env):
    first = _pending(env, path="a.txt", content="alpha")
    second = _pending(env, path="b.txt", content="beta")
    env["service"].retrieve_content_for_review(
        first, operator_id=env["approver_id"], boot=env["boot"]
    )
    _refused(env, second, env["approver_id"])


def test_identical_content_under_a_different_approval_does_not_authorize(env):
    """Same bytes, different request: the evidence binds the approval, not the digest."""
    first = _pending(env, path="a.txt", content="same bytes")
    second = _pending(env, path="b.txt", content="same bytes")
    assert _echoes(env, first)[1] == _echoes(env, second)[1]
    env["service"].retrieve_content_for_review(
        first, operator_id=env["approver_id"], boot=env["boot"]
    )
    _refused(env, second, env["approver_id"])


@pytest.mark.parametrize(
    "resource", [ControlResource.APPROVAL, ControlResource.APPROVALS, ControlResource.STATUS]
)
def test_a_metadata_read_event_is_not_retrieval_evidence(env, resource):
    """Even a read event naming this approval and operator must be the content read."""
    approval_id = _pending(env)
    with env["case"].store.write_tx() as conn:
        append_event(
            conn,
            at=env["case"].store.now_ms(),
            boot_id=env["boot"].boot_id,
            event_type=AuditEventType.CONTROL_READ,
            actor_kind=ActorKind.OPERATOR,
            payload=ControlReadPayload(resource=resource, result_count=1),
            actor_id=env["approver_id"],
            approval_id=approval_id,
        )
    _refused(env, approval_id, env["approver_id"])


def test_a_retrieval_recorded_under_another_boot_is_stale(env):
    """Evidence must belong to the approval's own boot; older records never count."""
    old_boot = env["boot"]
    new_boot = make_boot(env["case"])
    request = write_request(env["case"], new_boot, path="n.txt", content="new boot")
    approval_id = str(env["service"].request_approval(request, new_boot).approval_id)
    repos.record_content_retrieval(
        env["case"].store,
        approval_id=approval_id,
        operator_id=env["approver_id"],
        boot_id=old_boot.boot_id,
    )
    _refused(env, approval_id, env["approver_id"], boot=new_boot)


def test_a_failed_retrieval_leaves_no_evidence(env, monkeypatch):
    approval_id = _pending(env)

    def broken(blob: bytes, *, approval_id: str) -> bytes:
        raise StoreError(StoreFailure.STORE_UNAVAILABLE)

    monkeypatch.setattr(permits_module, "unprotect_pending_content", broken)
    with pytest.raises(ApprovalServiceError):
        env["service"].retrieve_content_for_review(
            approval_id, operator_id=env["approver_id"], boot=env["boot"]
        )
    monkeypatch.undo()
    assert [row for row in _events(env, "control_read") if row[1] == approval_id] == []
    _refused(env, approval_id, env["approver_id"])


def test_retrieval_audit_failure_returns_no_content_and_cannot_lead_to_approval(env, monkeypatch):
    approval_id = _pending(env)
    original = repos.append_event

    def broken(conn, **kwargs):
        if kwargs["event_type"] is AuditEventType.CONTROL_READ:
            raise ValueError("injected audit failure")
        return original(conn, **kwargs)

    monkeypatch.setattr(repos, "append_event", broken)
    with pytest.raises(StoreError) as caught:
        env["service"].retrieve_content_for_review(
            approval_id, operator_id=env["approver_id"], boot=env["boot"]
        )
    assert caught.value.code is StoreFailure.AUDIT_UNAVAILABLE
    monkeypatch.undo()
    _refused(env, approval_id, env["approver_id"])


def test_the_repository_transition_itself_enforces_the_evidence(env):
    """The authoritative check: calling the A2 transaction directly is refused."""
    approval_id = _pending(env)
    now = env["case"].store.now_ms()
    with pytest.raises(StoreError) as caught:
        repos.approve_approval(
            env["case"].store,
            approval_id=approval_id,
            operator_id=env["approver_id"],
            permit=PermitInsertFields(
                permit_id=str(uuid.uuid4()),
                binding_digest="sha256:" + "1" * 64,
                secret_hash="sha256:" + "2" * 64,
                issued_at=now,
                expires_at=now + 60_000,
            ),
        )
    assert caught.value.code is StoreFailure.CONTENT_NOT_RETRIEVED
    _assert_untouched(env, approval_id)


def test_existing_gates_are_unchanged_after_a_retrieval(env):
    approval_id = _pending(env)
    env["service"].retrieve_content_for_review(
        approval_id, operator_id=env["approver_id"], boot=env["boot"]
    )
    # Echo binding still decides first.
    with pytest.raises(ApprovalServiceError) as echo:
        env["service"].approve(
            approval_id,
            operator_id=env["approver_id"],
            boot=env["boot"],
            echo_intent_hash="sha256:" + "0" * 64,
            echo_content_sha256="sha256:" + "0" * 64,
        )
    assert echo.value.code is ApprovalFailure.ECHO_MISMATCH
    # The 240 s approval TTL still expires a retrieved approval.
    env["case"].clock.advance(241_000)
    with pytest.raises(ApprovalServiceError) as expired:
        _approve(env, approval_id, env["approver_id"])
    assert expired.value.code is ApprovalFailure.EXPIRED


def test_rejection_does_not_require_a_retrieval(env):
    """Refusing a write is the safe direction; A3 is deliberately unchanged."""
    approval_id = _pending(env)
    intent, content = _echoes(env, approval_id)
    env["service"].reject(
        approval_id,
        operator_id=env["approver_id"],
        boot=env["boot"],
        echo_intent_hash=intent,
        echo_content_sha256=content,
        reason=RejectReason.CONTENT_UNSAFE,
    )
    assert get_approval_row(env["case"].store, approval_id=approval_id)["state"] == "REJECTED"


# --- over the real control listener --------------------------------------------


def _session(live, credential: str) -> dict[str, str]:
    port = live["port"]
    response = httpx.post(
        f"http://127.0.0.1:{port}/control/v1/session",
        json={"credential": credential},
        headers={"host": f"127.0.0.1:{port}"},
        timeout=10,
    )
    assert response.status_code == 200, response.text
    token = response.json()["session_token"]
    return {"authorization": f"Bearer {token}", "host": f"127.0.0.1:{port}"}


def _http_approve(live, headers: dict[str, str], approval_id: str) -> httpx.Response:
    intent, content = _echoes(live, approval_id)
    return httpx.post(
        f"http://127.0.0.1:{live['port']}/control/v1/approvals/{approval_id}/approve",
        headers=headers,
        json={"intent_hash": intent, "content_sha256": content},
        timeout=10,
    )


def _http_get(live, headers: dict[str, str], path: str) -> httpx.Response:
    return httpx.get(f"http://127.0.0.1:{live['port']}{path}", headers=headers, timeout=10)


def test_http_approval_after_metadata_only_inspection_is_refused_and_audited(live):
    approval_id = _pending(live)
    headers = _session(live, live["credentials"]["approver"][1])
    assert _http_get(live, headers, "/control/v1/approvals").status_code == 200
    assert _http_get(live, headers, f"/control/v1/approvals/{approval_id}").status_code == 200

    response = _http_approve(live, headers, approval_id)

    assert response.status_code == 409
    assert response.json() == {"error": "content_not_retrieved"}
    _assert_untouched(live, approval_id)
    denials = _events(live, "operator_access_denied")
    assert any(
        row[0] == live["approver_id"] and b"decide_approval" in bytes(row[2]) for row in denials
    )


def test_http_retrieval_by_the_same_operator_then_approval_succeeds(live):
    approval_id = _pending(live)
    headers = _session(live, live["credentials"]["approver"][1])
    content = _http_get(live, headers, f"/control/v1/approvals/{approval_id}/content")
    assert content.status_code == 200 and content.json()["content"] == "hello"
    response = _http_approve(live, headers, approval_id)
    assert response.status_code == 200 and "permit_id" in response.json()


def test_http_retrieval_survives_a_new_session_of_the_same_operator(live):
    """The binding is the authenticated operator, not one session token."""
    approval_id = _pending(live)
    first = _session(live, live["credentials"]["approver"][1])
    assert _http_get(live, first, f"/control/v1/approvals/{approval_id}/content").status_code == 200
    second = _session(live, live["credentials"]["approver"][1])
    assert _http_approve(live, second, approval_id).status_code == 200


def test_http_other_operators_retrieval_does_not_authorize(live):
    approval_id = _pending(live)
    other = _session(live, SECOND_APPROVER)
    assert _http_get(live, other, f"/control/v1/approvals/{approval_id}/content").status_code == 200
    mine = _session(live, live["credentials"]["approver"][1])
    response = _http_approve(live, mine, approval_id)
    assert response.status_code == 409
    assert response.json() == {"error": "content_not_retrieved"}


def test_http_refused_content_read_is_not_evidence(live):
    """A viewer's 403 on the content route records no retrieval for anyone."""
    approval_id = _pending(live)
    viewer = _session(live, live["credentials"]["viewer"][1])
    denied = _http_get(live, viewer, f"/control/v1/approvals/{approval_id}/content")
    assert denied.status_code == 403
    assert [row for row in _events(live, "control_read") if row[1] == approval_id] == []
    approver = _session(live, live["credentials"]["approver"][1])
    assert _http_approve(live, approver, approval_id).status_code == 409


def test_http_retrieval_audit_failure_returns_500_without_content(live, monkeypatch):
    approval_id = _pending(live, content="must-not-leak-when-unrecorded")
    headers = _session(live, live["credentials"]["approver"][1])
    original = repos.append_event

    def broken(conn, **kwargs):
        if kwargs["event_type"] is AuditEventType.CONTROL_READ:
            raise ValueError("injected audit failure")
        return original(conn, **kwargs)

    monkeypatch.setattr(repos, "append_event", broken)
    response = _http_get(live, headers, f"/control/v1/approvals/{approval_id}/content")
    monkeypatch.undo()
    assert response.status_code == 500
    assert response.json() == {"error": "store_unavailable"}
    assert "must-not-leak-when-unrecorded" not in response.text
    assert _http_approve(live, headers, approval_id).status_code == 409
