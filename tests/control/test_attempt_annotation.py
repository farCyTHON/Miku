"""M4.7.3 operator annotation tests: genuine recovery-produced INDETERMINATE
attempts, a real loopback control listener, and the genuine additive transition.

Nothing here inserts audit or state rows directly; every INDETERMINATE outcome
is produced by the real recovery machine after a simulated crash, and every
operator annotation travels the real HTTP endpoint and repository transition.
"""

import json
import uuid

import httpx2 as httpx
import pytest

from miku.audit.chain import AttemptAnnotationReason, OperatorAnnotationReason
from miku.authorization.permits import Reservation
from miku.authorization.recovery import recover_interrupted_boot
from miku.domain.operators import ROLE_VIEWER, credential_digest
from miku.integrity.boot import verify_startup_integrity
from miku.storage import repositories
from miku.storage.errors import StoreError, StoreFailure
from miku.storage.repositories import add_operator, annotate_attempt_operator
from miku.workspace import _windows
from miku.workspace.models import file_identity_text
from tests.control.support import LiveControlServer, free_port
from tests.integrity.support import run_async
from tests.permit_support import permit_case, permit_id_for_approval

CONTENT = "recovery content"
TARGET = "target.txt"


def _drive_indeterminate(case) -> tuple[str, str, object]:
    """The genuine crash-and-recovery pathway to one INDETERMINATE attempt.

    Reserve through the real approval flow, create real staging, pass the real
    commit gate, then lose the staging bytes before the rename and restart:
    recovery can prove neither outcome nor non-outcome, so the attempt is
    INDETERMINATE (spec P8). Returns (attempt_id, permit_id, post-boot).
    """
    approval_id = case.approval_id_for_first_call(TARGET, CONTENT)
    case.approve(approval_id)
    permit_id = permit_id_for_approval(case, approval_id)
    reservation = case.service.lookup_and_reserve(
        case.request("write_file", TARGET, CONTENT), revision=case.boot.policy_revision
    )
    assert isinstance(reservation, Reservation)
    workspace = case.integrity.workspace
    handle = _windows.open_child(
        workspace._root, reservation.staging_name, directory=False, write=True, create=True
    )
    assert handle is not None
    _windows.write_bytes(handle, CONTENT.encode())
    info = _windows.inspect_handle(handle, expected_name=reservation.staging_name)
    repositories.commit_gate(
        case.integrity.store,
        attempt_id=reservation.attempt_id,
        permit_id=permit_id,
        staging_file_id=file_identity_text(info.identity),
        boot_id=case.boot.boot_id,
    )
    _windows.discard_created(handle)
    handle.close()
    (case.integrity.root / TARGET).write_bytes(b"unrelated operator content")

    case.integrity.reopen_store()
    case.integrity.reopen_workspace()
    boot = run_async(
        verify_startup_integrity(
            case.integrity.store,
            case.integrity.workspace,
            case.integrity.server,
            case.integrity.settings,
        )
    )
    summary = recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)
    assert summary.attempts_indeterminate == 1
    return reservation.attempt_id, permit_id, boot


def _rows(store, sql: str, args: tuple = ()) -> list[tuple]:
    conn = store.connect(read_only=True)
    try:
        return list(conn.execute(sql, args).fetchall())
    finally:
        conn.close()


def _annotations(store) -> list[tuple]:
    return _rows(
        store,
        "SELECT actor_kind, actor_id, permit_id, payload_mj1 FROM audit_events"
        " WHERE event_type = 'attempt_annotated' ORDER BY seq",
    )


def _attempt_row(store, attempt_id: str) -> tuple:
    rows = _rows(store, "SELECT * FROM execution_attempts WHERE attempt_id = ?", (attempt_id,))
    assert len(rows) == 1
    return rows[0]


def _permit_row(store, permit_id: str) -> tuple:
    rows = _rows(store, "SELECT * FROM permits WHERE permit_id = ?", (permit_id,))
    assert len(rows) == 1
    return rows[0]


def _base(port: int) -> str:
    return f"http://127.0.0.1:{port}"


def _token(port: int, credential: str) -> str:
    response = httpx.post(
        f"{_base(port)}/control/v1/session",
        json={"credential": credential},
        headers={"host": f"127.0.0.1:{port}"},
        timeout=10,
    )
    assert response.status_code == 200, response.text
    return str(response.json()["session_token"])


def _headers(port: int, token: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}", "host": f"127.0.0.1:{port}"}


def _annotate(port: int, token: str, attempt_id: str, body: object) -> httpx.Response:
    return httpx.post(
        f"{_base(port)}/control/v1/attempts/{attempt_id}/annotate",
        content=json.dumps(body),
        headers={**_headers(port, token), "content-type": "application/json"},
        timeout=10,
    )


@pytest.fixture()
def env(tmp_path):
    """A post-recovery composition: one genuine INDETERMINATE attempt, one
    genuine COMMITTED attempt, a live control listener on the post-recovery
    boot, and viewer/approver operators."""
    case = permit_case(tmp_path)
    viewer_id = str(uuid.uuid4())
    viewer_credential = "op1_" + "V" * 43
    add_operator(
        case.integrity.store,
        operator_id=viewer_id,
        display_name="viewer",
        roles=ROLE_VIEWER,
        credential_hash=credential_digest(viewer_credential),
    )
    try:
        # A genuine committed write in the original boot, for the negative case.
        case.approved_write("committed.txt", "committed content")
        committed_attempt = _rows(
            case.integrity.store,
            "SELECT attempt_id FROM execution_attempts WHERE outcome = 'COMMITTED'",
        )[0][0]
        attempt_id, permit_id, boot = _drive_indeterminate(case)
        port = free_port()
        with LiveControlServer(case.integrity, boot, case.registry, port):
            yield {
                "case": case,
                "boot": boot,
                "port": port,
                "attempt_id": attempt_id,
                "permit_id": permit_id,
                "committed_attempt": str(committed_attempt),
                "approver_credential": "op1_" + "P" * 43,
                "viewer_credential": viewer_credential,
                "operator_id": case.operator_id,
            }
    finally:
        case.close()


def test_approver_annotates_indeterminate_attempt(env):
    store = env["case"].integrity.store
    token = _token(env["port"], env["approver_credential"])
    before_attempt = _attempt_row(store, env["attempt_id"])
    before_permit = _permit_row(store, env["permit_id"])
    before_events = len(_rows(store, "SELECT 1 FROM audit_events"))

    response = _annotate(
        env["port"], token, env["attempt_id"], {"reason_code": "target_verified_correct"}
    )

    assert response.status_code == 200, response.text
    assert response.json() == {"annotated": True}
    annotations = _annotations(store)
    operator_annotations = [row for row in annotations if row[0] == "operator"]
    assert len(operator_annotations) == 1
    actor_kind, actor_id, permit_id, payload = operator_annotations[0]
    assert actor_id == env["operator_id"]
    assert permit_id == env["permit_id"]
    document = json.loads(bytes(payload))
    assert document == {"attempt_id": env["attempt_id"], "reason": "target_verified_correct"}
    # Strictly additive: exactly one event appended, nothing else in the store.
    assert len(_rows(store, "SELECT 1 FROM audit_events")) == before_events + 1
    assert _attempt_row(store, env["attempt_id"]) == before_attempt
    assert _permit_row(store, env["permit_id"]) == before_permit
    assert store.verify_chain_read_only().events == before_events + 1


def test_every_operator_reason_value_is_accepted(env):
    token = _token(env["port"], env["approver_credential"])
    for reason in OperatorAnnotationReason:
        response = _annotate(env["port"], token, env["attempt_id"], {"reason_code": str(reason)})
        assert response.status_code == 200, (reason, response.text)


def test_repeated_annotations_are_additive_and_ordered(env):
    store = env["case"].integrity.store
    token = _token(env["port"], env["approver_credential"])
    before_attempt = _attempt_row(store, env["attempt_id"])
    first = _annotate(
        env["port"], token, env["attempt_id"], {"reason_code": "target_verified_incorrect"}
    )
    second = _annotate(
        env["port"], token, env["attempt_id"], {"reason_code": "target_restored_manually"}
    )
    assert first.status_code == 200 and second.status_code == 200
    reasons = [
        json.loads(bytes(row[3]))["reason"] for row in _annotations(store) if row[0] == "operator"
    ]
    # Documented D5 semantics: repeats are permitted, additive, and ordered —
    # each is independent operator evidence; none alters state.
    assert reasons == ["target_verified_incorrect", "target_restored_manually"]
    assert _attempt_row(store, env["attempt_id"]) == before_attempt


def test_viewer_is_refused_and_the_denial_is_audited(env):
    store = env["case"].integrity.store
    token = _token(env["port"], env["viewer_credential"])
    before = len(_annotations(store))

    response = _annotate(
        env["port"], token, env["attempt_id"], {"reason_code": "target_verified_correct"}
    )

    assert response.status_code == 403
    assert response.json() == {"error": "forbidden"}
    assert len(_annotations(store)) == before
    denials = _rows(
        store,
        "SELECT payload_mj1 FROM audit_events WHERE event_type = 'operator_access_denied'",
    )
    assert any(b"annotate_attempt" in bytes(row[0]) for row in denials)


def test_unauthenticated_annotation_is_refused(env):
    response = httpx.post(
        f"{_base(env['port'])}/control/v1/attempts/{env['attempt_id']}/annotate",
        content=json.dumps({"reason_code": "target_verified_correct"}),
        headers={"host": f"127.0.0.1:{env['port']}", "content-type": "application/json"},
        timeout=10,
    )
    assert response.status_code == 401


@pytest.mark.parametrize("reason", ["staging_cleanup_failed", "bogus", "", "operator_rejected"])
def test_unknown_or_recovery_reason_values_are_rejected(env, reason):
    store = env["case"].integrity.store
    token = _token(env["port"], env["approver_credential"])
    before = len(_annotations(store))
    response = _annotate(env["port"], token, env["attempt_id"], {"reason_code": reason})
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_reason_code"}
    assert len(_annotations(store)) == before


@pytest.mark.parametrize("body", [{}, {"reason_code": None}, {"reason_code": 7}])
def test_malformed_bodies_are_rejected(env, body):
    token = _token(env["port"], env["approver_credential"])
    response = _annotate(env["port"], token, env["attempt_id"], body)
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_request"}


def test_non_indeterminate_attempt_is_rejected(env):
    store = env["case"].integrity.store
    token = _token(env["port"], env["approver_credential"])
    before = len(_annotations(store))
    response = _annotate(
        env["port"], token, env["committed_attempt"], {"reason_code": "target_verified_correct"}
    )
    assert response.status_code == 409
    assert response.json() == {"error": "not_indeterminate"}
    assert len(_annotations(store)) == before


def test_unknown_and_malformed_attempt_ids_are_rejected(env):
    token = _token(env["port"], env["approver_credential"])
    missing = _annotate(
        env["port"], token, str(uuid.uuid4()), {"reason_code": "target_verified_correct"}
    )
    assert missing.status_code == 404
    garbage = _annotate(
        env["port"], token, "not-a-uuid", {"reason_code": "target_verified_correct"}
    )
    assert garbage.status_code == 404


def test_audit_persistence_failure_fails_closed(env, monkeypatch):
    store = env["case"].integrity.store
    token = _token(env["port"], env["approver_credential"])
    before_attempt = _attempt_row(store, env["attempt_id"])
    before_events = len(_rows(store, "SELECT 1 FROM audit_events"))
    original = repositories.append_event

    def broken(conn, **kwargs):
        if kwargs["event_type"].value == "attempt_annotated":
            raise ValueError("injected audit failure")
        return original(conn, **kwargs)

    monkeypatch.setattr(repositories, "append_event", broken)
    response = _annotate(
        env["port"], token, env["attempt_id"], {"reason_code": "target_verified_correct"}
    )

    assert response.status_code == 500
    assert response.json() == {"error": "store_unavailable"}
    # Nothing durable: no annotation, no event at all, state byte-identical.
    assert len(_rows(store, "SELECT 1 FROM audit_events")) == before_events
    assert _attempt_row(store, env["attempt_id"]) == before_attempt
    assert store.verify_chain_read_only().events == before_events


def test_no_content_or_credentials_in_annotation_surface(env):
    token = _token(env["port"], env["approver_credential"])
    response = _annotate(
        env["port"], token, env["attempt_id"], {"reason_code": "investigated_no_action"}
    )
    assert response.status_code == 200
    assert CONTENT not in response.text
    for _actor, _actor_id, _permit, payload in _annotations(env["case"].integrity.store):
        assert CONTENT.encode() not in bytes(payload)
        assert b"op1_" not in bytes(payload)


# --- storage-level transition proofs (no HTTP) --------------------------------


def test_recovery_reason_is_a_type_error_at_the_transition(env):
    with pytest.raises(StoreError) as caught:
        annotate_attempt_operator(
            env["case"].integrity.store,
            attempt_id=env["attempt_id"],
            operator_id=env["operator_id"],
            boot_id=env["boot"].boot_id,
            reason=AttemptAnnotationReason.STAGING_CLEANUP_FAILED,  # type: ignore[arg-type]
        )
    assert caught.value.code is StoreFailure.INVALID_INPUT


def test_transition_rejects_missing_and_non_indeterminate_attempts(env):
    store = env["case"].integrity.store
    with pytest.raises(StoreError) as missing:
        annotate_attempt_operator(
            store,
            attempt_id=str(uuid.uuid4()),
            operator_id=env["operator_id"],
            boot_id=env["boot"].boot_id,
            reason=OperatorAnnotationReason.TARGET_VERIFIED_CORRECT,
        )
    assert missing.value.code is StoreFailure.ILLEGAL_TRANSITION
    with pytest.raises(StoreError) as committed:
        annotate_attempt_operator(
            store,
            attempt_id=env["committed_attempt"],
            operator_id=env["operator_id"],
            boot_id=env["boot"].boot_id,
            reason=OperatorAnnotationReason.TARGET_VERIFIED_CORRECT,
        )
    assert committed.value.code is StoreFailure.ILLEGAL_TRANSITION
    assert len(_annotations(store)) == 0


def test_recovery_annotation_pathway_is_unchanged(tmp_path, monkeypatch):
    """The recovery machine still annotates with actor RECOVERY and its own
    closed vocabulary — the operator vocabulary neither appears nor interferes."""
    case = permit_case(tmp_path)
    try:
        approval_id = case.approval_id_for_first_call(TARGET, CONTENT)
        case.approve(approval_id)
        permit_id = permit_id_for_approval(case, approval_id)
        reservation = case.service.lookup_and_reserve(
            case.request("write_file", TARGET, CONTENT), revision=case.boot.policy_revision
        )
        assert isinstance(reservation, Reservation)
        handle = _windows.open_child(
            case.integrity.workspace._root,
            reservation.staging_name,
            directory=False,
            write=True,
            create=True,
        )
        assert handle is not None
        _windows.write_bytes(handle, CONTENT.encode())
        handle.close()
        case.integrity.reopen_store()
        case.integrity.reopen_workspace()
        boot = run_async(
            verify_startup_integrity(
                case.integrity.store,
                case.integrity.workspace,
                case.integrity.server,
                case.integrity.settings,
            )
        )
        monkeypatch.setattr(
            case.integrity.workspace, "delete_recorded_staging", lambda *a, **k: False
        )
        recover_interrupted_boot(case.integrity.store, case.integrity.workspace, boot)

        annotations = _annotations(case.integrity.store)
        assert len(annotations) == 2
        reasons = [json.loads(bytes(row[3]))["reason"] for row in annotations]
        assert reasons == ["staging_deletion_intended", "staging_cleanup_failed"]
        # Every annotation is recovery-actor; none is operator, none uses the
        # operator vocabulary.
        assert all(row[0] == "recovery" for row in annotations)
        assert all(row[1] is None for row in annotations)  # no operator identity
        assert all(row[2] == permit_id for row in annotations)
        operator_values = {str(reason) for reason in OperatorAnnotationReason}
        assert not operator_values.intersection(reasons)
        store = case.integrity.store
        count = len(_rows(store, "SELECT 1 FROM audit_events"))
        assert store.verify_chain_read_only().events == count
    finally:
        case.close()
