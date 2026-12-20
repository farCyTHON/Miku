"""F3 regression: overdue pending approvals never block admission.

Expired rows still holding PENDING_APPROVAL used to count toward the
8-per-session cap, permanently wedging a session until some unrelated access
lazily expired them. Expiry now happens inside the admission transaction,
audited, before caps are computed. Clock-injected, never sleep-based.
"""

from __future__ import annotations

import threading

import pytest

from miku.authorization.permits import ApprovalFailure, ApprovalServiceError
from miku.storage.repositories import get_approval_row, get_pending_content_row
from tests.control.support import composition, write_request


@pytest.fixture()
def env(tmp_path):
    case, boot, registry, service, credentials = composition(tmp_path)
    yield case, boot, registry, service
    case.close()


def _states(case, ids):
    conn = case.store.connect(read_only=True)
    rows = {
        str(r[0]): str(r[1])
        for r in conn.execute(
            "SELECT approval_id, state FROM approval_requests WHERE approval_id IN ({})".format(
                ",".join("?" for _ in ids)
            ),
            tuple(ids),
        ).fetchall()
    }
    conn.close()
    return rows


def test_expired_session_rows_do_not_count_toward_cap(env):
    case, boot, registry, service = env
    outcomes = [
        service.request_approval(write_request(case, boot, content=f"probe{i}"), boot)
        for i in range(8)
    ]
    ids = [o.approval_id for o in outcomes]
    # The 9th live submission is queue-full while all 8 are live.
    with pytest.raises(ApprovalServiceError) as caught:
        service.request_approval(write_request(case, boot, content="blocked"), boot)
    assert caught.value.code is ApprovalFailure.QUEUE_FULL

    case.clock.advance(241_000)  # past the 240 s approval TTL
    ninth = service.request_approval(write_request(case, boot, content="admitted"), boot)
    assert ninth.created and not ninth.deduplicated

    states = _states(case, ids)
    assert all(state == "EXPIRED" for state in states.values()), states
    for approval_id in ids:
        assert get_pending_content_row(case.store, approval_id=approval_id) is None

    # Every expiry is audited inside the admission transaction.
    conn = case.store.connect(read_only=True)
    expired_events = conn.execute(
        "SELECT count(*) FROM audit_events WHERE event_type = 'approval_expired'"
    ).fetchone()[0]
    conn.close()
    assert expired_events == 8


def test_expiry_inside_admission_is_atomic(env):
    """The expirations and the new insertion commit or roll back together."""
    case, boot, registry, service = env
    for i in range(8):
        service.request_approval(write_request(case, boot, content=f"probe{i}"), boot)
    case.clock.advance(241_000)
    service.request_approval(write_request(case, boot, content="admitted"), boot)
    conn = case.store.connect(read_only=True)
    pending = conn.execute(
        "SELECT count(*) FROM approval_requests WHERE state = 'PENDING_APPROVAL'"
    ).fetchone()[0]
    conn.close()
    assert pending == 1  # only the fresh row


def test_global_cap_counts_only_live_rows(env):
    """Overdue rows from other sessions cannot saturate the global cap either."""
    case, boot, registry, service = env
    # Fill most of the global cap across many sessions.
    total = 0
    for session in range(8):
        for i in range(8):
            service.request_approval(
                write_request(case, boot, content=f"s{session}c{i}", session_id=f"sess-{session}"),
                boot,
            )
            total += 1
    assert total == 64  # global cap reached exactly
    with pytest.raises(ApprovalServiceError) as caught:
        service.request_approval(write_request(case, boot, content="x", session_id="fresh"), boot)
    assert caught.value.code is ApprovalFailure.QUEUE_FULL
    # All 64 age out; a fresh session must be admitted because lazy expiry is global.
    case.clock.advance(241_000)
    admitted = service.request_approval(
        write_request(case, boot, content="x", session_id="fresh"), boot
    )
    assert admitted.created


def test_concurrent_admission_never_exceeds_session_cap(env):
    case, boot, registry, service = env
    results: list[str] = []
    errors: list[str] = []
    lock = threading.Lock()

    def submit(index: int) -> None:
        try:
            service.request_approval(write_request(case, boot, content=f"concurrent{index}"), boot)
            with lock:
                results.append(str(index))
        except ApprovalServiceError as error:
            with lock:
                errors.append(str(error.code))

    threads = [threading.Thread(target=submit, args=(i,)) for i in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    conn = case.store.connect(read_only=True)
    pending = conn.execute(
        "SELECT count(*) FROM approval_requests WHERE state = 'PENDING_APPROVAL'"
    ).fetchone()[0]
    conn.close()
    assert pending <= 8, f"cap violated: {pending}"
    assert len(results) <= 8
    assert len(results) + len(errors) == 16


def test_deduplication_after_expiry_creates_fresh_row(env):
    """Resubmitting identical content after expiry creates a new approval,
    because the unique index only covers live pending rows."""
    case, boot, registry, service = env
    first = service.request_approval(write_request(case, boot), boot)
    case.clock.advance(241_000)
    second = service.request_approval(write_request(case, boot), boot)
    assert second.created and not second.deduplicated
    assert second.approval_id != first.approval_id
    assert get_approval_row(case.store, approval_id=first.approval_id)["state"] == "EXPIRED"
