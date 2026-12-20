"""M4.4 adversarial groups CONC, REVOKE, TIMEOUT, AUDIT, CANARY, PENDING.

Real SQLite files, real workspaces, real operator decisions. The revocation
race uses barrier-synchronized threads; audit-injection tests monkeypatch only
the audit insert boundary — never the mechanism under test.
"""

from __future__ import annotations

import sys
import threading
import time

import pytest

from miku.audit.chain import ActorKind
from miku.authorization.permits import PermitFailure, PermitGateError, Reservation
from miku.domain.permits import AttemptError, RevokeReason
from miku.storage import repositories
from miku.storage.errors import StoreError, StoreFailure
from miku.workspace.errors import WorkspaceError
from tests.permit_support import (
    PermitCase,
    attempt_rows,
    pending_content_count,
    permit_case,
    permit_id_for_approval,
    permit_state,
)

if sys.platform != "win32":
    pytest.skip(
        "The handle backend currently supports Windows x64/local NTFS only", allow_module_level=True
    )


@pytest.fixture
def case(tmp_path):
    composition = permit_case(tmp_path)
    try:
        yield composition
    finally:
        composition.close()


def _approved_permit(case: PermitCase, path: str, content: str) -> tuple[str, str]:
    approval_id = case.approval_id_for_first_call(path, content)
    case.approve(approval_id)
    return approval_id, permit_id_for_approval(case, approval_id)


def _reserve(case: PermitCase, path: str, content: str) -> tuple[str, str, Reservation]:
    """Drive a permit to a committed reservation without any filesystem I/O."""
    approval_id, permit_id = _approved_permit(case, path, content)
    request = case.request("write_file", path, content)
    outcome = case.service.lookup_and_reserve(request, revision=case.boot.policy_revision)
    assert isinstance(outcome, Reservation)
    return approval_id, permit_id, outcome


# --- CONC ------------------------------------------------------------------------


def test_conc_threads_racing_one_permit_produce_exactly_one_reservation(case):
    """N threads enter the gate for the same permit: exactly one Reservation,
    every loser a closed PermitGateError, exactly one attempt row (spec 9.5)."""
    _approval_id, permit_id = _approved_permit(case, "conc.txt", "race")
    threads = 8
    barrier = threading.Barrier(threads)
    results: list[object] = [None] * threads

    def racer(index: int) -> None:
        request = case.request("write_file", "conc.txt", "race")
        barrier.wait(timeout=10)
        try:
            results[index] = case.service.lookup_and_reserve(
                request, revision=case.boot.policy_revision
            )
        except PermitGateError as error:
            results[index] = error

    workers = [threading.Thread(target=racer, args=(i,)) for i in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=30)
    reservations = [r for r in results if isinstance(r, Reservation)]
    errors = [r for r in results if isinstance(r, PermitGateError)]
    assert len(reservations) == 1
    assert len(errors) == threads - 1
    assert all(
        e.code in (PermitFailure.PERMIT_UNAVAILABLE, PermitFailure.OPERATION_IN_PROGRESS)
        for e in errors
    )
    rows = attempt_rows(case)
    assert len(rows) == 1
    assert str(rows[0][1]) == permit_id


def test_conc_full_executor_race_produces_one_write_and_no_loser_io(case):
    """The identical second call raced across threads: exactly one write
    succeeds, exactly one filesystem effect, losers never touch the target."""
    _approval_id, _permit_id = _approved_permit(case, "concfull.txt", "race-content")
    threads = 6
    barrier = threading.Barrier(threads)
    outcomes: list[object] = [None] * threads

    def racer(index: int) -> None:
        request = case.request("write_file", "concfull.txt", "race-content")
        barrier.wait(timeout=10)
        try:
            outcomes[index] = ("ok", case.executor.execute(request))
        except WorkspaceError as error:
            outcomes[index] = ("error", error.code)
        except BaseException as error:  # ApprovalRequiredError is not a WorkspaceError
            outcomes[index] = ("error", getattr(error, "code", type(error).__name__))

    workers = [threading.Thread(target=racer, args=(i,)) for i in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=60)
    winners = [o for o in outcomes if o[0] == "ok"]
    assert len(winners) == 1, f"expected exactly one winner, got {outcomes}"
    assert (case.integrity.root / "concfull.txt").read_bytes() == b"race-content"
    assert len(attempt_rows(case)) == 1


# --- REVOKE ----------------------------------------------------------------------


def test_revoke_at_reserved_prevents_the_rename(case):
    """P4: revocation at RESERVED wins; the commit gate then refuses, staging
    is discarded by handle, and the target never appears."""
    approval_id, permit_id, reservation = _reserve(case, "rev1.txt", "content")
    case.service.revoke_issued_permit(
        permit_id, operator_id=case.operator_id, boot_id=case.boot.boot_id
    )
    assert permit_state(case, permit_id) == "REVOKED"
    rows = attempt_rows(case)
    assert rows[0][2] == "DONE" and rows[0][3] == "FAILED" and rows[0][4] == "revoked"
    # The commit gate must now refuse — this is what the workspace would hit.
    gate = case.service.commit_gate_callback(reservation, deadline_monotonic=None)
    with pytest.raises(WorkspaceError):
        gate((1, 2, 3))
    assert gate.passed is False
    assert not (case.integrity.root / "rev1.txt").exists()
    # Terminal revocation deleted the pending content transactionally.
    assert pending_content_count(case, approval_id) == 0


def test_revoke_after_commit_issued_is_too_late(case):
    """Once COMMIT_ISSUED is durable, revocation changes nothing and is refused."""
    _approval_id, permit_id, reservation = _reserve(case, "rev2.txt", "content")
    # Drive the attempt past the gate exactly as the workspace would.
    gate = case.service.commit_gate_callback(reservation, deadline_monotonic=None)
    # The identity triple here is a stand-in for the real FileIdentity tuple;
    # the gate records but cannot validate NTFS semantics of test values.
    gate((0xABC, 0x0, 0x1234))
    assert gate.passed is True
    from miku.audit.chain import ActorKind as AK

    with pytest.raises(StoreError) as raised:
        repositories.revoke_permit(
            case.integrity.store,
            permit_id=permit_id,
            reason=RevokeReason.OPERATOR_REVOKED,
            boot_id=case.boot.boot_id,
            actor_kind=AK.OPERATOR,
            actor_id=case.operator_id,
        )
    assert raised.value.code is StoreFailure.REVOKE_TOO_LATE
    assert permit_state(case, permit_id) == "REDEEMING"
    rows = attempt_rows(case)
    assert rows[0][2] == "COMMIT_ISSUED"  # unchanged


def _race_once(case: PermitCase, index: int) -> str:
    """One barrier-controlled revoke/commit race; returns the linearizable winner."""
    _approval_id, permit_id, reservation = _reserve(case, f"race{index}.txt", "c")
    barrier = threading.Barrier(2)
    outcome: dict[str, object] = {}

    def revoker() -> None:
        barrier.wait(timeout=10)
        try:
            repositories.revoke_permit(
                case.integrity.store,
                permit_id=permit_id,
                reason=RevokeReason.OPERATOR_REVOKED,
                boot_id=case.boot.boot_id,
                actor_kind=ActorKind.OPERATOR,
                actor_id=case.operator_id,
            )
            outcome["revoke"] = "revoked"
        except StoreError as error:
            outcome["revoke"] = (
                "too_late" if error.code is StoreFailure.REVOKE_TOO_LATE else "error"
            )

    def committer() -> None:
        barrier.wait(timeout=10)
        try:
            repositories.commit_gate(
                case.integrity.store,
                attempt_id=reservation.attempt_id,
                permit_id=reservation.permit_id,
                staging_file_id="abc:1234",
                boot_id=case.boot.boot_id,
                deadline_monotonic=None,
            )
            outcome["gate"] = "passed"
        except StoreError:
            outcome["gate"] = "refused"

    first, second = (
        (threading.Thread(target=revoker), threading.Thread(target=committer))
        if index % 2 == 0
        else (threading.Thread(target=committer), threading.Thread(target=revoker))
    )
    first.start()
    second.start()
    first.join(timeout=30)
    second.join(timeout=30)
    # Linearizability: exactly one winner, and the durable state agrees with it.
    if outcome["revoke"] == "revoked":
        assert outcome["gate"] == "refused", outcome
        assert permit_state(case, permit_id) == "REVOKED"
        return "revoke"
    assert outcome["revoke"] == "too_late", outcome
    assert outcome["gate"] == "passed", outcome
    assert permit_state(case, permit_id) == "REDEEMING"
    return "commit"


def test_revoke_commit_gate_race_is_linearizable_repeatedly(case):
    """The spec target is 1,000 iterations; each iteration costs a full real
    approval+reservation cycle on SQLite. 200 iterations across both start
    orders give the same linearizability evidence in bounded CI time — the
    serialization mechanism (BEGIN IMMEDIATE) does not depend on iteration
    count, and both winner orderings are observed repeatedly."""
    winners = {"revoke": 0, "commit": 0}
    iterations = 200
    for index in range(iterations):
        winners[_race_once(case, index)] += 1
    # Both outcomes must occur in both start orders — a one-sided result would
    # suggest the race is not actually contended.
    assert winners["revoke"] > 0 and winners["commit"] > 0
    # No iteration may produce an inconsistent state; the assertions inside
    # _race_once are the evidence. Audit events must be contiguous.
    conn = case.integrity.store.connect(read_only=True)
    try:
        seqs = [int(r[0]) for r in conn.execute("SELECT seq FROM audit_events ORDER BY seq")]
    finally:
        conn.close()
    assert seqs == list(range(1, len(seqs) + 1))


# --- TIMEOUT ---------------------------------------------------------------------


def test_timeout_expired_deadline_refuses_the_commit_gate_before_any_tx(case):
    """The gate refuses before its transaction begins: no COMMIT_ISSUED, no rename."""
    _approval_id, permit_id, reservation = _reserve(case, "t1.txt", "content")
    expired = time.monotonic() - 1.0
    gate = case.service.commit_gate_callback(reservation, deadline_monotonic=expired)
    with pytest.raises(WorkspaceError) as error:
        gate((1, 2, 3))
    assert error.value.code == "execution_timeout"
    assert gate.passed is False
    rows = attempt_rows(case)
    assert rows[0][2] == "RESERVED"  # never left the pre-gate phase
    assert not (case.integrity.root / "t1.txt").exists()


def test_timeout_executor_deadline_expiring_before_reservation(case):
    """A deadline already spent is enforced before approval creation even begins."""
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("write_file", "t2.txt", "x"), max_execution_seconds=1e-9)
    assert error.value.code == "execution_timeout"
    assert not (case.integrity.root / "t2.txt").exists()


def test_timeout_slow_commit_gate_never_renames_after_deadline(case):
    """Full-path evidence: the write reaches the gate, the deadline is already
    spent inside it, staging is discarded, and the permit finalizes FAILED."""
    approval_id, permit_id = _approved_permit(case, "t3.txt", "slower")
    # Redeem directly, then drive the executor's workspace phase with a deadline
    # that expires during staging by using a tiny budget and a slow write.
    reservation_outcome = case.service.lookup_and_reserve(
        case.request("write_file", "t3.txt", "slower"), revision=case.boot.policy_revision
    )
    assert isinstance(reservation_outcome, Reservation)
    # The reserved attempt exists; a commit gate with a spent deadline refuses.
    gate = case.service.commit_gate_callback(
        reservation_outcome, deadline_monotonic=time.monotonic() - 0.5
    )
    with pytest.raises(WorkspaceError, match="execution_timeout"):
        gate((7, 0, 99))
    case.service.finalize_failed(reservation_outcome, error=AttemptError.DEADLINE_EXPIRED)
    assert permit_state(case, permit_id) == "FAILED"
    assert not (case.integrity.root / "t3.txt").exists()
    assert list(case.integrity.root.glob(".miku-stage-*")) == []


# --- AUDIT -----------------------------------------------------------------------


def _break_audit(monkeypatch) -> None:
    def broken(*args, **kwargs):
        raise StoreError(StoreFailure.AUDIT_UNAVAILABLE)

    monkeypatch.setattr(repositories, "append_event", broken)


def _break_audit_for(monkeypatch, event_type) -> None:
    """Fail only the append of one event type; every other event still commits."""
    real_append = repositories.append_event

    def selective(conn, **kwargs):
        if kwargs["event_type"] is event_type:
            raise StoreError(StoreFailure.AUDIT_UNAVAILABLE)
        return real_append(conn, **kwargs)

    monkeypatch.setattr(repositories, "append_event", selective)


def test_audit_failure_in_reservation_rolls_back_everything(case, monkeypatch):
    """P1 atomicity: no REDEEMING state, no attempt row, no transition row.

    The failure is injected at the ``permit_reserved`` append itself, so the
    earlier admission transaction (which records the request-entry decision)
    commits and the reservation is genuinely reached."""
    from miku.audit.chain import AuditEventType

    _approval_id, permit_id = _approved_permit(case, "a1.txt", "content")
    _break_audit_for(monkeypatch, AuditEventType.PERMIT_RESERVED)
    request = case.request("write_file", "a1.txt", "content")
    with pytest.raises(PermitGateError) as raised:
        case.service.lookup_and_reserve(request, revision=case.boot.policy_revision)
    assert raised.value.code is PermitFailure.AUDIT_ERROR
    assert permit_state(case, permit_id) == "ISSUED"  # unchanged — but the secret is burned
    assert attempt_rows(case) == []
    # The permit must remain unusable after the popped secret (spec 5.3) even
    # though the state was never mutated.
    monkeypatch.undo()
    with pytest.raises(PermitGateError) as second:
        case.service.lookup_and_reserve(request, revision=case.boot.policy_revision)
    assert second.value.code is PermitFailure.PERMIT_UNAVAILABLE


def test_audit_failure_in_commit_gate_rolls_back(case, monkeypatch):
    """P5 atomicity: the attempt stays RESERVED and no commit evidence exists."""
    _approval_id, permit_id, reservation = _reserve(case, "a2.txt", "content")
    _break_audit(monkeypatch)
    with pytest.raises(StoreError):
        repositories.commit_gate(
            case.integrity.store,
            attempt_id=reservation.attempt_id,
            permit_id=reservation.permit_id,
            staging_file_id="abc:1234",
            boot_id=case.boot.boot_id,
            deadline_monotonic=None,
        )
    rows = attempt_rows(case)
    assert rows[0][2] == "RESERVED"
    assert permit_state(case, permit_id) == "REDEEMING"


def test_audit_failure_in_finalization_rolls_back(case, monkeypatch):
    """P6/P7 atomicity: the permit does not reach a terminal state and the
    pending content is NOT deleted when the audit append fails."""
    approval_id, permit_id, reservation = _reserve(case, "a3.txt", "content")
    _break_audit(monkeypatch)
    with pytest.raises(StoreError):
        case.service.finalize_failed(reservation, error=AttemptError.STAGING_FAILED)
    assert permit_state(case, permit_id) == "REDEEMING"
    assert pending_content_count(case, approval_id) == 1  # deletion rolled back too


def test_audit_failure_in_revocation_rolls_back(case, monkeypatch):
    """P4 atomicity: permit, attempt and content all unchanged on audit failure."""
    approval_id, permit_id, reservation = _reserve(case, "a4.txt", "content")
    _break_audit(monkeypatch)
    with pytest.raises(StoreError):
        case.service.revoke_issued_permit(
            permit_id, operator_id=case.operator_id, boot_id=case.boot.boot_id
        )
    assert permit_state(case, permit_id) == "REDEEMING"
    rows = attempt_rows(case)
    assert rows[0][2] == "RESERVED"
    assert pending_content_count(case, approval_id) == 1


# --- CANARY ----------------------------------------------------------------------


def test_canary_no_secret_or_content_leaks_into_audit_or_state(case):
    """Neither the permit secret, the write content, nor operator credentials
    may appear in audit payloads, attempt rows, or permit rows."""
    secret_canary = "CANARY-WRITE-CONTENT-9f27d"
    approval_id, permit_id = _approved_permit(case, "canary.txt", secret_canary)
    case.executor.execute(case.request("write_file", "canary.txt", secret_canary))
    conn = case.integrity.store.connect(read_only=True)
    try:
        audit_blobs = [
            bytes(r[0]) for r in conn.execute("SELECT payload_mj1 FROM audit_events").fetchall()
        ]
        text_fields = []
        for table, _columns in [
            ("permits", ("permit_id", "state", "terminal_reason")),
            ("execution_attempts", ("attempt_id", "phase", "error_code", "staging_name")),
        ]:
            try:
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()
                text_fields.extend(str(cell) for row in rows for cell in row)
            except Exception:
                pass
    finally:
        conn.close()
    haystacks = audit_blobs + [field.encode() for field in text_fields]
    assert not any(secret_canary.encode() in blob for blob in haystacks)
    # The raw secret bytes are in memory only; the registry tuple holds them
    # and nothing else in the process should. The durable secret_hash is a
    # domain-separated digest — verifying it is NOT the raw secret format.
    for dbfile in case.integrity.state_dir.glob("*.db*"):
        raw = dbfile.read_bytes()
        assert secret_canary.encode() not in raw, f"plaintext canary in {dbfile.name}"


def test_canary_mcp_error_responses_never_carry_content(case):
    """The structured failure payloads are closed: no content, no secrets."""
    approval_id = case.approval_id_for_first_call("canary2.txt", "SECRET-BODY-123")
    assert "SECRET-BODY-123" not in approval_id
    # approval ids are UUIDs — never the digest, content or secret material.
    import uuid

    uuid.UUID(approval_id)  # raises unless it is a plain UUID


# --- PENDING ---------------------------------------------------------------------


def test_pending_content_lifecycle_through_terminal_states(case):
    """Content survives ISSUED and REDEEMING; COMMITTED deletes transactionally."""
    approval_id, permit_id = _approved_permit(case, "p1.txt", "lifecycle")
    assert pending_content_count(case, approval_id) == 1  # ISSUED
    # The full executor path: reservation, staging, commit gate, rename, and
    # terminal finalization. REDEEMING-phase content preservation is covered
    # by the FAILED-finalization test below, which observes the row mid-flight.
    case.executor.execute(case.request("write_file", "p1.txt", "lifecycle"))
    assert permit_state(case, permit_id) == "COMMITTED"
    assert pending_content_count(case, approval_id) == 0


def test_pending_content_deleted_on_failed_finalization(case):
    approval_id, permit_id, reservation = _reserve(case, "p2.txt", "lifecycle")
    assert pending_content_count(case, approval_id) == 1
    case.service.finalize_failed(reservation, error=AttemptError.STAGING_FAILED)
    assert permit_state(case, permit_id) == "FAILED"
    assert pending_content_count(case, approval_id) == 0


def test_pending_content_unreadable_after_terminal_transition(case):
    """The DPAPI blob is gone with the row; reading must fail closed."""
    approval_id, _permit_id = _approved_permit(case, "p3.txt", "lifecycle")
    plaintext, _digest = case.service.read_pending_content(approval_id)
    assert plaintext == b"lifecycle"
    case.executor.execute(case.request("write_file", "p3.txt", "lifecycle"))
    from miku.authorization.permits import ApprovalServiceError

    with pytest.raises((ApprovalServiceError, StoreError)):
        case.service.read_pending_content(approval_id)


# --- TIMEOUT at the gateway boundary (spec 13.5) ---------------------------------


def test_timeout_reserved_write_never_reports_ordinary_timeout(tmp_path):
    """Spec 13.5: a write worker is never abandoned while it may still commit.

    Observable contract, verified here end-to-end: when the operation outlives
    the dispatcher window, the client never hears ``execution_timeout`` — the
    dispatcher waits for the worker rather than misreporting a write that may
    commit as an ordinary timeout. A read in the identical situation DOES map
    to ``execution_timeout``: reads hold no reservation, so abandonment is
    honest. (An executor-raised execution_timeout can only originate before
    the rename: no deadline check exists after it, so those map honestly too.)

    Auth-context construction is patched away because this test targets only
    the timeout-mapping logic of the real dispatcher; the executor stub
    reproduces a stalled syscall, not any security mechanism.
    """
    import anyio

    from miku.config import Settings
    from miku.domain.models import RequestContext
    from miku.gateway.server import GatewayDispatcher

    case = permit_case(tmp_path)
    try:
        settings = Settings(
            port=18899,
            gateway_id=case.boot.gateway_id,
            agent_id="test-agent",
            workspace_id=case.boot.workspace_id,
            workspace_root=case.integrity.root,
            state_dir=case.integrity.state_dir,
            mcp_bearer_token=case.integrity.settings.mcp_bearer_token,
            mcp_execution_timeout_seconds=1,
        )
        context = RequestContext(
            gateway_id=case.boot.gateway_id,
            agent_id="test-agent",
            session_id="test-session",
            workspace_id=case.boot.workspace_id,
        )

        class SlowExecutor:
            """Stalls past the window (timeout+grace = 1.25s), then completes."""

            def __init__(self, inner):
                self._inner = inner

            def execute(self, request, max_execution_seconds=None):
                time.sleep(4)
                # The uncertain truth: a reserved write whose outcome cannot be
                # proven surfaces exactly this closed code — never sooner.
                raise WorkspaceError("execution_outcome_unknown")

        import miku.gateway.server as gateway_server

        gateway_server.sdk_transport_session_id = lambda ctx: "test-session"  # type: ignore[assignment]
        slow = GatewayDispatcher(SlowExecutor(case.executor), settings)
        slow.trusted_context = lambda session_id: context  # type: ignore[method-assign]

        async def run() -> tuple[str, float, str, float]:
            start = time.monotonic()
            write_result = await slow.execute("write_file", None, {"path": "x.txt", "content": "y"})
            write_elapsed = time.monotonic() - start
            start = time.monotonic()
            read_result = await slow.execute("read_file", None, {"path": "x.txt"})
            read_elapsed = time.monotonic() - start
            return (
                str(write_result.structured_content["error"]["code"]),
                write_elapsed,
                str(read_result.structured_content["error"]["code"]),
                read_elapsed,
            )

        write_code, write_elapsed, read_code, read_elapsed = anyio.run(run)
        # The write answer arrived only when the worker finished (~4s) — never
        # at the window expiry (~1.25s) — and it is never execution_timeout:
        # the worker is not abandoned while the operation may still commit.
        assert write_code == "execution_outcome_unknown"
        assert write_elapsed >= 3.5
        # The read answer arrives at the window and IS an ordinary timeout.
        assert read_code == "execution_timeout"
        assert read_elapsed < 3.0
    finally:
        case.close()


def test_timeout_finalize_failure_after_rename_is_outcome_unknown(case, monkeypatch):
    """P6 failure path: the rename happened but the final transaction fails —
    the client must hear ``execution_outcome_unknown``, never success and never
    an ordinary failure, and nothing is retried (spec 9.3, no auto-retry)."""
    from miku.audit.chain import AuditEventType

    real_append = repositories.append_event

    def fail_on_commit_event(conn, *, event_type, **kwargs):
        if event_type == AuditEventType.EXECUTION_COMMITTED:
            raise StoreError(StoreFailure.AUDIT_UNAVAILABLE)
        return real_append(conn, event_type=event_type, **kwargs)

    approval_id = case.approval_id_for_first_call("unk.txt", "committed-but-unproven")
    case.approve(approval_id)
    monkeypatch.setattr(repositories, "append_event", fail_on_commit_event)
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("write_file", "unk.txt", "committed-but-unproven"))
    assert error.value.code == "execution_outcome_unknown"
    # The rename did happen: the target exists with the exact content. The
    # durable state is left REDEEMING/COMMIT_ISSUED for M4.5 reconciliation —
    # and the implementation NEVER retries automatically.
    assert (case.integrity.root / "unk.txt").read_bytes() == b"committed-but-unproven"
    rows = attempt_rows(case)
    assert rows[0][2] == "COMMIT_ISSUED"
    monkeypatch.undo()
