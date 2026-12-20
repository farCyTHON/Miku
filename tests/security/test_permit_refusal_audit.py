"""M4.4 remediation: every refused redemption is durably audited (spec 12.2/12.5/13.4).

Real SQLite, real NTFS workspaces, real operator approvals. Each refusal must
produce exactly one ``permit_unavailable`` event carrying its verified closed
reason, while the public outcome stays the generic ``permit_unavailable``; no
filesystem operation may start; the consumed registry secret is never restored;
the audit chain stays valid; and no secret, secret hash or content reaches the
audit chain (or, for secrets and content, any database or WAL file).

Database tampering (dropping the permits triggers) models the spec 4.2
same-user writer. It is used only to reach defense-in-depth checks that the
honest flow cannot reach.
"""

from __future__ import annotations

import sys
import threading
import time
import uuid

import pytest

from miku.audit.chain import ActorKind, verify_chain
from miku.authorization.permits import PermitFailure, PermitGateError, Reservation
from miku.authorization.service import _PERMIT_FAILURE_MAP, ApprovalRequiredError
from miku.domain import canonical
from miku.domain.permits import PermitUnavailableReason, RevokeReason, build_intent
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

R = PermitUnavailableReason


@pytest.fixture
def case(tmp_path, monkeypatch):
    composition = permit_case(tmp_path)
    calls: list[object] = []
    real_execute = composition.integrity.workspace._execute

    def guarded(*args, **kwargs):
        calls.append(args)
        return real_execute(*args, **kwargs)

    # Every executor workspace operation is recorded: a refusal must never get here.
    monkeypatch.setattr(composition.integrity.workspace, "_execute", guarded)
    composition.workspace_calls = calls  # type: ignore[attr-defined]
    try:
        yield composition
    finally:
        composition.close()


# --- helpers -------------------------------------------------------------------------


def _approved(case: PermitCase, path: str, content: str) -> tuple[str, str, bytes, str]:
    """Real first call + real operator A2; returns ids, the live secret and its hash.

    The secret is read from the registry only so canary scans can look for it.
    """
    approval_id = case.approval_id_for_first_call(path, content)
    case.approve(approval_id)
    permit_id = permit_id_for_approval(case, approval_id)
    entry = case.registry._entries[permit_id]
    row = repositories.get_permit_redemption_row(case.integrity.store, permit_id=permit_id)
    assert row is not None
    return approval_id, permit_id, entry[0], str(row["secret_hash"])


def _tamper(case: PermitCase, sql: str, params: tuple[object, ...]) -> None:
    """Spec 4.2 same-user writer: drop the permits triggers and rewrite a column."""
    conn = case.integrity.store.connect()
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        names = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='permits'"
        ).fetchall()
        for (name,) in names:
            conn.execute(f"DROP TRIGGER {name}")
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def _events(case: PermitCase) -> list[tuple[str, str | None, str | None, bytes]]:
    conn = case.integrity.store.connect(read_only=True)
    try:
        return [
            (str(r[0]), r[1], r[2], bytes(r[3]))
            for r in conn.execute(
                "SELECT event_type, permit_id, request_id, payload_mj1 FROM audit_events"
                " ORDER BY seq"
            ).fetchall()
        ]
    finally:
        conn.close()


def _refusals(case: PermitCase) -> list[tuple[str | None, str | None, str]]:
    """(permit_id, request_id, closed reason) for every permit_unavailable event."""
    out = []
    for event_type, permit_id, request_id, payload in _events(case):
        if event_type == "permit_unavailable":
            parsed = canonical.parse_mj1(payload)
            assert isinstance(parsed, dict) and set(parsed) == {"reason"}
            out.append((permit_id, request_id, str(parsed["reason"])))
    return out


def _assert_chain_valid(case: PermitCase) -> None:
    conn = case.integrity.store.connect(read_only=True)
    try:
        verify_chain(conn)
    finally:
        conn.close()


def _assert_no_leak(case: PermitCase, *, secret: bytes, secret_hash: str, content: str) -> None:
    """Spec 12.4: no secret, secret hash or content in audit; no secret/content on disk."""
    conn = case.integrity.store.connect(read_only=True)
    try:
        audit = [
            b" ".join(cell if isinstance(cell, bytes) else str(cell).encode() for cell in r)
            for r in conn.execute("SELECT * FROM audit_events").fetchall()
        ]
    finally:
        conn.close()
    forbidden_in_audit = [secret, secret.hex().encode(), secret_hash.encode(), content.encode()]
    for blob in audit:
        assert not any(item in blob for item in forbidden_in_audit)
    # secret_hash legitimately lives in permits; the secret and content never do.
    for path in case.integrity.state_dir.glob("miku.sqlite3*"):
        raw = path.read_bytes()
        assert secret not in raw and secret.hex().encode() not in raw, path.name
        assert content.encode() not in raw, path.name


def _assert_refused(
    case: PermitCase,
    *,
    path: str,
    content: str,
    permit_id: str,
    reason: PermitUnavailableReason,
    secret: bytes,
    secret_hash: str,
    request_id: str | None = None,
) -> None:
    """The shared post-conditions of one refused redemption."""
    refusals = _refusals(case)
    assert refusals, "a refused redemption must be audited"
    last_permit, last_request, last_reason = refusals[-1]
    assert last_permit == permit_id
    assert last_reason == str(reason)
    if request_id is not None:
        assert last_request == request_id
    assert not case.registry.contains(permit_id), "a consumed secret is never restored"
    assert attempt_rows(case) == []
    assert case.workspace_calls == []  # type: ignore[attr-defined]
    assert not (case.integrity.root / path).exists()
    assert not any(p.name.startswith(".miku-stage-") for p in case.integrity.root.iterdir())
    _assert_chain_valid(case)
    _assert_no_leak(case, secret=secret, secret_hash=secret_hash, content=content)


def _execute_refused(case: PermitCase, path: str, content: str) -> tuple[str, str]:
    """The identical second call through the real executor; returns (code, request_id)."""
    request = case.request("write_file", path, content)
    with pytest.raises(WorkspaceError) as raised:
        case.executor.execute(request)
    return raised.value.code, str(request.request_id)


# --- the approval flow is not a refusal ---------------------------------------------


def test_first_call_and_duplicate_produce_approval_events_not_refusals(case):
    approval_id = case.approval_id_for_first_call("flow.txt", "body")
    with pytest.raises(ApprovalRequiredError) as dup:
        case.executor.execute(case.request("write_file", "flow.txt", "body"))
    assert dup.value.approval_id == approval_id
    types = [e[0] for e in _events(case)]
    assert "approval_requested" in types and "approval_request_deduplicated" in types
    assert _refusals(case) == []
    _assert_chain_valid(case)


def test_honest_redemption_records_no_refusal(case):
    case.approved_write("ok.txt", "fine")
    assert _refusals(case) == []
    assert (case.integrity.root / "ok.txt").read_text() == "fine"


# --- one test per refusal reason --------------------------------------------------------


def test_refusal_secret_unavailable_registry_entry_missing(case):
    """No registry entry (restart survivor, replay or forged row) is its own
    reason, never reported as a verified secret mismatch."""
    _a, pid, secret, sh = _approved(case, "s.txt", "SECRET-CONTENT-1")
    case.registry.remove(pid)
    code, rid = _execute_refused(case, "s.txt", "SECRET-CONTENT-1")
    assert code == "permit_unavailable"
    assert permit_state(case, pid) == "ISSUED"
    _assert_refused(
        case,
        path="s.txt",
        content="SECRET-CONTENT-1",
        permit_id=pid,
        reason=R.SECRET_UNAVAILABLE,
        secret=secret,
        secret_hash=sh,
        request_id=rid,
    )


def test_refusal_expired_monotonic_only_keeps_permit_issued(case):
    """Monotonic expiry before the wall-clock deadline: P2's precondition is
    false, so the permit stays ISSUED (secret burned) and no permit_expired
    event is invented."""
    approval_id, pid, secret, sh = _approved(case, "e.txt", "EXPIRY-CONTENT-1")
    s, b, issued, _exp = case.registry._entries[pid]
    case.registry._entries[pid] = (s, b, issued, time.monotonic() - 1.0)
    code, rid = _execute_refused(case, "e.txt", "EXPIRY-CONTENT-1")
    assert code == "permit_unavailable"
    assert permit_state(case, pid) == "ISSUED"
    assert "permit_expired" not in [e[0] for e in _events(case)]
    assert pending_content_count(case, approval_id) == 1
    _assert_refused(
        case,
        path="e.txt",
        content="EXPIRY-CONTENT-1",
        permit_id=pid,
        reason=R.EXPIRED,
        secret=secret,
        secret_hash=sh,
        request_id=rid,
    )


def test_refusal_expired_wall_clock_due_executes_p2_atomically(case, monkeypatch):
    """The deadline passes after admission: the refusal transaction runs the
    real P2 — EXPIRED, permit_expired, transition row, content deletion — and
    then records the expired refusal, all in one commit."""
    approval_id, pid, secret, sh = _approved(case, "p2.txt", "EXPIRY-CONTENT-2")
    real_pop = case.registry.pop_for_redemption

    def pop_then_expire(permit_id):
        entry = real_pop(permit_id)
        case.integrity.clock.advance(121_000)
        assert entry is not None
        return (entry[0], entry[1], entry[2], time.monotonic() - 1.0)

    monkeypatch.setattr(case.registry, "pop_for_redemption", pop_then_expire)
    code, rid = _execute_refused(case, "p2.txt", "EXPIRY-CONTENT-2")
    assert code == "permit_unavailable"
    assert permit_state(case, pid) == "EXPIRED"
    tail = [e[0] for e in _events(case)][-2:]
    assert tail == ["permit_expired", "permit_unavailable"]
    assert pending_content_count(case, approval_id) == 0
    conn = case.integrity.store.connect(read_only=True)
    try:
        transitions = conn.execute(
            "SELECT from_state, to_state FROM permit_transitions WHERE permit_id = ?", (pid,)
        ).fetchall()
    finally:
        conn.close()
    assert ("ISSUED", "EXPIRED") in [tuple(t) for t in transitions]
    _assert_refused(
        case,
        path="p2.txt",
        content="EXPIRY-CONTENT-2",
        permit_id=pid,
        reason=R.EXPIRED,
        secret=secret,
        secret_hash=sh,
        request_id=rid,
    )


def test_refusal_no_active_permit_when_state_changed_before_verification(case, monkeypatch):
    """A concurrent operator revocation lands between admission and the row read."""
    approval_id, pid, secret, sh = _approved(case, "n.txt", "NOACTIVE-CONTENT")
    real_read = repositories.get_permit_redemption_row

    def revoke_then_read(store, *, permit_id):
        repositories.revoke_permit(
            store,
            permit_id=permit_id,
            reason=RevokeReason.OPERATOR_REVOKED,
            boot_id=case.boot.boot_id,
            actor_kind=ActorKind.OPERATOR,
            actor_id=case.operator_id,
        )
        return real_read(store, permit_id=permit_id)

    monkeypatch.setattr(repositories, "get_permit_redemption_row", revoke_then_read)
    code, rid = _execute_refused(case, "n.txt", "NOACTIVE-CONTENT")
    assert code == "permit_unavailable"
    assert permit_state(case, pid) == "REVOKED"
    _assert_refused(
        case,
        path="n.txt",
        content="NOACTIVE-CONTENT",
        permit_id=pid,
        reason=R.NO_ACTIVE_PERMIT,
        secret=secret,
        secret_hash=sh,
        request_id=rid,
    )


@pytest.mark.parametrize(
    ("column", "value", "reason"),
    [
        ("binding_digest", "sha256:" + "b" * 64, R.BINDING_MISMATCH),
        ("secret_hash", "sha256:" + "c" * 64, R.SECRET_MISMATCH),
        ("policy_revision", "sha256:" + "d" * 64, R.REVISION_MISMATCH),
        ("tool_fingerprint", "sha256:" + "e" * 64, R.FINGERPRINT_MISMATCH),
        ("tool_set_fingerprint", "sha256:" + "e" * 64, R.FINGERPRINT_MISMATCH),
        ("workspace_instance_id", "sha256:" + "9" * 64, R.WORKSPACE_INSTANCE_MISMATCH),
        ("boot_id", str(uuid.uuid4()), R.BOOT_MISMATCH),
    ],
)
def test_refusal_tampered_bound_column_is_classified_exactly(case, column, value, reason):
    """A rewritten bound column is refused with the reason for that exact column."""
    content = f"TAMPER-CONTENT-{column}"
    _a, pid, secret, sh = _approved(case, "t.txt", content)
    _tamper(case, f"UPDATE permits SET {column} = ? WHERE permit_id = ?", (value, pid))
    code, rid = _execute_refused(case, "t.txt", content)
    assert code == "permit_unavailable"
    _assert_refused(
        case,
        path="t.txt",
        content=content,
        permit_id=pid,
        reason=reason,
        secret=secret,
        secret_hash=sh,
        request_id=rid,
    )


def test_refusal_intent_mismatch_at_the_redemption_contract(case):
    """Admission is keyed by intent_hash, so a live mismatch is reachable only
    through the internal redemption contract; it is classified, not collapsed."""
    _a, pid, secret, sh = _approved(case, "i.txt", "INTENT-ORIGINAL")
    other = case.request("write_file", "i.txt", "INTENT-DIFFERENT")
    with pytest.raises(PermitGateError) as raised:
        case.service._redeem(pid, build_intent(other, case.boot), other, case.boot.policy_revision)
    assert raised.value.code is PermitFailure.PERMIT_UNAVAILABLE
    assert _PERMIT_FAILURE_MAP[raised.value.code] == "permit_unavailable"
    assert permit_state(case, pid) == "ISSUED"
    _assert_refused(
        case,
        path="i.txt",
        content="INTENT-ORIGINAL",
        permit_id=pid,
        reason=R.INTENT_MISMATCH,
        secret=secret,
        secret_hash=sh,
        request_id=str(other.request_id),
    )


# --- conditional reservation miss: classified inside the P1 transaction --------------


def test_reservation_miss_secret_changed_after_verification_is_classified(case, monkeypatch):
    """The row verifies, then is rewritten before P1: the conditional update
    misses and the in-transaction re-read reports the column it refused on."""
    _a, pid, secret, sh = _approved(case, "m.txt", "MISS-CONTENT-1")
    real_read = repositories.get_permit_redemption_row

    def read_then_tamper(store, *, permit_id):
        row = real_read(store, permit_id=permit_id)
        _tamper(
            case,
            "UPDATE permits SET secret_hash = ? WHERE permit_id = ?",
            ("sha256:" + "f" * 64, permit_id),
        )
        return row

    monkeypatch.setattr(repositories, "get_permit_redemption_row", read_then_tamper)
    code, rid = _execute_refused(case, "m.txt", "MISS-CONTENT-1")
    assert code == "permit_unavailable"
    _assert_refused(
        case,
        path="m.txt",
        content="MISS-CONTENT-1",
        permit_id=pid,
        reason=R.SECRET_MISMATCH,
        secret=secret,
        secret_hash=sh,
        request_id=rid,
    )


def test_reservation_miss_deadline_passed_executes_p2(case, monkeypatch):
    """The wall-clock deadline passes between verification and P1: the miss is
    classified as expired and P2 commits with the refusal."""
    approval_id, pid, secret, sh = _approved(case, "md.txt", "MISS-CONTENT-2")
    real_read = repositories.get_permit_redemption_row

    def read_then_expire(store, *, permit_id):
        row = real_read(store, permit_id=permit_id)
        case.integrity.clock.advance(121_000)
        return row

    monkeypatch.setattr(repositories, "get_permit_redemption_row", read_then_expire)
    code, rid = _execute_refused(case, "md.txt", "MISS-CONTENT-2")
    assert code == "permit_unavailable"
    assert permit_state(case, pid) == "EXPIRED"
    assert [e[0] for e in _events(case)][-2:] == ["permit_expired", "permit_unavailable"]
    assert pending_content_count(case, approval_id) == 0
    _assert_refused(
        case,
        path="md.txt",
        content="MISS-CONTENT-2",
        permit_id=pid,
        reason=R.EXPIRED,
        secret=secret,
        secret_hash=sh,
        request_id=rid,
    )


# --- audit failure during a refusal ---------------------------------------------------


def _break_audit_for(monkeypatch, event_type) -> None:
    """Fail only the append of one event type; every other event still commits."""
    real_append = repositories.append_event

    def selective(conn, **kwargs):
        if kwargs["event_type"] is event_type:
            raise StoreError(StoreFailure.AUDIT_UNAVAILABLE)
        return real_append(conn, **kwargs)

    monkeypatch.setattr(repositories, "append_event", selective)


def _new_events_are_entry_only(case: PermitCase, before: list) -> None:
    """After a refused call whose refusal audit failed, only the call's own
    receipt and redeem-phase decision exist; no refusal, expiry or partial record."""
    after = _events(case)
    assert after[: len(before)] == before
    added = after[len(before) :]
    assert [e[0] for e in added] == ["request_received", "policy_decided"]
    decided = canonical.parse_mj1(added[1][3])
    assert isinstance(decided, dict) and decided["phase"] == "redeem"


def test_refusal_audit_failure_denies_and_never_restores_the_secret(case, monkeypatch):
    approval_id, pid, secret, sh = _approved(case, "af.txt", "AUDITFAIL-CONTENT")
    _tamper(
        case,
        "UPDATE permits SET secret_hash = ? WHERE permit_id = ?",
        ("sha256:" + "a" * 64, pid),
    )
    before = _events(case)
    from miku.audit.chain import AuditEventType

    _break_audit_for(monkeypatch, AuditEventType.PERMIT_UNAVAILABLE)
    code, _rid = _execute_refused(case, "af.txt", "AUDITFAIL-CONTENT")
    assert code == "audit_unavailable"
    monkeypatch.undo()
    # No partial record of any kind, and nothing restored or written.
    _new_events_are_entry_only(case, before)
    assert not case.registry.contains(pid)
    assert permit_state(case, pid) == "ISSUED"
    assert pending_content_count(case, approval_id) == 1
    assert attempt_rows(case) == []
    assert not (case.integrity.root / "af.txt").exists()
    _assert_chain_valid(case)
    # With audit restored, the identical call is refused truthfully: the secret is gone.
    code, rid = _execute_refused(case, "af.txt", "AUDITFAIL-CONTENT")
    assert code == "permit_unavailable"
    assert _refusals(case) == [(pid, rid, str(R.SECRET_UNAVAILABLE))]


def test_refusal_audit_failure_rolls_back_the_p2_it_began(case, monkeypatch):
    """A due permit plus a broken audit: P2's own event fails, so the whole
    refusal transaction — the EXPIRED update and the content deletion — rolls back."""
    approval_id, pid, _secret, _sh = _approved(case, "afp.txt", "AUDITFAIL-P2")
    real_pop = case.registry.pop_for_redemption

    def pop_then_expire(permit_id):
        entry = real_pop(permit_id)
        case.integrity.clock.advance(121_000)
        assert entry is not None
        return (entry[0], entry[1], entry[2], time.monotonic() - 1.0)

    monkeypatch.setattr(case.registry, "pop_for_redemption", pop_then_expire)
    before = _events(case)
    real_append = repositories.append_event

    def fail_inside_refusal(*args, **kwargs):
        if case.registry.contains(pid):
            return real_append(*args, **kwargs)
        raise StoreError(StoreFailure.AUDIT_UNAVAILABLE)

    monkeypatch.setattr(repositories, "append_event", fail_inside_refusal)
    code, _rid = _execute_refused(case, "afp.txt", "AUDITFAIL-P2")
    assert code == "audit_unavailable"
    monkeypatch.undo()
    _new_events_are_entry_only(case, before)
    assert permit_state(case, pid) == "ISSUED"  # the EXPIRED update rolled back
    assert pending_content_count(case, approval_id) == 1  # the deletion rolled back
    assert not case.registry.contains(pid)
    assert case.workspace_calls == []  # type: ignore[attr-defined]
    _assert_chain_valid(case)


# --- repeated and concurrent refusals ---------------------------------------------------


def test_repeated_refusals_are_each_recorded_and_consistent(case):
    """The first refusal reports the verified cause; every later identical call
    truthfully reports that the secret is gone. One event per refused request."""
    _a, pid, secret, sh = _approved(case, "rep.txt", "REPEAT-CONTENT")
    _tamper(
        case,
        "UPDATE permits SET policy_revision = ? WHERE permit_id = ?",
        ("sha256:" + "d" * 64, pid),
    )
    rids = []
    for _ in range(3):
        code, rid = _execute_refused(case, "rep.txt", "REPEAT-CONTENT")
        assert code == "permit_unavailable"
        rids.append(rid)
    assert _refusals(case) == [
        (pid, rids[0], str(R.REVISION_MISMATCH)),
        (pid, rids[1], str(R.SECRET_UNAVAILABLE)),
        (pid, rids[2], str(R.SECRET_UNAVAILABLE)),
    ]
    assert permit_state(case, pid) == "ISSUED"
    assert attempt_rows(case) == []
    _assert_chain_valid(case)
    _assert_no_leak(case, secret=secret, secret_hash=sh, content="REPEAT-CONTENT")


def test_replay_after_reservation_is_audited_as_secret_unavailable(case):
    _a, pid, _secret, _sh = _approved(case, "rr.txt", "REPLAY-CONTENT")
    request = case.request("write_file", "rr.txt", "REPLAY-CONTENT")
    reservation = case.service.lookup_and_reserve(request, revision=case.boot.policy_revision)
    assert isinstance(reservation, Reservation)
    replay = case.request("write_file", "rr.txt", "REPLAY-CONTENT")
    with pytest.raises(PermitGateError) as raised:
        case.service._redeem(
            pid, build_intent(replay, case.boot), replay, case.boot.policy_revision
        )
    assert raised.value.code is PermitFailure.PERMIT_UNAVAILABLE
    assert _refusals(case) == [(pid, str(replay.request_id), str(R.SECRET_UNAVAILABLE))]
    assert permit_state(case, pid) == "REDEEMING"  # the winner's reservation is untouched
    assert len(attempt_rows(case)) == 1
    _assert_chain_valid(case)


def test_concurrent_identical_calls_record_one_event_per_refused_loser(case):
    """Six racers, one permit: exactly one write. Every loser that reached the
    redemption path has exactly one secret_unavailable event with its own
    request id; losers stopped at admission are audited as operation_in_progress;
    losers after the terminal state legitimately receive a new approval."""
    _a, pid, _secret, _sh = _approved(case, "race.txt", "RACE-CONTENT")
    requests = [case.request("write_file", "race.txt", "RACE-CONTENT") for _ in range(6)]
    barrier = threading.Barrier(len(requests))
    codes: dict[str, str] = {}

    def racer(request) -> None:
        barrier.wait(timeout=10)
        try:
            case.executor.execute(request)
            codes[str(request.request_id)] = "ok"
        except WorkspaceError as error:
            codes[str(request.request_id)] = error.code

    threads = [threading.Thread(target=racer, args=(r,)) for r in requests]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert list(codes.values()).count("ok") == 1
    assert set(codes.values()) <= {
        "ok",
        "permit_unavailable",
        "operation_in_progress",
        "approval_required",
    }
    assert (case.integrity.root / "race.txt").read_text() == "RACE-CONTENT"
    refusals = _refusals(case)
    secret_gone = [r for r in refusals if r[2] == str(R.SECRET_UNAVAILABLE)]
    in_progress = [r for r in refusals if r[2] == str(R.OPERATION_IN_PROGRESS)]
    assert len(refusals) == len(secret_gone) + len(in_progress)
    refused_ids = {rid for rid, code in codes.items() if code == "permit_unavailable"}
    assert {r[1] for r in secret_gone} == refused_ids
    assert len(secret_gone) == len(refused_ids)  # no duplicate record per request
    assert len(in_progress) == list(codes.values()).count("operation_in_progress")
    assert [e[0] for e in _events(case)].count("permit_reserved") == 1
    _assert_chain_valid(case)
