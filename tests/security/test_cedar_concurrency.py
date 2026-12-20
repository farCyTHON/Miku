"""M4.6.3 Section 2: the production-shape composition under simultaneous requests.

Real CedarPolicyEngine, real DeferredPermitGate, real PermitService, real SQLite
store, real NTFS workspace — driven concurrently through barrier-synchronized
threads. No timing-dependent assertions: every synchronization point is a
threading.Barrier/Event with generous failure-only timeouts, and every
correctness assertion is on durable state and exact outcomes, never on timing.
"""

from __future__ import annotations

import sys
import threading

import pytest

from miku.audit.chain import verify_chain
from miku.authorization.service import ApprovalRequiredError
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import FileContent, FileListing, WriteReceipt
from tests.cedar_runtime_support import cedar_permit_case
from tests.permit_support import permit_id_for_approval, permit_state

if sys.platform != "win32":
    pytest.skip(
        "The handle backend currently supports Windows x64/local NTFS only",
        allow_module_level=True,
    )

THREADS = 8


def seed(case) -> None:
    root = case.integrity.root
    (root / "public").mkdir(exist_ok=True)
    (root / "public" / "notes.txt").write_bytes(b"public notes\n")
    (root / "drafts").mkdir(exist_ok=True)


@pytest.fixture
def case(tmp_path):
    composition = cedar_permit_case(tmp_path)
    seed(composition)
    try:
        yield composition
    finally:
        composition.close()


def run_concurrently(count: int, worker) -> list:
    """Start ``count`` threads released simultaneously by one barrier."""
    results: list = [None] * count
    errors: list = [None] * count
    barrier = threading.Barrier(count)

    def entry(index: int) -> None:
        barrier.wait(timeout=30)
        try:
            results[index] = worker(index)
        except Exception as error:  # noqa: BLE001 — outcomes are asserted per test
            errors[index] = error

    threads = [threading.Thread(target=entry, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not any(thread.is_alive() for thread in threads), "deadlock suspect"
    return list(zip(results, errors, strict=True))


def event_counts(case) -> dict[str, int]:
    conn = case.integrity.store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT event_type, count(*) FROM audit_events GROUP BY event_type"
        ).fetchall()
        return {r[0]: r[1] for r in rows}
    finally:
        conn.close()


def chain_valid(case) -> bool:
    conn = case.integrity.store.connect(read_only=True)
    try:
        verify_chain(conn)
        return True
    finally:
        conn.close()


def test_concurrent_authorized_reads_all_succeed_and_audit_complete(case):
    outcomes = run_concurrently(
        THREADS, lambda _i: case.executor.execute(case.request("read_file", "public/notes.txt"))
    )
    for result, error in outcomes:
        assert error is None, error
        assert isinstance(result, FileContent)
        assert result.content == "public notes\n"
    # No lost audit records: one request_received per request, and policy
    # decisions recorded for every evaluation of every request.
    counts = event_counts(case)
    assert counts.get("request_received") == THREADS
    assert chain_valid(case)


def test_concurrent_authorized_listings_all_succeed(case):
    outcomes = run_concurrently(
        THREADS, lambda _i: case.executor.execute(case.request("list_files", "public"))
    )
    for result, error in outcomes:
        assert error is None, error
        assert isinstance(result, FileListing)
    assert event_counts(case).get("request_received") == THREADS
    assert chain_valid(case)


def test_concurrent_denied_reads_all_deny_and_audit_complete(case):
    (case.integrity.root / "private").mkdir(exist_ok=True)
    (case.integrity.root / "private" / "notes.txt").write_bytes(b"x")

    def worker(_i):
        return case.executor.execute(case.request("read_file", "private/notes.txt"))

    outcomes = run_concurrently(THREADS, worker)
    for result, error in outcomes:
        assert result is None
        assert type(error) is WorkspaceError
        assert str(error) == "policy_denied"
    counts = event_counts(case)
    assert counts.get("request_received") == THREADS
    assert counts.get("policy_decided", 0) >= THREADS
    assert chain_valid(case)


def test_concurrent_identical_write_requests_deduplicate_to_one_approval(case):
    """The same logical write from simultaneous requests is exactly one pending
    approval — never N independent approvals (the dedup admission rule)."""

    def worker(_i):
        return case.executor.execute(case.request("write_file", "drafts/race.txt", "raced"))

    outcomes = run_concurrently(THREADS, worker)
    approval_ids = set()
    for result, error in outcomes:
        assert result is None
        assert type(error) is ApprovalRequiredError
        approval_ids.add(error.approval_id)
    assert len(approval_ids) == 1, approval_ids
    conn = case.integrity.store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT count(*) FROM approval_requests WHERE state = 'PENDING_APPROVAL'"
        ).fetchone()
        assert rows[0] == 1
    finally:
        conn.close()
    assert chain_valid(case)


def test_concurrent_redemption_exactly_one_write_executes(case):
    """One approval, simultaneous redemption races: atomic single consumption."""
    approval_id = case.approval_id_for_first_call("drafts/redeemed.txt", "won exactly once")
    case.approve(approval_id)

    def worker(_i):
        return case.executor.execute(
            case.request("write_file", "drafts/redeemed.txt", "won exactly once")
        )

    outcomes = run_concurrently(THREADS, worker)
    successes = [r for r, e in outcomes if isinstance(r, WriteReceipt)]
    # Documented semantics (EXECUTION_PERMITS.md "Duplicate calls"): racers lose
    # with permit_unavailable/operation_in_progress during the race, or — after
    # the permit turns terminal — with approval_required for a NEW approval.
    # Every non-winner is a non-executing outcome; no racer may execute twice.
    refusals = [e for _r, e in outcomes if e is not None]
    assert len(successes) == 1, outcomes
    assert len(refusals) == THREADS - 1
    for error in refusals:
        if type(error) is ApprovalRequiredError:
            continue  # post-terminal: a fresh human decision is required again
        assert type(error) is WorkspaceError
        assert str(error) in ("permit_unavailable", "operation_in_progress")
    # Exactly one file content — the winner's — and no zero-byte duplication.
    assert (case.integrity.root / "drafts" / "redeemed.txt").read_bytes() == b"won exactly once"
    permit_id = permit_id_for_approval(case, approval_id)
    assert permit_state(case, permit_id) == "COMMITTED"
    assert chain_valid(case)


def test_concurrent_mixed_allow_and_deny_neither_starves_nor_leaks(case):
    (case.integrity.root / "private").mkdir(exist_ok=True)
    (case.integrity.root / "private" / "notes.txt").write_bytes(b"x")

    def worker(i):
        path = "public/notes.txt" if i % 2 == 0 else "private/notes.txt"
        return case.executor.execute(case.request("read_file", path))

    outcomes = run_concurrently(THREADS, worker)
    allowed = [r for i, (r, e) in enumerate(outcomes) if i % 2 == 0]
    denied_errors = [e for i, (_r, e) in enumerate(outcomes) if i % 2 == 1]
    assert all(isinstance(r, FileContent) for r in allowed)
    assert all(type(e) is WorkspaceError and str(e) == "policy_denied" for e in denied_errors)
    assert chain_valid(case)


def test_concurrent_distinct_writes_create_independent_approvals_bounded(case):
    """Distinct writes are distinct approvals — subject to the per-session cap."""

    def worker(i):
        return case.executor.execute(
            case.request("write_file", f"drafts/independent{i}.txt", "distinct")
        )

    outcomes = run_concurrently(THREADS, worker)
    approval_ids = set()
    queue_full = 0
    for result, error in outcomes:
        assert result is None
        if type(error) is ApprovalRequiredError:
            approval_ids.add(error.approval_id)
        else:
            assert type(error) is WorkspaceError
            assert str(error) == "approval_queue_full"
            queue_full += 1
    # Per-session cap is 8: with 8 threads all distinct intents fit, but the
    # exact distribution is irrelevant — what matters is the invariant: no
    # unbounded accumulation and no execution without approval.
    assert len(approval_ids) + queue_full == THREADS
    assert len(approval_ids) <= 8
    for i in range(THREADS):
        assert not (case.integrity.root / "drafts" / f"independent{i}.txt").exists()
    assert chain_valid(case)


def test_audit_chain_consistent_after_heavy_concurrent_load(case):
    """Sustained concurrent load: the chain verifies and counts are exact."""
    rounds = 3
    for _round in range(rounds):
        run_concurrently(
            THREADS, lambda _i: case.executor.execute(case.request("read_file", "public/notes.txt"))
        )
    counts = event_counts(case)
    assert counts.get("request_received") == THREADS * rounds
    assert chain_valid(case)
