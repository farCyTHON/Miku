"""M4.6.3 Section 1+5: durable audit precedes the filesystem side effect, and
denial paths audit completely — exercised against the REAL production-shape
composition (genuine CedarPolicyEngine, DeferredPermitGate, PermitService,
SQLite store, NTFS workspace).

Instrumentation boundary honesty note: ``repositories._append_executor_events``
returning means the BEGIN IMMEDIATE audit transaction committed (the
``store.write_tx`` context manager commits at exit). ``_list_files``/``_read_file``
entry is the first point at which filesystem *data* is touched. Recording at
these two real boundaries — while every call still executes for real — is
independent call-order evidence, not a mock of the audit path.
"""

from __future__ import annotations

import sys

import pytest

from miku.audit.chain import AuditEventType, PolicyDecidedPayload, verify_chain
from miku.storage import repositories
from miku.storage.errors import StoreError, StoreFailure
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import FileContent, FileListing
from tests.cedar_runtime_support import cedar_permit_case

if sys.platform != "win32":
    pytest.skip(
        "The handle backend currently supports Windows x64/local NTFS only",
        allow_module_level=True,
    )


def seed(case) -> None:
    root = case.integrity.root
    (root / "public").mkdir(exist_ok=True)
    (root / "public" / "notes.txt").write_bytes(b"public notes\n")
    (root / "public" / "secret.txt").write_bytes(b"SECRET_CANARY\n")
    (root / "private").mkdir(exist_ok=True)
    (root / "private" / "notes.txt").write_bytes(b"PRIVATE_CANARY\n")


@pytest.fixture
def case(tmp_path):
    composition = cedar_permit_case(tmp_path)
    seed(composition)
    try:
        yield composition
    finally:
        composition.close()


@pytest.fixture
def ordered(case, monkeypatch):
    """Record boundary events across the real audit and filesystem boundaries."""
    events: list[str] = []
    real_append = repositories._append_executor_events

    def append_proxy(store, **kwargs):
        real_append(store, **kwargs)
        # Return of the real call means the write transaction committed.
        events.append("audit_durable")

    monkeypatch.setattr(repositories, "_append_executor_events", append_proxy)

    workspace = case.integrity.workspace
    real_list = workspace._list_files
    real_read = workspace._read_file

    def list_proxy(*args, **kwargs):
        events.append("fs_list_started")
        return real_list(*args, **kwargs)

    def read_proxy(*args, **kwargs):
        events.append("fs_read_started")
        return real_read(*args, **kwargs)

    monkeypatch.setattr(workspace, "_list_files", list_proxy)
    monkeypatch.setattr(workspace, "_read_file", read_proxy)
    return events


def all_events(case):
    conn = case.integrity.store.connect(read_only=True)
    try:
        return conn.execute(
            "SELECT event_type, payload_mj1 FROM audit_events ORDER BY seq"
        ).fetchall()
    finally:
        conn.close()


def chain_valid(case) -> bool:
    conn = case.integrity.store.connect(read_only=True)
    try:
        verify_chain(conn)
        return True
    finally:
        conn.close()


# --- Section 1: ordering proof -------------------------------------------------


def test_authorized_read_audit_durable_before_filesystem_read(case, ordered):
    result = case.executor.execute(case.request("read_file", "public/notes.txt"))
    assert isinstance(result, FileContent)
    assert result.content == "public notes\n"
    first_fs = ordered.index("fs_read_started")
    assert "audit_durable" in ordered[:first_fs], ordered
    # received + initial + pre_io all commit before the read starts.
    assert ordered[:first_fs].count("audit_durable") >= 3, ordered


def test_authorized_listing_audit_durable_before_filesystem_listing(case, ordered):
    result = case.executor.execute(case.request("list_files", "public"))
    assert isinstance(result, FileListing)
    first_fs = ordered.index("fs_list_started")
    assert "audit_durable" in ordered[:first_fs], ordered


def test_pre_io_audit_is_the_last_durable_event_before_the_read(case, ordered):
    case.executor.execute(case.request("read_file", "public/notes.txt"))
    first_fs = ordered.index("fs_read_started")
    # No audit transaction may still be in flight when the read starts: the
    # immediately preceding recorded event must be a completed audit commit.
    assert ordered[first_fs - 1] == "audit_durable", ordered


def test_denied_read_performs_no_filesystem_operation(case, ordered):
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("read_file", "private/notes.txt"))
    assert str(error.value) == "policy_denied"
    assert "fs_read_started" not in ordered
    assert "fs_list_started" not in ordered


def test_denied_listing_performs_no_filesystem_operation(case, ordered):
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("list_files", "private"))
    assert str(error.value) == "policy_denied"
    assert "fs_list_started" not in ordered


def test_forbidden_secret_file_denied_even_under_read_permit(case, ordered):
    """The explicit forbid overrides the directory permit — and nothing is read."""
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("read_file", "public/secret.txt"))
    assert str(error.value) == "policy_denied"
    assert "fs_read_started" not in ordered


# --- Section 1: audit failure injection -----------------------------------------


def fail_audit(case, monkeypatch, *, fail_phases=("initial", "pre_io")):
    """Inject a real StoreError at the genuine persistence boundary, selectively
    by PolicyDecidedPayload phase so the targeted step is genuinely reached."""
    real_append = repositories._append_executor_events

    def flaky(store, **kwargs):
        payloads = [p for _t, p in kwargs.get("events", ())]
        if any(type(p) is PolicyDecidedPayload and p.phase.value in fail_phases for p in payloads):
            raise StoreError(StoreFailure.AUDIT_UNAVAILABLE)
        return real_append(store, **kwargs)

    monkeypatch.setattr(repositories, "_append_executor_events", flaky)


def test_initial_audit_failure_denies_read_with_no_side_effect(case, ordered, monkeypatch):
    fail_audit(case, monkeypatch, fail_phases=("initial",))
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("read_file", "public/notes.txt"))
    assert str(error.value) in ("audit_unavailable", "store_unavailable")
    assert "fs_read_started" not in ordered


def test_pre_io_audit_failure_denies_read_with_no_content_returned(case, ordered, monkeypatch):
    fail_audit(case, monkeypatch, fail_phases=("pre_io",))
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("read_file", "public/notes.txt"))
    assert str(error.value) == "audit_unavailable"
    assert "fs_read_started" not in ordered


def test_pre_io_audit_failure_denies_listing_with_no_entries(case, ordered, monkeypatch):
    fail_audit(case, monkeypatch, fail_phases=("pre_io",))
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("list_files", "public"))
    assert str(error.value) == "audit_unavailable"
    assert "fs_list_started" not in ordered


def test_request_received_audit_failure_denies_before_evaluation(case, monkeypatch):
    def flaky(store, **kwargs):
        raise StoreError(StoreFailure.AUDIT_UNAVAILABLE)

    monkeypatch.setattr(repositories, "audit_request_received", flaky)
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("read_file", "public/notes.txt"))
    assert str(error.value) in ("audit_unavailable", "store_unavailable")


def test_store_commit_failure_fails_closed(case, monkeypatch):
    """A write_tx that cannot even begin (store unavailable) denies the request."""

    def broken_tx(*args, **kwargs):
        raise StoreError(StoreFailure.STORE_UNAVAILABLE)

    monkeypatch.setattr(case.integrity.store, "write_tx", broken_tx)
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("read_file", "public/notes.txt"))
    assert str(error.value) in ("audit_unavailable", "store_unavailable")


# --- Section 5: denial-path audit completeness -----------------------------------


def test_denied_read_produces_durable_denial_audit_and_valid_chain(case):
    with pytest.raises(WorkspaceError):
        case.executor.execute(case.request("read_file", "private/notes.txt"))
    rows = all_events(case)
    types = [r[0] for r in rows]
    assert AuditEventType.REQUEST_RECEIVED.value in types
    assert AuditEventType.POLICY_DECIDED.value in types
    decided = [r for r in rows if r[0] == AuditEventType.POLICY_DECIDED.value]
    assert any(b"deny" in r[1] for r in decided), decided
    assert chain_valid(case)


def test_denied_listing_produces_durable_denial_audit(case):
    with pytest.raises(WorkspaceError):
        case.executor.execute(case.request("list_files", "private"))
    rows = all_events(case)
    types = [r[0] for r in rows]
    assert AuditEventType.REQUEST_RECEIVED.value in types
    assert AuditEventType.POLICY_DECIDED.value in types
    assert chain_valid(case)


def test_denial_audit_failure_still_fails_closed(case, monkeypatch):
    """Even the denial record itself failing must not convert to execution or a
    misleading success — the surfaced error is the audit failure."""
    fail_audit(case, monkeypatch, fail_phases=("initial",))
    with pytest.raises(WorkspaceError) as error:
        case.executor.execute(case.request("read_file", "private/notes.txt"))
    assert str(error.value) == "audit_unavailable"


def test_authorized_read_chain_remains_valid_after_success(case):
    case.executor.execute(case.request("read_file", "public/notes.txt"))
    case.executor.execute(case.request("list_files", "."))
    assert chain_valid(case)
