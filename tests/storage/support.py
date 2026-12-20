"""Test support for the durable store: deterministic clocks and legal seed rows.

Seed helpers insert rows the way the real system will: approvals begin as
``PENDING_APPROVAL`` and transition legally, permits begin as ``ISSUED``. Direct
terminal-state inserts are impossible by trigger design, so tests that need a
terminal row drive it through the legal transitions.
"""

import uuid
from pathlib import Path

from miku.storage.database import StateStore, open_store
from miku.storage.repositories import BootRecord, register_boot


class Clock:
    """A deterministic integer-millisecond clock for storage tests."""

    def __init__(self, start: int = 1_000_000) -> None:
        self.now = start

    def __call__(self) -> int:
        return self.now

    def advance(self, ms: int) -> None:
        self.now += ms


def fresh_store(tmp_path: Path, clock: Clock | None = None, name: str = "state") -> StateStore:
    return open_store(tmp_path / name, clock=(clock or Clock()))


def new_boot(store: StateStore, clock_now: int, *, workspace_instance: str = "wsi") -> BootRecord:
    boot = BootRecord(
        boot_id=str(uuid.uuid4()),
        started_at=clock_now,
        gateway_id="gw",
        workspace_id="ws",
        workspace_instance_id=workspace_instance,
        policy_revision="rev1",
        tool_set_fingerprint="fp",
        miku_version="0.1.0",
        mcp_version="2.3.0",
    )
    register_boot(store, boot)
    return boot


def insert_approval(
    store: StateStore,
    boot: BootRecord,
    *,
    session_id: str | None = None,
    intent_hash: str | None = None,
    created_at: int = 1_000_000,
    content: bool = False,
) -> tuple[str, str, str]:
    """Insert one PENDING_APPROVAL approval row; return (approval_id, session, intent_hash)."""
    approval_id = str(uuid.uuid4())
    session = session_id or str(uuid.uuid4())
    ih = intent_hash or uuid.uuid4().hex * 2
    conn = store.connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO approval_requests (approval_id, boot_id, origin_request_id, intent_hash,"
            " intent_mj1, gateway_id, agent_id, session_id, workspace_id, workspace_instance_id,"
            " tool, resource_kind, resource_path, resource_path_key, policy_revision,"
            " tool_fingerprint, tool_set_fingerprint, content_sha256, content_bytes, state,"
            " created_at, expires_at, decided_at, decided_by, reason_code) VALUES"
            " (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                approval_id,
                boot.boot_id,
                str(uuid.uuid4()),
                ih,
                b"{}",
                "gw",
                "agent",
                session,
                "ws",
                boot.workspace_instance_id,
                "write_file",
                "file",
                "a.txt",
                "a.txt",
                "rev1",
                "fp",
                "fp",
                "c" * 64,
                3,
                "PENDING_APPROVAL",
                created_at,
                created_at + 240_000,
                None,
                None,
                None,
            ),
        )
        if content:
            conn.execute(
                "INSERT INTO pending_contents (approval_id, content, content_sha256)"
                " VALUES (?, ?, ?)",
                (approval_id, b"protected-bytes", "c" * 64),
            )
        conn.execute("COMMIT")
    finally:
        conn.close()
    return approval_id, session, ih


def approve(store: StateStore, approval_id: str, *, decided_at: int) -> None:
    """Drive one pending approval through the legal A2 transition."""
    conn = store.connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.execute(
            "UPDATE approval_requests SET state = 'APPROVED', decided_at = ?"
            " WHERE approval_id = ? AND state = 'PENDING_APPROVAL'",
            (decided_at, approval_id),
        )
        assert cursor.rowcount == 1
        conn.execute("COMMIT")
    finally:
        conn.close()


def insert_permit(
    store: StateStore,
    boot: BootRecord,
    approval_id: str,
    *,
    session_id: str,
    intent_hash: str,
    issued_at: int = 1_000_000,
    secret_hash: str | None = None,
) -> str:
    """Insert one ISSUED permit bound to an APPROVED approval; return its id."""
    permit_id = str(uuid.uuid4())
    conn = store.connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO permits (permit_id, approval_id, boot_id, intent_hash, binding_digest,"
            " secret_hash, gateway_id, agent_id, session_id, workspace_id, workspace_instance_id,"
            " tool, tool_fingerprint, tool_set_fingerprint, policy_revision, issued_at, expires_at,"
            " state, state_changed_at, terminal_reason) VALUES"
            " (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                permit_id,
                approval_id,
                boot.boot_id,
                intent_hash,
                uuid.uuid4().hex * 2,
                secret_hash or uuid.uuid4().hex * 2,
                "gw",
                "agent",
                session_id,
                "ws",
                boot.workspace_instance_id,
                "write_file",
                "fp",
                "fp",
                "rev1",
                issued_at,
                issued_at + 120_000,
                "ISSUED",
                issued_at,
                None,
            ),
        )
        conn.execute("COMMIT")
    finally:
        conn.close()
    return permit_id


def seed_active_permit(
    store: StateStore,
    boot: BootRecord,
    *,
    session_id: str | None = None,
    intent_hash: str | None = None,
    now: int = 1_000_000,
) -> tuple[str, str, str, str]:
    """An APPROVED approval with one ISSUED permit; return (approval, permit, session, intent)."""
    approval_id, session, ih = insert_approval(
        store, boot, session_id=session_id, intent_hash=intent_hash, created_at=now
    )
    approve(store, approval_id, decided_at=now + 100)
    permit_id = insert_permit(
        store, boot, approval_id, session_id=session, intent_hash=ih, issued_at=now + 100
    )
    return approval_id, permit_id, session, ih


def row(store: StateStore, sql: str, params: tuple[object, ...] = ()) -> tuple[object, ...] | None:
    conn = store.connect()
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def rows(store: StateStore, sql: str, params: tuple[object, ...] = ()) -> list[tuple[object, ...]]:
    conn = store.connect()
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def audit_events(store: StateStore) -> list[tuple[object, ...]]:
    return rows(
        store,
        "SELECT seq, event_type, actor_kind, approval_id, permit_id FROM audit_events ORDER BY seq",
    )


def audit_types(store: StateStore) -> list[str]:
    return [str(r[1]) for r in audit_events(store)]
