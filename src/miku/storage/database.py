"""SQLite store initialization, hardening, migrations and startup verification.

Security-sensitive (M4.1, spec section 8). The store validates its location,
takes the single-instance lock, verifies an existing database read-only before
any write, applies migrations transactionally, and fails closed on any integrity
failure. A store that fails verification is never written to, never repaired and
never appended to; the incident goes only to the diagnostic channel (D-7).
"""

import hashlib
import logging
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from importlib.resources import files
from pathlib import Path
from typing import NamedTuple, Self, TypeVar

from miku.audit import chain as audit_chain
from miku.domain.permits import APPROVAL_TRANSITIONS, ATTEMPT_TRANSITIONS, PERMIT_TRANSITIONS
from miku.logging import LogEvent, log_event
from miku.storage import _win32
from miku.storage.errors import StoreError, StoreErrorDetail, StoreFailure

DATABASE_NAME = "miku.sqlite3"
LOCK_NAME = "miku.lock"
BUSY_TIMEOUT_MS = 2000


class MigrationSpec(NamedTuple):
    """One migration's closed execution metadata.

    ``fk_disabled_rebuild`` is explicit, never inferred from SQL text: rebuild
    migrations that drop and rename a parent table must run on a connection
    whose foreign-key enforcement was disabled *before* the transaction began
    (the pragma is a no-op inside one), with ``foreign_key_check`` verified
    inside the transaction before commit. SQLite documents that DROP TABLE's
    implicit delete is not deferred by ``defer_foreign_keys``.
    """

    version: int
    name: str
    fk_disabled_rebuild: bool = False


# In application order. Scripts are deterministic: their SHA-256 is computed
# over LF-normalized bytes and recorded on apply.
MIGRATIONS: tuple[MigrationSpec, ...] = (
    MigrationSpec(1, "0001_initial.sql"),
    MigrationSpec(2, "0002_control_read_events.sql", fk_disabled_rebuild=True),
)

# Every trigger the migration must create. Startup verification requires their
# exact presence so a tampered store that dropped a defense-in-depth trigger is
# refused even if the chain itself still verifies.
REQUIRED_TRIGGERS: frozenset[str] = frozenset(
    {
        "approvals_initial_state",
        "permits_initial_state",
        "permits_consistent_with_approval",
        "attempts_initial_state",
        "permits_state_guard",
        "approvals_state_guard",
        "attempts_phase_guard",
        "permits_attempt_outcome_guard",
        "permits_revoke_guard",
        "permits_binding_immutable",
        "approvals_binding_immutable",
        "attempts_identity_immutable",
        "attempts_file_id_write_once",
        "audit_no_update",
        "audit_no_delete",
        "audit_contiguous",
        "transitions_no_update",
        "transitions_no_delete",
        "approvals_no_delete",
        "permits_no_delete",
        "attempts_no_delete",
        "boots_no_delete",
        "transitions_edge_tables_sealed_i",
        "transitions_edge_tables_sealed_u",
        "transitions_edge_tables_sealed_d",
        "approval_edge_tables_sealed_i",
        "approval_edge_tables_sealed_u",
        "approval_edge_tables_sealed_d",
        "attempt_edge_tables_sealed_i",
        "attempt_edge_tables_sealed_u",
        "attempt_edge_tables_sealed_d",
        "pending_content_delete_guard",
    }
)


def _migration_script(name: str) -> bytes:
    """The migration script bytes with line endings normalized to LF."""
    data = files("miku.storage.migrations").joinpath(name).read_bytes()
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def _script_hash(name: str) -> str:
    return hashlib.sha256(_migration_script(name)).hexdigest()


def _split_statements(script: str) -> list[str]:
    """Split SQL into complete statements; trigger bodies stay intact.

    ``sqlite3.executescript`` is unusable for migrations because it commits any
    open transaction first; a failed migration must roll back atomically instead.
    """
    statements: list[str] = []
    pending = ""
    for line in script.splitlines(keepends=True):
        stripped = line.strip()
        if not pending.strip() and (stripped.startswith("--") or not stripped):
            continue
        pending += line
        if sqlite3.complete_statement(pending):
            statement = pending.strip()
            if statement and statement != ";":
                statements.append(statement)
            pending = ""
    if pending.strip():
        raise StoreError(StoreFailure.STORE_SCHEMA_MISMATCH)
    return statements


_E = TypeVar("_E")


def _edge_rows(table: Mapping[_E, frozenset[_E]]) -> list[tuple[str, str]]:
    return sorted((str(start), str(end)) for start, edges in table.items() for end in edges)


def expected_edges() -> dict[str, list[tuple[str, str]]]:
    """The exact edge-table contents derived from the domain state machines."""
    return {
        "approval_state_edges": _edge_rows(APPROVAL_TRANSITIONS),
        "permit_state_edges": _edge_rows(PERMIT_TRANSITIONS),
        "attempt_phase_edges": _edge_rows(ATTEMPT_TRANSITIONS),
    }


def _configure_connection(conn: sqlite3.Connection, *, write: bool) -> None:
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA recursive_triggers=OFF")
        conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        if write:
            conn.execute("PRAGMA secure_delete=ON")
            mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()
            if mode is None or str(mode[0]).lower() != "wal":
                raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
            conn.execute("PRAGMA synchronous=FULL")
            level = conn.execute("PRAGMA synchronous").fetchone()
            if level is None or int(level[0]) != 2:
                raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    except sqlite3.Error:
        raise StoreError(StoreFailure.STORE_CORRUPT) from None


def _connect(path: Path, *, read_only: bool) -> sqlite3.Connection:
    try:
        if read_only:
            uri = "file:" + str(path).replace("\\", "/") + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=2.0)
        else:
            conn = sqlite3.connect(path, isolation_level=None, timeout=2.0)
    except sqlite3.Error:
        raise StoreError(StoreFailure.STORE_CORRUPT) from None
    try:
        _configure_connection(conn, write=not read_only)
    except BaseException:
        conn.close()
        raise
    return conn


class StateStore:
    """An open, verified durable store. Connections are per operation, never shared.

    The store object itself is immutable configuration plus the instance lock;
    every public operation opens its own connection and explicit transaction, so
    the object is safe to share across threads.
    """

    def __init__(
        self,
        state_dir: Path,
        db_path: Path,
        lock_handle: int,
        clock: Callable[[], int],
    ) -> None:
        self._state_dir = state_dir
        self._db_path = db_path
        self._lock_handle = lock_handle
        self._clock = clock
        self._closed = False

    @property
    def database_path(self) -> Path:
        return self._db_path

    def now_ms(self) -> int:
        """The store clock in integer milliseconds since the Unix epoch."""
        value = self._clock()
        if type(value) is not int or value < 0:
            raise StoreError(StoreFailure.INVALID_INPUT)
        return value

    def connect(self, *, read_only: bool = False) -> sqlite3.Connection:
        """A fresh autocommit-mode connection with the mandatory pragmas applied."""
        if self._closed:
            raise StoreError(StoreFailure.STORE_UNAVAILABLE)
        return _connect(self._db_path, read_only=read_only)

    @contextmanager
    def read_tx(self) -> Iterator[sqlite3.Connection]:
        """One read-only connection unit of work for control-plane queries.

        Read-only connections never write, so no transaction state is needed;
        the mode itself is the guard (spec 12.6: checks cannot modify the file).
        """
        conn = self.connect(read_only=True)
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        """One ``BEGIN IMMEDIATE … COMMIT`` unit of work; any error rolls back.

        Transactions are never held open across filesystem I/O; repository
        operations perform their statements and return inside the block.
        """
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
        except BaseException:
            with suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
            raise
        else:
            conn.execute("COMMIT")
        finally:
            conn.close()

    def close(self) -> None:
        """Release the single-instance lock. Already-open operations finish first."""
        if not self._closed:
            self._closed = True
            _win32.release_instance_lock(self._lock_handle)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def verify_chain_read_only(self) -> audit_chain.ChainVerification:
        """Full audit-chain verification over a read-only connection."""
        conn = self.connect(read_only=True)
        try:
            return audit_chain.verify_chain(conn)
        finally:
            conn.close()


class _MigrationBatchFailed(Exception):
    """Internal control-flow sentinel: FK validation failed inside the batch."""


def _apply_migration(conn: sqlite3.Connection, version: int, name: str, now_ms: int) -> None:
    """Apply one migration script inside the caller's transaction."""
    script = _migration_script(name).decode("utf-8", errors="strict")
    for statement in _split_statements(script):
        conn.execute(statement)
    conn.execute(
        "INSERT INTO schema_migrations (version, name, script_sha256, applied_at)"
        " VALUES (?, ?, ?, ?)",
        (version, name.removesuffix(".sql"), _script_hash(name), now_ms),
    )


def _initialize_fresh(conn: sqlite3.Connection, now_ms: int) -> None:
    """Create a fresh store: migrations, edge seeds and meta in one transaction."""
    from miku.domain import canonical

    conn.execute("BEGIN IMMEDIATE")
    try:
        for migration in MIGRATIONS:
            _apply_migration(conn, migration.version, migration.name, now_ms)
        for table, rows in expected_edges().items():
            conn.executemany(f"INSERT INTO {table} (from_state, to_state) VALUES (?, ?)", rows)
        store_id = str(uuid.uuid4())
        conn.execute("INSERT INTO store_meta (key, value) VALUES ('store_id', ?)", (store_id,))
        conn.execute("INSERT INTO store_meta (key, value) VALUES ('created_at', ?)", (str(now_ms),))
        conn.execute(
            "INSERT INTO store_meta (key, value) VALUES ('audit_genesis', ?)",
            (canonical.audit_genesis_digest(store_id),),
        )
        conn.execute("INSERT INTO store_meta (key, value) VALUES ('edges_sealed', '1')")
        conn.execute("COMMIT")
    except BaseException:
        with suppress(sqlite3.Error):
            conn.execute("ROLLBACK")
        raise


def _has_user_schema(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT count(*) FROM sqlite_schema WHERE type IN ('table', 'trigger', 'index', 'view')"
    ).fetchone()
    return bool(row and row[0] > 0)


def _verify_quick_and_migrations(conn: sqlite3.Connection) -> list[int]:
    """Read-only: quick_check plus migration row verification.

    Returns the contiguous list of applied versions. Every applied row must be a
    known migration with a matching script hash; unknown or higher versions fail
    closed. Missing later migrations are reported by the caller, not here.
    """
    try:
        row = conn.execute("PRAGMA quick_check").fetchone()
    except sqlite3.Error:
        raise StoreError(StoreFailure.STORE_CORRUPT) from None
    if row is None or row[0] != "ok":
        raise StoreError(StoreFailure.STORE_CORRUPT)
    try:
        applied = conn.execute(
            "SELECT version, name, script_sha256 FROM schema_migrations ORDER BY version"
        ).fetchall()
    except sqlite3.Error:
        raise StoreError(
            StoreFailure.STORE_SCHEMA_MISMATCH, StoreErrorDetail.MIGRATION_UNKNOWN_VERSION
        ) from None
    if not applied or [row[0] for row in applied] != list(range(1, len(applied) + 1)):
        raise StoreError(
            StoreFailure.STORE_SCHEMA_MISMATCH, StoreErrorDetail.MIGRATION_UNKNOWN_VERSION
        )
    known = {migration.version: migration.name for migration in MIGRATIONS}
    for version, name, recorded_hash in applied:
        resource = known.get(version)
        if resource is None or resource.removesuffix(".sql") != name:
            raise StoreError(
                StoreFailure.STORE_SCHEMA_MISMATCH, StoreErrorDetail.MIGRATION_UNKNOWN_VERSION
            )
        if recorded_hash != _script_hash(resource):
            raise StoreError(
                StoreFailure.STORE_SCHEMA_MISMATCH, StoreErrorDetail.MIGRATION_CHECKSUM_MISMATCH
            )
    return [int(row[0]) for row in applied]


def _verify_schema_objects(conn: sqlite3.Connection) -> None:
    """Read-only: required triggers, exact edge tables and foreign-key consistency."""
    triggers = {
        row[0] for row in conn.execute("SELECT name FROM sqlite_schema WHERE type = 'trigger'")
    }
    if not REQUIRED_TRIGGERS.issubset(triggers):
        raise StoreError(
            StoreFailure.STORE_SCHEMA_MISMATCH, StoreErrorDetail.SCHEMA_TRIGGER_MISSING
        )
    for table, expected in expected_edges().items():
        rows = sorted(
            (str(r[0]), str(r[1]))
            for r in conn.execute(f"SELECT from_state, to_state FROM {table}")
        )
        if rows != expected:
            raise StoreError(
                StoreFailure.STORE_SCHEMA_MISMATCH, StoreErrorDetail.SCHEMA_EDGE_MISMATCH
            )
    try:
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    except sqlite3.Error:
        raise StoreError(StoreFailure.STORE_CORRUPT) from None
    if violations:
        raise StoreError(
            StoreFailure.STATE_INVARIANT_VIOLATED, StoreErrorDetail.SCHEMA_FK_VIOLATION
        )


def _report_integrity_failure(
    code: StoreFailure,
    detail: audit_chain.ChainVerificationError | None,
    store_detail: "StoreErrorDetail | None" = None,
) -> None:
    """Diagnostics-only incident reporting (D-7): never audit, never free text.

    The composed reason code is a pair of closed enum values — never a native
    message — so trusted diagnostics can distinguish integrity causes while
    untrusted surfaces still see only the closed public code.
    """
    reason = str(code) if store_detail is None else f"{code}/{store_detail}"
    log_event(
        LogEvent.STORE_INTEGRITY_FAILURE,
        reason_code=reason,
        seq=detail.seq if detail is not None else None,
        level=logging.ERROR,
    )


def _prepare_location(state_dir: Path) -> None:
    """Validate the state directory, creating it with a private DACL if missing."""
    if not state_dir.is_absolute() or str(state_dir).startswith(("\\\\", "//")):
        raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
    if ".." in state_dir.parts:
        raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
    if state_dir.exists():
        if not state_dir.is_dir():
            raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
    else:
        try:
            user_sid = _win32.current_user_sid()
            state_dir.parent.mkdir(parents=True, exist_ok=True)
            _win32.create_private_directory(state_dir, user_sid)
        except StoreError:
            raise
        except OSError:
            raise StoreError(StoreFailure.STORE_UNAVAILABLE) from None
    _win32.validate_local_ntfs_directory(state_dir)
    if not _win32.acl_is_owner_only(state_dir):
        raise StoreError(StoreFailure.UNSAFE_STATE_PERMISSIONS)


def open_store(state_dir: Path, *, clock: Callable[[], int] | None = None) -> StateStore:
    """Open or initialize the durable store, failing closed on any integrity issue.

    Order (spec 14.2, store part): location validation, DACL verification,
    single-instance lock, then — for an existing database — read-only quick_check,
    migration verification, foreign-key check and full chain verification before
    any write connection is opened. Missing later migrations apply in one
    transaction only after those checks pass. A fresh database initializes inside
    one transaction. No listener may start before this returns.
    """
    if clock is None:
        clock = lambda: int(time.time() * 1000)  # noqa: E731
    _prepare_location(state_dir)
    db_path = state_dir / DATABASE_NAME
    lock_handle = _win32.acquire_instance_lock(state_dir / LOCK_NAME)
    try:
        now = clock()
        if type(now) is not int or now < 0:
            raise StoreError(StoreFailure.INVALID_INPUT)
        initialize = not db_path.exists()
        if not initialize:
            code: StoreFailure | None = None
            detail: audit_chain.ChainVerificationError | None = None
            store_detail: StoreErrorDetail | None = None
            try:
                ro = _connect(db_path, read_only=True)
                try:
                    if _has_user_schema(ro):
                        applied = _verify_quick_and_migrations(ro)
                        audit_chain.verify_chain(ro)
                    else:
                        # A rolled-back first initialization left no state to preserve.
                        applied = []
                        initialize = True
                finally:
                    ro.close()
            except audit_chain.ChainVerificationError as error:
                code, detail = StoreFailure.AUDIT_CHAIN_INVALID, error
            except StoreError as error:
                code = error.code
                store_detail = error.detail
            except sqlite3.Error:
                # Unreadable or malformed database bytes fail closed as corruption;
                # raw sqlite errors never escape the storage boundary.
                code = StoreFailure.STORE_CORRUPT
            if code is not None:
                _report_integrity_failure(code, detail, store_detail)
                raise StoreError(code, store_detail)
            missing = [migration for migration in MIGRATIONS if migration.version not in applied]
            if missing:
                conn = _connect(db_path, read_only=False)
                migration_detail: StoreErrorDetail = StoreErrorDetail.MIGRATION_EXECUTION_FAILED
                try:
                    if any(migration.fk_disabled_rebuild for migration in missing):
                        # PRAGMA foreign_keys is a no-op inside a transaction, so
                        # enforcement is disabled here, in autocommit, BEFORE the
                        # batch begins — the SQLite-prescribed rebuild procedure.
                        # foreign_key_check inside the transaction remains the
                        # integrity authority before commit, and enforcement is
                        # restored on this connection immediately after it.
                        conn.execute("PRAGMA foreign_keys=OFF")
                    conn.execute("BEGIN IMMEDIATE")
                    for migration in missing:
                        _apply_migration(conn, migration.version, migration.name, now)
                        if migration.fk_disabled_rebuild:
                            violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                            if violations:
                                migration_detail = StoreErrorDetail.MIGRATION_FK_VIOLATION
                                raise _MigrationBatchFailed()
                    conn.execute("COMMIT")
                except BaseException:
                    with suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    with suppress(sqlite3.Error):
                        conn.execute("PRAGMA foreign_keys=ON")
                    conn.close()
                    _report_integrity_failure(
                        StoreFailure.STORE_SCHEMA_MISMATCH, None, migration_detail
                    )
                    raise StoreError(StoreFailure.STORE_SCHEMA_MISMATCH, migration_detail) from None
                with suppress(sqlite3.Error):
                    conn.execute("PRAGMA foreign_keys=ON")
                conn.close()
            # Post-migration schema-object verification is read-only again.
            try:
                ro = _connect(db_path, read_only=True)
                try:
                    _verify_schema_objects(ro)
                finally:
                    ro.close()
            except sqlite3.Error:
                _report_integrity_failure(StoreFailure.STORE_CORRUPT, None)
                raise StoreError(StoreFailure.STORE_CORRUPT) from None
        if initialize:
            conn = _connect(db_path, read_only=False)
            try:
                _initialize_fresh(conn, now)
            except sqlite3.Error:
                conn.close()
                raise StoreError(StoreFailure.STORE_SCHEMA_MISMATCH) from None
            except BaseException:
                conn.close()
                raise
            conn.close()
        if not _win32.acl_is_owner_only(db_path):
            raise StoreError(StoreFailure.UNSAFE_STATE_PERMISSIONS)
        return StateStore(state_dir, db_path, lock_handle, clock)
    except BaseException:
        _win32.release_instance_lock(lock_handle)
        raise
