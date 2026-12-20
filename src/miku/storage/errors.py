"""Closed failure codes for the durable store. Never carry paths, SQL or secrets."""

from enum import StrEnum


class StoreFailure(StrEnum):
    """Every public store failure is one of these closed codes."""

    UNSUPPORTED_PLATFORM = "unsupported_platform"
    UNSAFE_STATE_LOCATION = "unsafe_state_location"
    UNSAFE_STATE_PERMISSIONS = "unsafe_state_permissions"
    STORE_LOCKED = "store_locked"
    STORE_CORRUPT = "store_corrupt"
    STORE_SCHEMA_MISMATCH = "store_schema_mismatch"
    AUDIT_CHAIN_INVALID = "audit_chain_invalid"
    STORE_UNAVAILABLE = "store_unavailable"
    AUDIT_UNAVAILABLE = "audit_unavailable"
    ILLEGAL_TRANSITION = "illegal_transition"
    STATE_INVARIANT_VIOLATED = "state_invariant_violated"
    INVALID_INPUT = "invalid_input"
    PERMIT_UNAVAILABLE = "permit_unavailable"
    OPERATION_IN_PROGRESS = "operation_in_progress"
    REVOKE_TOO_LATE = "revoke_too_late"
    COMMIT_GATE_REFUSED = "commit_gate_refused"
    WORKSPACE_MISMATCH = "workspace_mismatch"
    TOOL_CONTRACT_MISMATCH = "tool_contract_mismatch"
    CONTENT_NOT_RETRIEVED = "content_not_retrieved"


class StoreErrorDetail(StrEnum):
    """Internal diagnostics for schema/migration failures: closed codes only.

    These never reach API clients — the control plane maps every store failure
    to a closed 500. They exist so diagnostics can distinguish integrity causes
    without leaking SQL text, paths or native exception messages.
    """

    MIGRATION_CHECKSUM_MISMATCH = "migration_checksum_mismatch"
    MIGRATION_UNKNOWN_VERSION = "migration_unknown_version"
    MIGRATION_EXECUTION_FAILED = "migration_execution_failed"
    MIGRATION_FK_VIOLATION = "migration_fk_violation"
    SCHEMA_TRIGGER_MISSING = "schema_trigger_missing"
    SCHEMA_EDGE_MISMATCH = "schema_edge_mismatch"
    SCHEMA_FK_VIOLATION = "schema_fk_violation"
    # RA-1: a migration changed the audit chain's identity (event count or head
    # hash), or a durable migration-integrity checkpoint disagrees with the chain.
    MIGRATION_AUDIT_IDENTITY_CHANGED = "migration_audit_identity_changed"


class StoreError(ValueError):
    """A durable-store operation failed closed. Publicly a closed code only.

    ``detail`` is internal diagnostic context for logs, never for clients."""

    def __init__(self, code: StoreFailure, detail: StoreErrorDetail | None = None) -> None:
        self.code = code
        self.detail = detail
        super().__init__(str(code) if detail is None else f"{code}/{detail}")
