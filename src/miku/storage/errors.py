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


class StoreError(ValueError):
    """A durable-store operation failed closed. Carries a closed code only."""

    def __init__(self, code: StoreFailure) -> None:
        self.code = code
        super().__init__(str(code))
