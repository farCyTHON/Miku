"""Closed failure codes; never expose raw paths, content, or native error messages."""

from typing import Literal

FailureCode = Literal[
    "invalid_request",
    "invalid_path",
    "unsafe_entry",
    "unsupported_platform",
    "filesystem_unavailable",
    "limit_exceeded",
    "invalid_content",
    "workspace_mismatch",
    "workspace_closed",
    "policy_denied",
    "policy_error",
    "execution_timeout",
    "approval_required",
    "approval_queue_full",
    "permit_unavailable",
    "operation_in_progress",
    "revoke_too_late",
    "store_unavailable",
    "audit_unavailable",
    "execution_outcome_unknown",
]


class WorkspaceError(Exception):
    """A sanitized failure that cannot grant authority or enable a fallback."""

    def __init__(self, code: FailureCode) -> None:
        self.code = code
        super().__init__(code)
