"""The sole application entry point to list_files, read_file, and write_file."""

import math
import time

from pydantic import ValidationError

from miku.domain.models import (
    AuthorizationDecision,
    Resource,
    ToolRequest,
    WriteFileCall,
    resource_for,
)
from miku.policy.deny import DenyAllPolicyEngine
from miku.policy.interface import PolicyEngine
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import ToolResult
from miku.workspace.paths import validate_path
from miku.workspace.sandbox import RestrictedWorkspace


class ToolExecutor:
    """Internal, dependency-injected boundary; default policy always denies.

    Test policies exercise primitives through this same boundary. No runtime
    option selects a permitting policy. Do not expose this service externally
    before integrity, durable audit, and the write approval/permit gates exist.
    """

    def __init__(
        self, workspace: RestrictedWorkspace, *, policy_engine: PolicyEngine | None = None
    ) -> None:
        self._workspace = workspace
        self._policy = policy_engine if policy_engine is not None else DenyAllPolicyEngine()

    def _authorize(self, request: ToolRequest, resource: Resource) -> str:
        try:
            result = self._policy.evaluate(request, resource)
            if not isinstance(result, AuthorizationDecision):
                raise WorkspaceError("policy_error")
            decision = AuthorizationDecision.model_validate(result)
        except Exception:
            raise WorkspaceError("policy_error") from None
        if decision.effect != "allow":
            raise WorkspaceError("policy_denied")
        if decision.policy_revision is None:
            raise WorkspaceError("policy_error")
        return decision.policy_revision

    def execute(
        self, request: ToolRequest, *, max_execution_seconds: float | None = None
    ) -> ToolResult:
        """Validate, authorize, prepare safe handles, then reauthorize and perform I/O.

        When supplied, the deadline is checked before each authorization phase and
        before the protected filesystem operation. It cannot preempt a native
        filesystem syscall once that syscall has started; bounded local I/O is
        the primary mitigation for that residual risk.
        """
        deadline: float | None = None
        if max_execution_seconds is not None:
            if not math.isfinite(max_execution_seconds) or max_execution_seconds <= 0:
                raise WorkspaceError("invalid_request")
            deadline = time.monotonic() + max_execution_seconds

        def fail_if_expired() -> None:
            if deadline is not None and time.monotonic() >= deadline:
                raise WorkspaceError("execution_timeout")

        fail_if_expired()
        try:
            request = ToolRequest.model_validate(request)
        except (ValidationError, ValueError, TypeError):
            raise WorkspaceError("invalid_request") from None
        if request.context.workspace_id != self._workspace.workspace_id:
            raise WorkspaceError("workspace_mismatch")
        parts = validate_path(
            request.call.arguments.path, allow_root=request.call.tool == "list_files"
        )
        content: bytes | None = None
        if isinstance(request.call, WriteFileCall):
            try:
                content = request.call.arguments.content.encode("utf-8", errors="strict")
            except UnicodeError:
                raise WorkspaceError("invalid_content") from None
            if len(content) > self._workspace.limits.max_file_bytes:
                raise WorkspaceError("limit_exceeded")
        # The resource comes only from the pinned workspace identity and the
        # components accepted by validate_path; tool arguments cannot name one.
        # Root listings use the workspace; subdirectory listings their directory.
        resource: Resource
        try:
            resource = resource_for(request.call.tool, self._workspace.workspace_id, parts)
        except (ValidationError, ValueError):
            raise WorkspaceError("invalid_path") from None
        fail_if_expired()
        revision = self._authorize(request, resource)
        fail_if_expired()

        def authorize() -> None:
            fail_if_expired()
            if self._authorize(request, resource) != revision:
                raise WorkspaceError("policy_error")
            fail_if_expired()

        try:
            fail_if_expired()
            return self._workspace._execute(request, parts, content, authorize)
        except WorkspaceError:
            raise
        except Exception:
            raise WorkspaceError("filesystem_unavailable") from None
