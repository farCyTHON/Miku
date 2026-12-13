"""Verified startup integrity composition (M4.2, spec sections 11.3/14.1).

Security-sensitive. This module builds trusted boot state only from verified
values: the server's own advertised tools, the trusted packaged manifest, the
pinned workspace handle's identity and the durable registry. Nothing here
accepts caller-supplied fingerprints, client tool definitions or MCP arguments.

Startup ordering follows spec 14.2 up to the M4.2 boundary: workspace-instance
verification precedes fingerprint verification, which precedes boot registration.
Recovery/reconciliation of prior boots, pending approvals and issued permits is
M4.5 and deliberately absent: M4.2 never treats an old boot row as current, and
the boot row exists only when every verification passed. The resulting startup
invalidation dependency is documented in docs/MILESTONE_4_2.md.

Failure semantics (ADR-040 refusal pattern): mismatch audit events commit
independently as durable evidence because they ARE the outcome; no boot row,
registry overwrite or listener ever results from a failed verification.
"""

import threading
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from uuid import uuid4

from mcp.server.mcpserver import MCPServer

from miku.audit.chain import WorkspaceMismatchReason
from miku.config import Settings
from miku.domain.permits import BootState, ToolFingerprints
from miku.gateway.server import SERVER_NAME, SERVER_VERSION
from miku.integrity.fingerprints import fingerprint_tool_set, fingerprint_tools, sdk_version
from miku.integrity.manifest import ManifestError, load_manifest, verify_manifest
from miku.integrity.workspace_identity import (
    canonical_root_path,
    document_for,
    workspace_instance_id,
)
from miku.policy.deny import DENY_ALL_POLICY_REVISION
from miku.storage import repositories
from miku.storage.database import StateStore
from miku.storage.errors import StoreFailure
from miku.workspace.sandbox import RestrictedWorkspace


class IntegrityError(ValueError):
    """Startup integrity verification failed closed. Carries a closed code only."""

    def __init__(self, code: StoreFailure) -> None:
        self.code = code
        super().__init__(str(code))


def miku_version() -> str:
    """The installed miku-gateway version; startup fails closed if unavailable."""
    try:
        value = package_version("miku-gateway")
    except PackageNotFoundError:
        raise IntegrityError(StoreFailure.STORE_UNAVAILABLE) from None
    if type(value) is not str or not value:
        raise IntegrityError(StoreFailure.STORE_UNAVAILABLE)
    return value


def mismatch_reason(
    registration: repositories.WorkspaceRegistryRow,
    workspace_id: str,
    root_identity: tuple[int, int, int],
    root_path: str,
) -> WorkspaceMismatchReason:
    """Classify a registry mismatch: a move is told apart from a replacement.

    The instance digest covers the path, so a moved workspace always yields a
    different digest. Recomputing what the digest would have been at the
    registered path isolates the underlying directory identity: if that digest
    matches the registry, the directory itself is unchanged and only the
    location moved.
    """
    identity_at_registered_path = workspace_instance_id(
        document_for(workspace_id, registration.root_path, root_identity)
    )
    identity_same = identity_at_registered_path == registration.workspace_instance_id
    path_same = registration.root_path == root_path
    if identity_same and not path_same:
        return WorkspaceMismatchReason.PATH_MISMATCH
    if not identity_same and path_same:
        return WorkspaceMismatchReason.IDENTITY_MISMATCH
    return WorkspaceMismatchReason.IDENTITY_AND_PATH_MISMATCH


async def verify_startup_integrity(
    store: StateStore,
    workspace: RestrictedWorkspace,
    server: MCPServer,
    settings: Settings,
    *,
    policy_revision: str = DENY_ALL_POLICY_REVISION,
) -> BootState:
    """Verify workspace instance and tool contract, then register one trusted boot.

    The tool contract is computed from ``await server.list_tools()`` on the
    actual MCP server inside this composition; no other source of tool
    definitions is ever accepted. Returns the immutable boot state that the
    set-once holder consumes. On any mismatch or failure: evidence is audited
    when auditing is possible, nothing else mutates, and a closed error
    propagates — startup must not continue and no listener may start.
    """
    candidate_boot_id = str(uuid4())
    workspace_id = workspace.workspace_id

    # 1. Workspace-instance verification against the durable registry. The
    #    identity comes from the pinned root handle; the path from trusted
    #    configuration. No new filesystem lookup happens here.
    root_path = canonical_root_path(settings.workspace_root)
    instance_id = workspace_instance_id(
        document_for(workspace_id, root_path, workspace.root_identity)
    )
    registration = repositories.inspect_workspace_registration(store, workspace_id)
    if registration is not None and (
        registration.workspace_instance_id != instance_id or registration.root_path != root_path
    ):
        repositories.audit_workspace_mismatch(
            store,
            boot_id=candidate_boot_id,
            workspace_id=workspace_id,
            reason=mismatch_reason(registration, workspace_id, workspace.root_identity, root_path),
            registered_instance_id=registration.workspace_instance_id,
            actual_instance_id=instance_id,
        )
        raise IntegrityError(StoreFailure.WORKSPACE_MISMATCH)

    # 2. Tool-contract verification against the trusted packaged manifest.
    tools = await server.list_tools()
    per_tool = fingerprint_tools(tools)
    tool_set = fingerprint_tool_set(per_tool)
    try:
        manifest = load_manifest()
    except ManifestError:
        # A missing or malformed trusted package resource is not a comparable
        # mismatch; it is package corruption. Fail closed without comparison.
        raise IntegrityError(StoreFailure.TOOL_CONTRACT_MISMATCH) from None
    if not verify_manifest(manifest, per_tool, tool_set):
        expected_tools = manifest["tools"]
        mismatched = tuple(
            sorted(
                name
                for name, fingerprint in per_tool.items()
                if type(expected_tools) is not dict or expected_tools.get(name) != fingerprint
            )
        )
        repositories.audit_tool_fingerprint_mismatch(
            store,
            boot_id=candidate_boot_id,
            expected_tool_set_fingerprint=str(manifest["tool_set_fingerprint"]),
            actual_tool_set_fingerprint=tool_set,
            mismatched_tools=mismatched,
        )
        raise IntegrityError(StoreFailure.TOOL_CONTRACT_MISMATCH)

    # 3. Atomic registration: registry write, boot row, per-tool rows and the
    #    audit events commit together or not at all.
    record = repositories.BootRecord(
        boot_id=candidate_boot_id,
        started_at=store.now_ms(),
        gateway_id=settings.gateway_id,
        workspace_id=workspace_id,
        workspace_instance_id=instance_id,
        policy_revision=policy_revision,
        tool_set_fingerprint=tool_set,
        miku_version=miku_version(),
        mcp_version=sdk_version(),
    )
    repositories.register_verified_boot(
        store, record, tool_fingerprints=per_tool, workspace_root_path=root_path
    )

    # 4. Immutable boot state. BootState re-validates that the set fingerprint
    #    is derived from exactly these per-tool fingerprints.
    return BootState(
        boot_id=candidate_boot_id,
        gateway_id=settings.gateway_id,
        workspace_id=workspace_id,
        workspace_instance=instance_id,
        tool_server=f"{SERVER_NAME}/{SERVER_VERSION}",
        tool_fingerprints=ToolFingerprints(**per_tool),
        tool_set_fingerprint=tool_set,
        policy_revision=policy_revision,
    )


class VerifiedIntegrityHolder:
    """An immutable, set-once holder for one boot's verified integrity data.

    Later execution/intent integration reads fingerprints only through this
    holder — never from MCP arguments, client definitions or recomputation at
    request time. Initialization accepts only the ``BootState`` produced by
    ``verify_startup_integrity``; a second initialization with different values
    fails closed (the same values are an idempotent no-op), the state cannot be
    mutated through assignment (the model is frozen), and the M4.0.2 AST guard
    forbids ``model_copy``/``model_construct`` bypasses in production code.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state: BootState | None = None

    def initialize(self, state: BootState) -> None:
        """Set the verified boot state exactly once.

        Only a validated ``BootState`` instance is accepted — never raw values
        or caller-constructed fragments. A conflicting second initialization is
        a closed failure because it means two different boots claim to be current.
        """
        if type(state) is not BootState:
            raise IntegrityError(StoreFailure.INVALID_INPUT)
        with self._lock:
            if self._state is not None:
                if self._state == state:
                    return
                raise IntegrityError(StoreFailure.STATE_INVARIANT_VIOLATED)
            self._state = state

    @property
    def state(self) -> BootState:
        """The verified boot state; uninitialized access fails closed."""
        with self._lock:
            if self._state is None:
                raise IntegrityError(StoreFailure.STATE_INVARIANT_VIOLATED)
            return self._state

    @property
    def initialized(self) -> bool:
        """Whether verified state has been set; never itself evidence of currency."""
        with self._lock:
            return self._state is not None
