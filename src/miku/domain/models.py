"""Domain contracts, not evidence of authentication or filesystem confinement."""

from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from miku.workspace.errors import WorkspaceError
from miku.workspace.paths import validate_path

Identifier = Annotated[
    str, StringConstraints(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
]
RelativePath = Annotated[str, StringConstraints(min_length=1, max_length=1024)]
Revision = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
DecisionEffect = Literal["allow", "deny"]
DecisionReason = Literal["policy_unavailable", "policy_denied", "policy_allowed", "policy_error"]


class StrictModel(BaseModel):
    """Reject coercion and extra fields; keep nested contracts immutable."""

    model_config = ConfigDict(
        strict=True,
        frozen=True,
        extra="forbid",
        validate_default=True,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )


class RequestContext(StrictModel):
    """Identity supplied by a future trusted gateway, never by tool arguments."""

    gateway_id: Identifier
    agent_id: Identifier
    session_id: Identifier
    workspace_id: Identifier


class ListFilesArguments(StrictModel):
    path: RelativePath = "."


class ReadFileArguments(StrictModel):
    path: RelativePath


class WriteFileArguments(StrictModel):
    path: RelativePath
    content: Annotated[str, StringConstraints(max_length=1_048_576)] = Field(repr=False)


class ListFilesCall(StrictModel):
    tool: Literal["list_files"] = "list_files"
    arguments: ListFilesArguments = Field(default_factory=ListFilesArguments)


class ReadFileCall(StrictModel):
    tool: Literal["read_file"] = "read_file"
    arguments: ReadFileArguments


class WriteFileCall(StrictModel):
    tool: Literal["write_file"] = "write_file"
    arguments: WriteFileArguments


ToolCall = Annotated[ListFilesCall | ReadFileCall | WriteFileCall, Field(discriminator="tool")]


class ToolRequest(StrictModel):
    """A typed request; path validation and canonical hashing are still required."""

    request_id: UUID
    context: RequestContext
    call: ToolCall


def _canonical_components(path: str) -> tuple[str, ...]:
    """Return validated components only when ``path`` is already canonical.

    Resource paths must be exactly the ``/``-joined output of ``validate_path``;
    root (``"."``) is never a valid directory or file resource path because the
    root listing is represented by ``WorkspaceResource``.
    """
    try:
        parts = validate_path(path)
    except WorkspaceError:
        raise ValueError("Resource paths must satisfy the workspace path grammar") from None
    if "/".join(parts) != path:
        raise ValueError("Resource paths must be canonical")
    return parts


class WorkspaceResource(StrictModel):
    """The workspace root; the resource for listing the root directory only."""

    kind: Literal["workspace"] = "workspace"
    workspace_id: Identifier


class DirectoryResource(StrictModel):
    """A non-root directory derived by ``ToolExecutor`` from validated components.

    Used only for ``list_files`` of a subdirectory, so a policy can distinguish
    the root listing (``WorkspaceResource``) from each specific directory. The
    path is never copied from a caller-supplied resource field.
    """

    kind: Literal["directory"] = "directory"
    workspace_id: Identifier
    path: RelativePath

    @model_validator(mode="after")
    def validate_path_grammar(self) -> Self:
        """Reject root, non-canonical, or grammar-violating directory paths."""
        _canonical_components(self.path)
        return self

    @property
    def components(self) -> tuple[str, ...]:
        """The validated, non-empty path components."""
        return tuple(self.path.split("/"))


class FileResource(StrictModel):
    """A candidate file resource, not a validated filesystem handle."""

    kind: Literal["file"] = "file"
    workspace_id: Identifier
    path: RelativePath

    @model_validator(mode="after")
    def validate_path_grammar(self) -> Self:
        """Reject root, non-canonical, or grammar-violating file paths."""
        _canonical_components(self.path)
        return self

    @property
    def components(self) -> tuple[str, ...]:
        """The validated, non-empty path components."""
        return tuple(self.path.split("/"))


Resource = Annotated[
    WorkspaceResource | DirectoryResource | FileResource, Field(discriminator="kind")
]


def resource_for(
    tool: Literal["list_files", "read_file", "write_file"],
    workspace_id: Identifier,
    parts: tuple[str, ...],
) -> WorkspaceResource | DirectoryResource | FileResource:
    """Derive the authorization resource from a pinned workspace and validated components.

    Root listings authorize against the workspace; subdirectory listings against
    that exact directory; file tools against the exact file.
    """
    if tool == "list_files":
        if not parts:
            return WorkspaceResource(workspace_id=workspace_id)
        return DirectoryResource(workspace_id=workspace_id, path="/".join(parts))
    return FileResource(workspace_id=workspace_id, path="/".join(parts))


class AuthorizationDecision(StrictModel):
    """A policy result; even an allow does not constitute an execution permit."""

    effect: DecisionEffect = "deny"
    reason: DecisionReason = "policy_unavailable"
    policy_revision: Revision | None = None

    @model_validator(mode="after")
    def validate_outcome(self) -> Self:
        """Prevent incomplete or contradictory results from representing allow."""
        if self.effect == "allow":
            if self.reason != "policy_allowed" or self.policy_revision is None:
                raise ValueError("Allow requires a policy revision and policy_allowed reason")
        elif self.reason == "policy_allowed":
            raise ValueError("Deny cannot carry a policy_allowed reason")
        return self
