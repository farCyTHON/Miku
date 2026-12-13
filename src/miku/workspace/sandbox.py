"""A pinned workspace and private handle-based implementations of three tools."""

import secrets
import sys
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from threading import RLock
from typing import TYPE_CHECKING, Self

from miku.domain.models import Identifier, ToolRequest, WriteFileCall
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import (
    FileContent,
    FileEntry,
    FileListing,
    ToolResult,
    WorkspaceLimits,
    WriteReceipt,
)
from miku.workspace.paths import validate_path

if TYPE_CHECKING:
    from miku.workspace._windows import Handle


class RestrictedWorkspace:
    """Pin an existing dedicated workspace for trusted application composition.

    Provisioning is explicit and external to tool execution. This class is not
    an OS sandbox, and its private methods are not an authorization API.
    """

    def __init__(
        self, root: Path, workspace_id: Identifier, *, limits: WorkspaceLimits | None = None
    ) -> None:
        if sys.platform != "win32":
            raise WorkspaceError("unsupported_platform")
        from miku.workspace import _windows

        if not root.is_absolute() or len(root.parts) < 2 or root.drive.startswith("\\"):
            raise WorkspaceError("invalid_path")
        if any(part in (".", "..") for part in root.parts[1:]):
            raise WorkspaceError("invalid_path")
        # Root configuration is trusted, but obvious broad host roots are forbidden.
        if root in (Path.home(), Path.cwd()):
            raise WorkspaceError("invalid_path")
        self.workspace_id = workspace_id
        self.limits = WorkspaceLimits.model_validate(
            limits if limits is not None else WorkspaceLimits()
        )
        self._native = _windows
        self._lock = RLock()
        self._handles = ExitStack()
        self._closed = False
        try:
            parent = self._handles.enter_context(_windows.open_volume(root.anchor))
            for component in root.parts[1:]:
                child = _windows.open_child(parent, component, directory=True)
                if child is None:
                    raise WorkspaceError("filesystem_unavailable")
                parent = self._handles.enter_context(child)
                if not _windows.inspect_handle(parent).directory:
                    raise WorkspaceError("unsafe_entry")
            self._root = parent
            self._identity = _windows.inspect_handle(parent).identity
        except BaseException:
            self._handles.close()
            raise

    @property
    def root_identity(self) -> tuple[int, int, int]:
        """The pinned root directory's filesystem identity, captured at open time.

        Read-only trusted input for startup integrity verification (M4.2): the
        ``(volume serial, file index high, file index low)`` tuple obtained from
        the pinned handle when the workspace was opened. This is the same
        immutable value ``_execute`` re-verifies on every operation; exposing it
        performs no filesystem access and grants no mutable state access.
        """
        return self._identity

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        """Close all owned handles, serialized with any in-flight operation."""
        with self._lock:
            self._closed = True
            self._handles.close()

    def _directory(self, parts: tuple[str, ...], stack: ExitStack) -> "Handle":
        parent = self._root
        for name in parts:
            child = self._native.open_child(parent, name, directory=True)
            if child is None:
                raise WorkspaceError("filesystem_unavailable")
            parent = stack.enter_context(child)
            if not self._native.inspect_handle(parent, expected_name=name).directory:
                raise WorkspaceError("unsafe_entry")
        return parent

    def _execute(
        self,
        request: ToolRequest,
        parts: tuple[str, ...],
        content: bytes | None,
        authorize: Callable[[], None],
        *,
        staging_name: str | None = None,
        commit_gate: "Callable[[tuple[int, int, int]], None] | None" = None,
    ) -> ToolResult:
        """Called only by ToolExecutor; authorize again after handles are checked.

        For permit-gated writes (M4.4) the executor supplies the staging name
        recorded in the execution-attempt row and the commit-gate callback;
        the workspace never generates a second name and never learns what a
        permit is beyond the callback it must invoke before the rename.
        """
        with self._lock, ExitStack() as stack:
            if self._closed:
                raise WorkspaceError("workspace_closed")
            info = self._native.inspect_handle(self._root)
            if info.identity != self._identity or not info.directory:
                raise WorkspaceError("unsafe_entry")
            if request.call.tool == "list_files":
                directory = self._directory(parts, stack)
                authorize()
                if not self._native.inspect_handle(directory).directory:
                    raise WorkspaceError("unsafe_entry")
                return self._list_files(directory)
            parent = self._directory(parts[:-1], stack)
            write = isinstance(request.call, WriteFileCall)
            handle = self._native.open_child(
                parent, parts[-1], directory=False, write=write, missing_ok=write
            )
            if handle is not None:
                stack.enter_context(handle)
                info = self._native.inspect_handle(handle, expected_name=parts[-1])
                if info.directory:
                    raise WorkspaceError("unsafe_entry")
                if info.size > self.limits.max_file_bytes:
                    raise WorkspaceError("limit_exceeded")
            authorize()
            # The policy callback may run arbitrary trusted code. Recheck metadata,
            # including links, before touching data; sharing alone cannot freeze it.
            if handle is not None:
                info = self._native.inspect_handle(handle, expected_name=parts[-1])
                if info.directory:
                    raise WorkspaceError("unsafe_entry")
                if info.size > self.limits.max_file_bytes:
                    raise WorkspaceError("limit_exceeded")
            if not self._native.inspect_handle(parent).directory:
                raise WorkspaceError("unsafe_entry")
            if write:
                if content is None:
                    raise WorkspaceError("invalid_content")
                return self._write_file(
                    parent,
                    parts[-1],
                    handle,
                    content,
                    staging_name=staging_name,
                    commit_gate=commit_gate,
                )
            if handle is None:
                raise WorkspaceError("filesystem_unavailable")
            return self._read_file(handle, info.size)

    def _list_files(self, directory: "Handle") -> FileListing:
        names = self._native.directory_names(directory, self.limits.max_entries)
        entries: list[FileEntry] = []
        seen: set[str] = set()
        for name in names:
            if len(validate_path(name)) != 1 or name.casefold() in seen:
                raise WorkspaceError("unsafe_entry")
            seen.add(name.casefold())
            child = self._native.open_child(directory, name)
            if child is None:
                raise WorkspaceError("filesystem_unavailable")
            with child:
                info = self._native.inspect_handle(child, expected_name=name)
                entries.append(FileEntry(name=name, kind="directory" if info.directory else "file"))
        return FileListing(entries=tuple(sorted(entries, key=lambda entry: entry.name)))

    def _read_file(self, handle: "Handle", expected_size: int) -> FileContent:
        content = self._native.read_bytes(handle, self.limits.max_file_bytes)
        if len(content) != expected_size:
            raise WorkspaceError("filesystem_unavailable")
        try:
            return FileContent(content=content.decode("utf-8", errors="strict"))
        except UnicodeError:
            raise WorkspaceError("invalid_content") from None

    def _write_file(
        self,
        parent: "Handle",
        name: str,
        handle: "Handle | None",
        content: bytes,
        *,
        staging_name: str | None = None,
        commit_gate: "Callable[[tuple[int, int, int]], None] | None" = None,
    ) -> WriteReceipt:
        """Stage exact bytes, pass the commit gate, then rename exactly once.

        The rename is the point of no return: afterwards the handle refers to
        the committed target, so the discard-by-handle cleanup path must never
        run. Post-rename verification proves the committed identity equals the
        identity recorded at the commit gate; any verification failure means
        the outcome cannot be proven, never an ordinary failure.
        """
        if staging_name is None:
            staging_name = ".miku-stage-" + secrets.token_hex(32) + ".tmp"
        created = self._native.open_child(
            parent, staging_name, directory=False, write=True, create=True
        )
        if created is None:
            raise WorkspaceError("filesystem_unavailable")
        with created:
            try:
                info = self._native.inspect_handle(created, expected_name=staging_name)
                if info.directory:
                    raise WorkspaceError("unsafe_entry")
                self._native.write_bytes(created, content)
                info = self._native.inspect_handle(created, expected_name=staging_name)
                if info.directory or info.size != len(content):
                    raise WorkspaceError("unsafe_entry")
                if not self._native.inspect_handle(parent).directory:
                    raise WorkspaceError("unsafe_entry")
                staged_identity = info.identity
                if commit_gate is not None:
                    # The durable COMMIT_ISSUED record must commit inside this
                    # callback, before the rename below can happen (spec 9.2).
                    commit_gate(staged_identity)
                if handle is not None:
                    # Replacement cannot occur while our old exclusive handle is open.
                    # The following rename never follows a substituted destination link.
                    handle.close()
                self._native.rename_created(created, parent, name, replace=handle is not None)
            except BaseException:
                self._native.discard_created(created)
                raise
            # The rename committed: the handle now refers to the target. Nothing
            # past this line may discard, and nothing here may be re-executed.
            try:
                renamed = self._native.inspect_handle(created, expected_name=name)
            except WorkspaceError:
                raise WorkspaceError("execution_outcome_unknown") from None
            if renamed.directory or renamed.identity != staged_identity:
                raise WorkspaceError("execution_outcome_unknown")
        return WriteReceipt(bytes_written=len(content))
