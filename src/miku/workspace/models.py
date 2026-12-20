"""Limits and immutable tool results; content is excluded from representations."""

from typing import Annotated, Literal

from pydantic import Field

from miku.domain.models import StrictModel


class WorkspaceLimits(StrictModel):
    max_file_bytes: Annotated[int, Field(ge=1, le=1_048_576)] = 1_048_576
    max_entries: Annotated[int, Field(ge=1, le=10_000)] = 1000


class FileEntry(StrictModel):
    name: str
    kind: Literal["file", "directory"]


class FileListing(StrictModel):
    entries: tuple[FileEntry, ...]


class FileContent(StrictModel):
    content: str = Field(repr=False)


class WriteReceipt(StrictModel):
    bytes_written: int


ToolResult = FileListing | FileContent | WriteReceipt


class RecoveryFileEntry(StrictModel):
    """Safe metadata for one workspace file inspected during startup recovery.

    The identity is read from an already-open handle. Paths are workspace-relative
    components, never host paths, and are accepted only after the same lexical
    validation used for ordinary workspace operations.
    """

    parent_path: str
    name: str
    size: int
    identity: tuple[int, int, int]


def file_identity_text(identity: tuple[int, int, int]) -> str:
    """Format an NTFS handle identity in the durable ``vol:index`` representation."""
    volume, high, low = identity
    return f"{volume:x}:{((high << 32) | low):x}"
