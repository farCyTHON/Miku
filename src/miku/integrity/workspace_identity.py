"""Canonical workspace-instance identity (M4.2, spec section 5.x/11; ADR-041).

Security-sensitive. The identity document binds the trusted workspace
configuration to the actual directory on disk through the pinned root handle's
filesystem identity — never through a fresh path lookup. The integrity module
consumes the read-only identity property of ``RestrictedWorkspace``; it does not
open, resolve or stat any path itself.

Document schema ``miku-workspace-instance/1`` (closed; recorded in ADR-041)::

    {
      "v": "miku-workspace-instance/1",
      "workspace_id": "demo-workspace",
      "root_path": "c:/users/example/workspace",
      "root_identity": {"volume_serial": 0, "index_high": 0, "index_low": 0}
    }

``root_path`` is the trusted configured absolute path, canonicalized to
lowercase with forward separators and no trailing slash. NTFS is
case-insensitive (the workspace backend rejects case-sensitive directories), so
case normalization cannot merge two genuinely different directories, while it
prevents accidental identity drift from spelling differences. No timestamps,
random values or directory-content data enter the document.
"""

import re
from pathlib import Path
from typing import Final

from pydantic import TypeAdapter, ValidationError

from miku.domain import canonical
from miku.domain.models import Identifier

_ANCHOR = re.compile(r"^[a-z]:$", re.ASCII)
_IDENTIFIER: Final = TypeAdapter(Identifier)

ROOT_IDENTITY_FIELDS: Final = ("volume_serial", "index_high", "index_low")


def canonical_root_path(root: Path) -> str:
    """The canonical comparison form of the trusted absolute workspace root.

    Lowercase, forward slashes, no trailing slash, no ``.``/``..`` components.
    This is a string normalization of trusted configuration only — it never
    touches the filesystem, and it cannot normalize away a genuine move because
    distinct directories differ in more than case on a case-insensitive volume.
    """
    if not isinstance(root, Path) or not root.is_absolute() or len(root.parts) < 2:
        raise canonical.CanonicalError("mj1_invalid_string")
    if root.drive.startswith("\\") or any(part in (".", "..") for part in root.parts[1:]):
        raise canonical.CanonicalError("mj1_invalid_string")
    parts = [part.lower() for part in root.parts]
    anchor = parts[0].rstrip("\\/").lower()
    if _ANCHOR.fullmatch(anchor) is None:
        raise canonical.CanonicalError("mj1_invalid_string")
    joined = anchor + "/" + "/".join(parts[1:])
    if "//" in joined or len(joined) > 1024:
        raise canonical.CanonicalError("mj1_invalid_string")
    return joined


def document_for(
    workspace_id: str,
    canonical_path: str,
    root_identity: tuple[int, int, int],
) -> dict[str, object]:
    """The closed ``miku-workspace-instance/1`` document from trusted values.

    ``canonical_path`` must be the output of ``canonical_root_path`` and
    ``root_identity`` the pinned root handle's ``(volume serial, file index
    high, file index low)`` tuple exposed by ``RestrictedWorkspace`` — never a
    fresh lookup. Accepting the canonical string lets startup verification
    reconstruct what the digest would have been at the registered path, which
    is how a move (same identity, new path) is told apart from a replacement.
    """
    if type(workspace_id) is not str:
        raise canonical.CanonicalError("mj1_invalid_string")
    try:
        validated_id = _IDENTIFIER.validate_python(workspace_id)
    except ValidationError:
        raise canonical.CanonicalError("mj1_invalid_string") from None
    if type(canonical_path) is not str or not canonical_path or "\\" in canonical_path:
        raise canonical.CanonicalError("mj1_invalid_string")
    if canonical_path != canonical_path.lower() or "//" in canonical_path:
        raise canonical.CanonicalError("mj1_invalid_string")
    if type(root_identity) is not tuple or len(root_identity) != 3:
        raise canonical.CanonicalError("mj1_unsupported_type")
    volume, index_high, index_low = root_identity
    for element in (volume, index_high, index_low):
        if type(element) is not int or not 0 <= element <= canonical.MAX_SAFE_INTEGER:
            raise canonical.CanonicalError("mj1_integer_out_of_range")
    return {
        "v": "miku-workspace-instance/1",
        "workspace_id": str(validated_id),
        "root_path": canonical_path,
        "root_identity": {
            "volume_serial": volume,
            "index_high": index_high,
            "index_low": index_low,
        },
    }


def identity_document(
    workspace_id: str,
    root: Path,
    root_identity: tuple[int, int, int],
) -> dict[str, object]:
    """The identity document for the trusted configured root path."""
    return document_for(workspace_id, canonical_root_path(root), root_identity)


def workspace_instance_id(document: dict[str, object]) -> str:
    """``H("miku-workspace-instance/1", MJ1(document))`` — null forbidden."""
    return canonical.workspace_instance_digest(document)
