"""Portable lexical rejection before any native filesystem calls."""

import re

from miku.workspace.errors import WorkspaceError

_NAME = re.compile(r"[A-Za-z0-9_. -]+", re.ASCII)
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])", re.ASCII)


def validate_path(path: str, *, allow_root: bool = False) -> tuple[str, ...]:
    """Accept only unambiguous relative components; never decode or normalize."""
    if not isinstance(path, str) or not path or len(path) > 1024:
        raise WorkspaceError("invalid_path")
    if path == "." and allow_root:
        return ()
    parts = tuple(path.split("/"))
    if len(parts) > 16:
        raise WorkspaceError("invalid_path")
    for part in parts:
        if (
            not part
            or part in (".", "..")
            or len(part) > 255
            or _NAME.fullmatch(part) is None
            or part.startswith(" ")
            or part.endswith((" ", "."))
            or part.casefold().startswith(".miku-")
            or _DEVICE.fullmatch(part.split(".", 1)[0].rstrip(" ").upper()) is not None
        ):
            raise WorkspaceError("invalid_path")
    return parts


# Only A-Z -> a-z. Deliberately not str.lower()/str.casefold(): those map
# non-ASCII characters (U+0130, U+212A KELVIN SIGN, U+017F, ligatures, ...) onto
# ASCII letters, which Windows' ordinal case-insensitive comparison does not do.
_ASCII_CASE_FOLD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

PATH_KEY_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_. -/")
"""Every character that can occur in a ``path_key`` (lowercase grammar plus ``/``)."""


def path_key(parts: tuple[str, ...]) -> str:
    """Return the case-insensitive policy-matching key for validated components.

    Security-sensitive. Windows (NTFS, and ``CompareStringOrdinal`` with
    ``bIgnoreCase``) treats two names as the same when their characters are equal
    after mapping through the volume's upcase table. ``validate_path`` admits only
    ASCII ``[A-Za-z0-9_. -]``. Within that alphabet the upcase table maps exactly
    ``a-z`` to ``A-Z`` and leaves everything else unchanged, so two grammar-valid
    names are Windows-equivalent exactly when their ASCII-lowercased forms are
    equal. The key is therefore the ``/``-joined components with ASCII ``A-Z``
    lowered and nothing else changed.

    The key is used only for policy matching. It never replaces the path that is
    opened, stored, or reported. Components are revalidated here so a caller cannot
    obtain a key for a name outside the grammar, where this equivalence argument
    would not hold. Raises ``WorkspaceError("invalid_path")`` for anything else.
    """
    if not isinstance(parts, tuple) or not parts:
        raise WorkspaceError("invalid_path")
    joined = "/".join(parts)
    if validate_path(joined) != parts:
        raise WorkspaceError("invalid_path")
    key = joined.translate(_ASCII_CASE_FOLD)
    if not set(key) <= PATH_KEY_CHARACTERS:  # pragma: no cover - implied by the grammar
        raise WorkspaceError("invalid_path")
    return key
