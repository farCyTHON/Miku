"""Security-validated reading of externally configured policy bundle files (M4.6.1).

The configuration layer proves that policy paths are well-formed and consistent;
this module proves that the files behind them are safe to trust, and reads their
canonical text exactly once. The U2 design decision (MILESTONE_4_6_DECISIONS.md):
validation returns the canonical text itself, and the future M4.6.2 composition
must build ``CedarPolicyBundle`` from that text — never by re-opening the path —
so the inspected content is structurally the loaded content. No re-read exists,
therefore no content-substitution window exists after validation returns.

Residual honesty (recorded in the decisions document): ``acl_is_owner_only`` is
path-based (GetNamedSecurityInfoW), so the ACL fact is proven about the path at
check time, not about the open handle. The post-read identity comparison closes
the substitution window within the validation sequence itself; provenance of a
mutable operator-owned file before validation begins is inherently outside any
point-in-time check and inside the documented same-user host trust boundary.
"""

import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from miku.policy.cedar import MAX_BUNDLE_TEXT_BYTES, canonical_bundle_text
from miku.storage._win32 import acl_is_owner_only

ValidationFailure = Literal[
    "policy_file_missing",
    "policy_file_type",
    "policy_file_reparse",
    "policy_file_permissions",
    "policy_file_size",
    "policy_file_encoding",
    "policy_file_substituted",
    "policy_file_unreadable",
]


class PolicyFileError(Exception):
    """One externally configured policy file failed validation. Closed codes only.

    Messages never include the path, file contents, or native error text.
    """

    def __init__(self, code: ValidationFailure) -> None:
        self.code = code
        super().__init__(code)


def _lstat(path: Path) -> os.stat_result:
    return os.lstat(path)


def _is_reparse(info: os.stat_result) -> bool:
    """Whether the entry is any reparse point — symlink, junction, or other.

    Windows marks every symlink and junction with FILE_ATTRIBUTE_REPARSE_POINT;
    rejecting the attribute wholesale refuses every reparse type, including ones
    not invented yet. A platform without the attribute cannot prove the negative,
    which fails closed rather than silently passing.
    """
    attributes = getattr(info, "st_file_attributes", None)
    if attributes is None:
        return sys.platform != "win32" and not stat.S_ISREG(info.st_mode)
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _prevalidate_path(path: Path) -> os.stat_result:
    """Existence, regular-file type and reparse rejection before any open."""
    try:
        info = _lstat(path)
    except FileNotFoundError:
        raise PolicyFileError("policy_file_missing") from None
    except OSError:
        raise PolicyFileError("policy_file_unreadable") from None
    if _is_reparse(info):
        # Reparse first: symlinks and junctions are the security-significant
        # case and must not be conflated with ordinary type mismatches.
        raise PolicyFileError("policy_file_reparse")
    if not stat.S_ISREG(info.st_mode):
        # Directories and every non-file object land here; the message never
        # discloses which.
        raise PolicyFileError("policy_file_type")
    return info


def read_validated_policy_text(path: Path) -> str:
    """Validate one externally configured policy file and return its canonical text.

    Sequence: path prevalidation (existence/type/reparse) → path ACL verification
    → one open, one bounded read, strict UTF-8 decode → post-read revalidation
    while the handle is still open: the path must still resolve to the very object
    the content was read from (volume + file-index identity), still a regular
    file, still free of reparse points. Any substitution inside the sequence is a
    closed ``policy_file_substituted`` failure. The returned text is the only
    artifact callers may use — re-opening the path afterwards would discard every
    guarantee this function establishes.
    """
    if not isinstance(path, Path) or not path.is_absolute():
        raise PolicyFileError("policy_file_unreadable")
    pre_info = _prevalidate_path(path)
    if not acl_is_owner_only(path):
        raise PolicyFileError("policy_file_permissions")
    try:
        source = path.open("rb")
    except OSError:
        raise PolicyFileError("policy_file_unreadable") from None
    with source:
        try:
            data = source.read(MAX_BUNDLE_TEXT_BYTES + 1)
        except OSError:
            raise PolicyFileError("policy_file_unreadable") from None
        if len(data) > MAX_BUNDLE_TEXT_BYTES:
            raise PolicyFileError("policy_file_size")
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise PolicyFileError("policy_file_encoding") from None
        # Identity proof while the handle is open: the object opened must be the
        # object pre-validated and ACL-checked (volume + file-index identity;
        # os.fstat on Windows is backed by GetFileInformationByHandle), and the
        # path must still name that same object now. A divergence either way
        # means the content read is not the content validation describes.
        handle_info = os.fstat(source.fileno())
        if handle_info.st_dev != pre_info.st_dev or handle_info.st_ino != pre_info.st_ino:
            raise PolicyFileError("policy_file_substituted")
        try:
            current = _lstat(path)
        except OSError:
            raise PolicyFileError("policy_file_substituted") from None
        if (
            not stat.S_ISREG(current.st_mode)
            or _is_reparse(current)
            or current.st_dev != handle_info.st_dev
            or current.st_ino != handle_info.st_ino
        ):
            raise PolicyFileError("policy_file_substituted")
    return canonical_bundle_text(text)


@dataclass(frozen=True, slots=True)
class ValidatedPolicyFiles:
    """Canonical validated bundle texts. ``schema_text`` None means packaged default."""

    policies_text: str
    schema_text: str | None


def read_validated_policy_files(
    policies_path: Path, schema_path: Path | None = None
) -> ValidatedPolicyFiles:
    """Validate and read the externally configured bundle inputs exactly once each.

    This is the M4.6.2 composition entry point: its result carries everything
    ``CedarPolicyBundle`` needs, so the engine never re-opens either path.
    """
    policies = read_validated_policy_text(policies_path)
    schema = read_validated_policy_text(schema_path) if schema_path is not None else None
    return ValidatedPolicyFiles(policies_text=policies, schema_text=schema)
