"""Workspace-instance identity tests: documents, canonical paths, stability."""

import sys
from pathlib import Path

import pytest

from miku.domain import canonical
from miku.integrity.workspace_identity import (
    canonical_root_path,
    document_for,
    identity_document,
    workspace_instance_id,
)

if sys.platform != "win32":
    pytest.skip("workspace identity requires the Windows backend", allow_module_level=True)

from tests.integrity.support import IntegrityCase

# --- canonical path normalization ------------------------------------------------


def test_canonical_path_lowercases_and_forward_slashes(tmp_path):
    root = tmp_path / "WorkSpace"
    canonical = canonical_root_path(root)
    assert canonical == canonical.lower()
    assert "\\" not in canonical
    assert canonical.endswith("/workspace")
    assert canonical.startswith("c:/") or canonical[1] == ":"


def test_canonical_path_rejects_relative_and_traversal():
    for bad in (Path("relative/path"), Path(".."), Path("/")):
        with pytest.raises(canonical.CanonicalError):
            canonical_root_path(bad)


def test_canonical_path_case_differences_do_not_drift(tmp_path):
    """The same directory spelled with different case yields the same identity."""
    lower = canonical_root_path(tmp_path / "workspace")
    upper = canonical_root_path(tmp_path / "WORKSPACE")
    mixed = canonical_root_path(tmp_path / "WorkSpace")
    assert lower == upper == mixed


# --- identity document ------------------------------------------------------------


def test_identity_document_schema_and_digest(tmp_path):
    root = tmp_path / "workspace"
    with IntegrityCase(tmp_path) as case:
        identity = case.workspace.root_identity
        document = identity_document("demo-workspace", root, identity)
        assert document["v"] == "miku-workspace-instance/1"
        assert document["workspace_id"] == "demo-workspace"
        assert set(document) == {"v", "workspace_id", "root_path", "root_identity"}
        identity_part = document["root_identity"]
        assert set(identity_part) == {"volume_serial", "index_high", "index_low"}
        assert identity_part["volume_serial"] == identity[0]
        assert identity_part["index_high"] == identity[1]
        assert identity_part["index_low"] == identity[2]
        digest = workspace_instance_id(document)
        assert canonical.is_digest(digest)
        # MJ1 rejects null in this schema: workspace_instance_digest uses allow_null=False
        canonical.canonical_mj1(document)


def test_identity_document_stable_across_reopen(tmp_path):
    """Same directory + same configuration produce the same instance fingerprint."""
    with IntegrityCase(tmp_path) as case:
        first = workspace_instance_id(
            identity_document("demo-workspace", case.root, case.workspace.root_identity)
        )
        case.reopen_workspace()
        second = workspace_instance_id(
            identity_document("demo-workspace", case.root, case.workspace.root_identity)
        )
        assert first == second


def test_identity_document_changes_with_directory(tmp_path):
    with IntegrityCase(tmp_path) as case:
        base = workspace_instance_id(
            identity_document("demo-workspace", case.root, case.workspace.root_identity)
        )
        # different workspace_id → different digest
        other_id = workspace_instance_id(
            identity_document("other-workspace", case.root, case.workspace.root_identity)
        )
        assert other_id != base
        # recreated directory (new NTFS identity) → different digest
        import shutil

        case.close()
        shutil.rmtree(case.root)
        case.root.mkdir()
        from miku.workspace.sandbox import RestrictedWorkspace

        ws2 = RestrictedWorkspace(case.root, "demo-workspace")
        try:
            recreated = workspace_instance_id(
                identity_document("demo-workspace", case.root, ws2.root_identity)
            )
            assert recreated != base
        finally:
            ws2.close()


def test_identity_document_for_path_substitution(tmp_path):
    """document_for with a registered path isolates identity from location."""
    with IntegrityCase(tmp_path) as case:
        identity = case.workspace.root_identity
        actual_path = canonical_root_path(case.root)
        actual = workspace_instance_id(document_for("demo-workspace", actual_path, identity))
        # substituting a different path changes the digest (path is binding)
        moved = workspace_instance_id(
            document_for("demo-workspace", actual_path + "_moved", identity)
        )
        assert moved != actual
        # but identity-only comparison is possible through the substitution
        same_identity = workspace_instance_id(document_for("demo-workspace", actual_path, identity))
        assert same_identity == actual


def test_identity_document_rejects_invalid_input(tmp_path):
    with IntegrityCase(tmp_path) as case:
        identity = case.workspace.root_identity
        path = canonical_root_path(case.root)
        for bad_id in ("", "no good!", None):
            with pytest.raises((canonical.CanonicalError, TypeError)):
                document_for(bad_id, path, identity)  # type: ignore[arg-type]
        for bad_identity in ((1, 2), (1, 2, 3, 4), (-1, 0, 0), ("a", 0, 0), None):
            with pytest.raises((canonical.CanonicalError, TypeError, ValueError)):
                document_for("demo-workspace", path, bad_identity)  # type: ignore[arg-type]
        # uppercase or backslashed canonical input rejected
        with pytest.raises(canonical.CanonicalError):
            document_for("demo-workspace", path.upper(), identity)
        with pytest.raises(canonical.CanonicalError):
            document_for("demo-workspace", path.replace("/", "\\"), identity)


def test_root_identity_property_is_read_only_tuple(tmp_path):
    with IntegrityCase(tmp_path) as case:
        identity = case.workspace.root_identity
        assert type(identity) is tuple
        assert len(identity) == 3
        assert all(type(element) is int for element in identity)
        # property performs no mutation and repeat reads are the same object values
        assert case.workspace.root_identity == identity
        with pytest.raises(AttributeError):
            case.workspace.root_identity = (0, 0, 0)  # type: ignore[misc]
