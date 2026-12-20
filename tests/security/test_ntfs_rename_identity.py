"""M4.5 empirical proof for NTFS same-directory rename identity preservation."""

import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("NTFS handle semantics require Windows", allow_module_level=True)

from miku.workspace import _windows


def _open_directory(root: Path):
    volume = _windows.open_volume(root.anchor)
    parent = volume
    try:
        for component in root.parts[1:]:
            parent = _windows.open_child(parent, component, directory=True)
            assert parent is not None
        return volume, parent
    except BaseException:
        volume.close()
        raise


def _created_file(parent, name: str, content: bytes):
    handle = _windows.open_child(parent, name, directory=False, write=True, create=True)
    assert handle is not None
    _windows.write_bytes(handle, content)
    return handle


@pytest.mark.parametrize("replace", [False, True])
def test_file_rename_information_preserves_ntfs_file_identity(tmp_path, replace):
    """The same file index survives FileRenameInformation, with and without replacement."""
    root = tmp_path / "workspace"
    root.mkdir()
    volume, parent = _open_directory(root)
    try:
        if replace:
            old = _created_file(parent, "target.txt", b"old target")
            old.close()
        staging = _created_file(parent, ".miku-stage-identity.tmp", b"committed content")
        try:
            before = _windows.inspect_handle(staging, expected_name=".miku-stage-identity.tmp")
            assert not before.directory
            _windows.rename_created(staging, parent, "target.txt", replace=replace)
            after = _windows.inspect_handle(staging, expected_name="target.txt")
            assert after.identity == before.identity
            assert not after.directory
            assert after.size == len(b"committed content")
        finally:
            staging.close()
        reopened = _windows.open_child(parent, "target.txt", directory=False)
        assert reopened is not None
        with reopened:
            verified = _windows.inspect_handle(reopened, expected_name="target.txt")
            assert verified.identity == before.identity
            assert _windows.read_bytes(reopened, 100) == b"committed content"
    finally:
        parent.close()
        volume.close()
