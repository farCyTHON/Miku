"""Trusted manifest tests: exact values, package data, no runtime regeneration."""

import json
import sys
from importlib.resources import files

import pytest

from miku.integrity.fingerprints import fingerprint_tool_set, fingerprint_tools
from miku.integrity.manifest import (
    ManifestError,
    load_manifest,
    verify_manifest,
)

if sys.platform != "win32":
    pytest.skip(
        "integrity composition requires the Windows workspace backend", allow_module_level=True
    )

from tests.integrity.support import IntegrityCase, run_async


@pytest.fixture
def real_tools(tmp_path):
    with IntegrityCase(tmp_path) as case:
        tools = run_async(case.server.list_tools())
    return tools


def test_committed_manifest_matches_computed_fingerprints(real_tools):
    """The review tripwire: any contract drift fails here until the manifest is
    regenerated in the same reviewed change."""
    per_tool = fingerprint_tools(real_tools)
    tool_set = fingerprint_tool_set(per_tool)
    manifest = load_manifest()
    assert manifest["tools"] == per_tool
    assert manifest["tool_set_fingerprint"] == tool_set
    assert verify_manifest(manifest, per_tool, tool_set) is True


def test_manifest_available_as_package_resource():
    resource = files("miku.integrity").joinpath("tool_manifest.json")
    assert resource.is_file()
    document = json.loads(resource.read_bytes().decode("utf-8"))
    assert document["v"] == "miku-tool-manifest/1"
    assert set(document) == {"v", "tool_set_fingerprint", "tools"}
    assert set(document["tools"]) == {"list_files", "read_file", "write_file"}


def test_manifest_verify_rejects_any_difference(real_tools):
    per_tool = fingerprint_tools(real_tools)
    tool_set = fingerprint_tool_set(per_tool)
    manifest = load_manifest()
    # different per-tool value
    bad_tools = dict(per_tool, write_file="sha256:" + "0" * 64)
    assert verify_manifest(manifest, bad_tools, tool_set) is False
    # different set value
    assert verify_manifest(manifest, per_tool, "sha256:" + "0" * 64) is False
    # missing tool
    subset = {k: v for k, v in per_tool.items() if k != "write_file"}
    assert verify_manifest(manifest, subset, tool_set) is False


def _files_for(cls: type) -> object:
    def _files(*_args: object) -> object:
        return cls()

    return _files


def test_manifest_rejects_malformed_documents(monkeypatch):
    """Each malformed shaped document is rejected by load_manifest validation."""
    import json as json_module

    from miku.integrity import manifest as manifest_module

    valid_tools = {
        "write_file": "sha256:" + "0" * 64,
        "read_file": "sha256:" + "0" * 64,
        "list_files": "sha256:" + "0" * 64,
    }
    valid_set = "sha256:" + "0" * 64
    bad_documents = [
        {},
        {"v": "miku-tool-manifest/1"},
        {"v": "wrong", "tool_set_fingerprint": valid_set, "tools": valid_tools},
        {"v": "miku-tool-manifest/1", "tool_set_fingerprint": "nope", "tools": valid_tools},
        {
            "v": "miku-tool-manifest/1",
            "tool_set_fingerprint": valid_set,
            "tools": {"write_file": valid_set},
        },
        {
            "v": "miku-tool-manifest/1",
            "tool_set_fingerprint": valid_set,
            "tools": dict(valid_tools),
            "extra": True,
        },
        {
            "v": "miku-tool-manifest/1",
            "tool_set_fingerprint": valid_set,
            "tools": dict(valid_tools, write_file="not-a-digest"),
        },
    ]

    class FakeResource:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        def read_bytes(self) -> bytes:
            return self._payload

    def fake_files(payload: bytes) -> object:
        class FakeFiles:
            def joinpath(self, _name: str) -> FakeResource:
                return FakeResource(payload)

        return FakeFiles()

    bad_payloads = [json_module.dumps(bad).encode("utf-8") for bad in bad_documents]
    # corrupt bytes / non-json also fail closed
    bad_payloads += [b"", b"not json", b"\xff\xfe"]
    for payload in bad_payloads:
        monkeypatch.setattr(manifest_module, "files", lambda *_a, _p=payload: fake_files(_p))
        with pytest.raises(ManifestError):
            manifest_module.load_manifest()


def test_manifest_file_is_static_and_never_regenerated(real_tools, tmp_path):
    """Reading verification must not write anything: the packaged resource bytes
    are identical before and after verification runs."""
    resource = files("miku.integrity").joinpath("tool_manifest.json")
    before = resource.read_bytes()
    per_tool = fingerprint_tools(real_tools)
    verify_manifest(load_manifest(), per_tool, fingerprint_tool_set(per_tool))
    assert resource.read_bytes() == before
