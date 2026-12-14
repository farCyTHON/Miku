"""Tool-contract fingerprint tests: structure, determinism, fail-closed, mutation."""

import copy
import sys

import pytest

from miku.domain import canonical
from miku.integrity import fingerprints as fp
from miku.integrity.fingerprints import (
    APPROVAL_REQUIRED,
    TOOLS,
    advertised_dump,
    build_contract,
    decode_foreign_key,
    embed_foreign,
    encode_foreign_key,
    fingerprint_contract,
    fingerprint_tool_set,
    fingerprint_tools,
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


# --- key encoding ---------------------------------------------------------------


def test_foreign_key_roundtrip_injectivity():
    samples = [
        "inputSchema",
        "additionalProperties",
        "_meta",
        "a",
        "properties",
        "A",
        "ABz",
        "_",
        "__",
        "a_b",
        "a__b",
        "z9",
        "x" * 30,
        "title",
    ]
    encoded = [encode_foreign_key(sample) for sample in samples]
    assert len(set(encoded)) == len(samples), "encoding must be injective"
    for sample, enc in zip(samples, encoded, strict=True):
        assert decode_foreign_key(enc) == sample
        assert enc.startswith("k")
        assert enc == enc.lower() or "_" in enc  # no bare uppercase survives


def test_foreign_key_rejects_special_characters():
    for bad in ["$defs", "a b", "a.b", "é", "", "a" * 100]:
        with pytest.raises(canonical.CanonicalError):
            encode_foreign_key(bad)


def test_embed_foreign_transforms_keys_recursively():
    document = {"inputSchema": {"nestedKey": [{"deepKey": 1}]}, "_meta": None}
    embedded = embed_foreign(document)
    assert set(embedded) == {"kinput_schema", "k__meta"}
    assert "knested_key" in embedded["kinput_schema"]
    assert embedded["kinput_schema"]["knested_key"][0] == {"kdeep_key": 1}
    # result must pass real MJ1 validation with null allowed
    canonical.canonical_mj1(embedded, allow_null=True)


def test_embed_foreign_rejects_floats_and_bad_types():
    for bad in [{"a": 1.5}, {"a": float("nan")}, [1.0], {"a": object()}, {"a": b"bytes"}]:
        with pytest.raises(canonical.CanonicalError):
            embed_foreign(bad)
    # nested float deep inside fails too
    with pytest.raises(canonical.CanonicalError):
        embed_foreign({"ok": {"nested": [1, 2, {"bad": 0.5}]}})


# --- contract structure ---------------------------------------------------------


def test_exactly_three_tools_fingerprinted(real_tools):
    per_tool = fingerprint_tools(real_tools)
    assert set(per_tool) == set(TOOLS) == {"list_files", "read_file", "write_file"}
    for digest in per_tool.values():
        assert canonical.is_digest(digest)


def test_all_nine_advertised_fields_present(real_tools):
    tool = next(t for t in real_tools if t.name == "write_file")
    embedded = advertised_dump(tool)
    expected_keys = {
        "kname",
        "ktitle",
        "kdescription",
        "kinput_schema",
        "kexecution",
        "koutput_schema",
        "kicons",
        "kannotations",
        "k__meta",
    }
    assert set(embedded) == expected_keys
    # optional fields are explicit nulls, not absent
    for key in ("ktitle", "kexecution", "koutput_schema", "kicons", "kannotations", "k__meta"):
        assert embedded[key] is None


def test_enforced_contract_contents(real_tools):
    tool = next(t for t in real_tools if t.name == "write_file")
    contract = build_contract("write_file", advertised_dump(tool))
    enforced = contract["enforced"]
    assert enforced["required_arguments"] == ["content", "path"]
    assert enforced["allowed_arguments"] == ["content", "path"]
    assert enforced["cedar_action"] == "write_file"
    assert enforced["resource_kinds"] == ["file"]
    assert enforced["approval_required"] is True
    assert enforced["max_content_bytes"] == 1_048_576
    # argument model schema embedded with encoded keys
    schema = enforced["argument_model_schema"]
    assert "kadditional_properties" in schema
    assert contract["v"] == "miku-tool/1"
    assert contract["implementation"] == {"id": "miku-filesystem", "version": 2}
    # whole document serializes through real MJ1 with nulls allowed
    canonical.canonical_mj1(contract, allow_null=True)


def test_list_files_resource_kinds_cover_workspace_and_directory(real_tools):
    tool = next(t for t in real_tools if t.name == "list_files")
    contract = build_contract("list_files", advertised_dump(tool))
    assert contract["enforced"]["resource_kinds"] == ["directory", "workspace"]
    assert contract["enforced"]["approval_required"] is False
    assert contract["enforced"]["max_content_bytes"] is None


def test_server_and_sdk_version_in_contract(real_tools):
    tool = next(t for t in real_tools if t.name == "read_file")
    contract = build_contract("read_file", advertised_dump(tool))
    assert contract["server"] == {"name": "miku-gateway", "version": "0.1.0"}
    assert contract["sdk"]["package"] == "mcp"
    assert contract["sdk"]["version"] == "2.3.0"


def test_tool_ordering_does_not_change_set_fingerprint(real_tools):
    forward = fingerprint_tools(list(real_tools))
    backward = fingerprint_tools(list(reversed(real_tools)))
    assert forward == backward
    assert fingerprint_tool_set(forward) == fingerprint_tool_set(backward)


def test_fingerprints_deterministic_across_processes_shape(real_tools):
    first = fingerprint_tools(real_tools)
    second = fingerprint_tools(real_tools)
    assert first == second


# --- fail closed ----------------------------------------------------------------


def test_missing_tool_fails_closed(real_tools):
    subset = [t for t in real_tools if t.name != "write_file"]
    with pytest.raises(canonical.CanonicalError):
        fingerprint_tools(subset)


def test_unexpected_tool_fails_closed(real_tools):
    from mcp.types import Tool

    extra = Tool(name="evil_tool", inputSchema={"type": "object"})
    with pytest.raises(canonical.CanonicalError):
        fingerprint_tools(list(real_tools) + [extra])


def test_duplicate_tool_fails_closed(real_tools):
    with pytest.raises(canonical.CanonicalError):
        fingerprint_tools(list(real_tools) + [real_tools[0]])


def test_tool_set_rejects_incomplete_map():
    with pytest.raises(canonical.CanonicalError):
        fingerprint_tool_set({"write_file": "sha256:" + "0" * 64})
    with pytest.raises(canonical.CanonicalError):
        fingerprint_tool_set({"write_file": "not-a-digest", "read_file": "x", "list_files": "y"})


# --- mutation tests: every important component changes the fingerprint ----------


def _contract_for(real_tools, name):
    tool = next(t for t in real_tools if t.name == name)
    return build_contract(name, advertised_dump(tool))


def _mutated(obj, path, value):
    copy_obj = copy.deepcopy(obj)
    target = copy_obj
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return copy_obj


def test_mutation_description_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("advertised", "kdescription"), "different description")
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_advertised_schema_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("advertised", "kinput_schema", "ktitle"), "otherTitle")
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_null_vs_present_output_schema_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("advertised", "koutput_schema"), {"type": "object"})
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_required_arguments_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("enforced", "required_arguments"), ["path"])
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_allowed_arguments_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("enforced", "allowed_arguments"), ["content", "extra", "path"])
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_model_schema_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("enforced", "argument_model_schema", "ktitle"), "other")
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_cedar_action_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("enforced", "cedar_action"), "read_file")
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_resource_kinds_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("enforced", "resource_kinds"), ["file", "workspace"])
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_approval_flag_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("enforced", "approval_required"), False)
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_max_content_bytes_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("enforced", "max_content_bytes"), 1)
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_sdk_version_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("sdk", "version"), "2.3.1")
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_server_version_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("server", "version"), "0.1.1")
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_implementation_version_changes_fingerprint(real_tools):
    base = _contract_for(real_tools, "write_file")
    changed = _mutated(base, ("implementation", "version"), 3)
    assert fingerprint_contract(changed) != fingerprint_contract(base)


def test_mutation_tool_arguments_source_changes_fingerprint(real_tools, monkeypatch):
    """Mutating the actual _TOOL_ARGUMENTS source (not the document) must drift."""
    tool = next(t for t in real_tools if t.name == "write_file")
    baseline = fingerprint_contract(build_contract("write_file", advertised_dump(tool)))
    arguments = dict(fp._TOOL_ARGUMENTS)
    arguments["write_file"] = (frozenset({"path"}), frozenset({"content", "path"}))
    monkeypatch.setattr(fp, "_TOOL_ARGUMENTS", arguments)
    changed = fingerprint_contract(build_contract("write_file", advertised_dump(tool)))
    assert changed != baseline


def test_mutation_approval_source_changes_fingerprint(real_tools, monkeypatch):
    tool = next(t for t in real_tools if t.name == "write_file")
    baseline = fingerprint_contract(build_contract("write_file", advertised_dump(tool)))
    monkeypatch.setattr(fp, "APPROVAL_REQUIRED", dict(APPROVAL_REQUIRED, write_file=False))
    changed = fingerprint_contract(build_contract("write_file", advertised_dump(tool)))
    assert changed != baseline
