"""Milestone 3.1 hardening of CedarPolicyEngine: M3-01, M3-02, M3-03, M3-09."""

import json
import re
import tomllib
from pathlib import Path

import cedarpy
import pytest

from miku.policy import cedar as cedar_module
from miku.policy.cedar import (
    BINDING_VERSION,
    CEDAR_ENGINE_VERSION,
    CEDARPY_VERSION,
    PolicyLoadError,
    compute_policy_revision,
    default_schema_text,
    installed_engine_versions,
    policies_are_case_normalized,
)
from tests.cedar_support import TEST_POLICIES, bundle, engine, evaluate

ROOT = Path(__file__).resolve().parents[2]


def assert_load_fails(code: str, *, policies: str = TEST_POLICIES, schema: str | None = None):
    with pytest.raises(PolicyLoadError) as error:
        engine(policies=policies, schema=schema)
    assert error.value.code == code
    assert str(error.value) == code


# --- M3-01: policies must match on the case-insensitive key. -----------------


@pytest.mark.parametrize(
    "policy",
    [
        TEST_POLICIES,
        'forbid (principal, action, resource is File) when { resource.pathKey like "*secret*" };',
        'forbid (principal, action, resource is File) when { resource.pathKey == "a/b c.txt" };',
        'forbid (principal, action, resource is File) when { "x_y-z.md" != resource.pathKey };',
        'permit (principal, action, resource in Directory::"test-workspace/a/b");',
        'permit (principal, action == Action::"list_files", resource == Directory::"ws/x");',
        'permit (principal, action, resource) when { resource in [Directory::"ws/x"] };',
        # Workspace and Agent IDs are case-exact identifiers, not filesystem names.
        'permit (principal == Agent::"Test-Agent", action, resource in Workspace::"WS");',
        'forbid (principal, action, resource is File) when { context.sessionId like "*A*" };',
        "permit (principal, action, resource is File) when { resource has pathKey };",
    ],
)
def test_case_normalized_policies_load(policy):
    assert policies_are_case_normalized(policy)
    engine(policies=policy)


@pytest.mark.parametrize(
    "policy",
    [
        # The case-sensitive original path may not be used for authorization.
        'forbid (principal, action, resource is File) when { resource.path like "*secret*" };',
        'forbid (principal, action, resource is File) when { resource.path == "a.txt" };',
        'permit (principal, action, resource is Directory) when { resource.path != "" };',
        # Upper-case key literals could never match a key.
        'forbid (principal, action, resource is File) when { resource.pathKey like "*Secret*" };',
        'forbid (principal, action, resource is File) when { resource.pathKey == "A.txt" };',
        'forbid (principal, action, resource is File) when { "A.txt" == resource.pathKey };',
        # Non-key characters can never match a key either (U+212A KELVIN SIGN).
        "forbid (principal, action, resource is File)"
        ' when { resource.pathKey like "*\N{KELVIN SIGN}ey*" };',
        # Entity literals must use the key.
        'forbid (principal, action, resource in Directory::"test-workspace/Private");',
        'forbid (principal, action, resource == File::"test-workspace/SECRET.txt");',
        'permit (principal, action, resource) when { resource in [Directory::"ws/X"] };',
        'forbid (principal, action, resource is File) when { resource in Directory::"ws/A/b" };',
        # Other uses of pathKey are not modelled, so they are refused.
        'forbid (principal, action, resource is File) when { ["a"].contains(resource.pathKey) };',
        "forbid (principal, action, resource is File)"
        " when { resource.pathKey == context.sessionId };",
    ],
)
def test_case_sensitive_path_matching_is_rejected_at_load(policy):
    assert not policies_are_case_normalized(policy)
    assert_load_fails("policy_not_case_normalized", policies=policy)


def test_unparseable_policies_are_not_case_normalized():
    assert not policies_are_case_normalized("permit (")


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("write_file", "drafts/secret.txt"),
        ("write_file", "drafts/SECRET.txt"),
        ("write_file", "drafts/SeCrEt.TxT"),
        ("read_file", "public/SECRET.txt"),
        ("write_file", "drafts/private/x.txt"),
        ("write_file", "drafts/PRIVATE/x.txt"),
        ("write_file", "drafts/Private/deeper/x.txt"),
    ],
)
def test_fixture_restrictions_deny_every_case_variant(tool, path):
    decision = evaluate(engine(), tool, path)
    assert decision.effect == "deny"
    assert decision.reason == "policy_denied"


def test_entities_carry_original_path_and_key(monkeypatch):
    cedar = engine()
    seen: list[str] = []
    real = cedarpy.Entities.from_json_str

    def record(text, schema=None, **kwargs):
        seen.append(text)
        return real(text, schema=schema, **kwargs)

    monkeypatch.setattr(cedarpy.Entities, "from_json_str", staticmethod(record))
    evaluate(cedar, "write_file", "Drafts/Sub/New.TXT")
    entities = {
        (entity["uid"]["type"], entity["uid"]["id"]): entity for entity in json.loads(seen[-1])
    }
    assert set(entities) == {
        ("Agent", "test-agent"),
        ("Workspace", "test-workspace"),
        ("Directory", "test-workspace/drafts"),
        ("Directory", "test-workspace/drafts/sub"),
        ("File", "test-workspace/drafts/sub/new.txt"),
    }
    file_entity = entities[("File", "test-workspace/drafts/sub/new.txt")]
    assert file_entity["attrs"] == {
        "workspaceId": "test-workspace",
        "path": "Drafts/Sub/New.TXT",
        "pathKey": "drafts/sub/new.txt",
    }
    assert file_entity["parents"] == [{"type": "Directory", "id": "test-workspace/drafts/sub"}]
    sub = entities[("Directory", "test-workspace/drafts/sub")]
    assert sub["attrs"]["path"] == "Drafts/Sub"
    assert sub["attrs"]["pathKey"] == "drafts/sub"
    assert sub["parents"] == [{"type": "Directory", "id": "test-workspace/drafts"}]
    assert entities[("Directory", "test-workspace/drafts")]["parents"] == [
        {"type": "Workspace", "id": "test-workspace"}
    ]


# --- M3-03: the revision covers the engine. ---------------------------------


def test_revision_changes_with_every_input():
    base = compute_policy_revision(default_schema_text(), TEST_POLICIES)
    assert compute_policy_revision(default_schema_text(), TEST_POLICIES) == base
    changed = [
        compute_policy_revision(default_schema_text() + " ", TEST_POLICIES),
        compute_policy_revision(default_schema_text(), TEST_POLICIES + " "),
        compute_policy_revision(default_schema_text(), TEST_POLICIES, BINDING_VERSION + "x"),
        compute_policy_revision(default_schema_text(), TEST_POLICIES, cedarpy_version="4.12.3"),
        compute_policy_revision(
            default_schema_text(), TEST_POLICIES, cedar_engine_version="4.12.1"
        ),
    ]
    assert base not in changed
    assert len(set(changed)) == len(changed)


def test_engine_version_fields_are_unambiguous():
    assert compute_policy_revision(
        "s", "p", cedarpy_version="4.1", cedar_engine_version="2.0"
    ) != compute_policy_revision("s", "p", cedarpy_version="4.12", cedar_engine_version=".0")
    assert compute_policy_revision(
        "s", "p", cedarpy_version="a", cedar_engine_version="b"
    ) != compute_policy_revision("s", "p", cedarpy_version="b", cedar_engine_version="a")


def test_engine_revision_includes_the_installed_engine():
    cedar = engine()
    assert cedar.revision == compute_policy_revision(
        default_schema_text(),
        TEST_POLICIES,
        BINDING_VERSION,
        cedarpy_version=CEDARPY_VERSION,
        cedar_engine_version=CEDAR_ENGINE_VERSION,
    )
    assert cedar.revision == bundle().revision
    assert engine().revision == cedar.revision


def test_installed_binding_is_the_verified_one():
    assert installed_engine_versions() == ("4.12.2", "4.12.0")
    assert (CEDARPY_VERSION, CEDAR_ENGINE_VERSION) == ("4.12.2", "4.12.0")


def test_verified_cedarpy_version_matches_the_pins():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert f"cedarpy=={CEDARPY_VERSION}" in project["project"]["dependencies"]
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = [package["version"] for package in lock["package"] if package["name"] == "cedarpy"]
    assert locked == [CEDARPY_VERSION]


class FakeDistribution:
    def __init__(self, version: str, sbom: str | None) -> None:
        self.version = version
        self._sbom = sbom

    def read_text(self, name: str) -> str | None:
        assert name == "sboms/cedarpy.cyclonedx.json"
        return self._sbom


def sbom(*engines: str) -> str:
    return json.dumps(
        {"components": [{"name": "cedar-policy", "version": version} for version in engines]}
    )


@pytest.mark.parametrize(
    "distribution",
    [
        FakeDistribution("4.12.3", sbom("4.12.0")),  # cedarpy bumped, constants not
        FakeDistribution("4.12.2", sbom("4.13.0")),  # engine differs from the constant
        FakeDistribution("4.12.2", sbom("4.12.0", "4.13.0")),  # ambiguous
        FakeDistribution("4.12.2", sbom()),  # engine not listed
        FakeDistribution("4.12.2", None),  # no SBOM
        FakeDistribution("4.12.2", "not json"),
        FakeDistribution("4.12.2", "{}"),
    ],
)
def test_unverified_engine_refuses_to_load(monkeypatch, distribution):
    monkeypatch.setattr(cedar_module.metadata, "distribution", lambda name: distribution)
    with pytest.raises(PolicyLoadError) as error:
        installed_engine_versions()
    assert error.value.code == "engine_unverified"
    assert_load_fails("engine_unverified")


def test_missing_distribution_refuses_to_load(monkeypatch):
    def missing(name):
        raise cedar_module.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(cedar_module.metadata, "distribution", missing)
    assert_load_fails("engine_unverified")


def test_engine_constant_matches_the_bundled_crate_versions():
    """Independent of the SBOM: the native extension embeds its crate versions."""
    package = Path(cedarpy.__file__).parent
    (binary,) = [
        p
        for p in package.iterdir()
        if p.name.startswith("_internal.") and p.suffix in (".pyd", ".so")
    ]
    data = binary.read_bytes()
    found = set(re.findall(rb"cedar-policy(?:-core)?-(\d+\.\d+\.\d+)", data))
    assert found == {CEDAR_ENGINE_VERSION.encode()}


# --- M3-02: incompatible schemas fail at load. ------------------------------


def narrow_action_context(action: str, context: str) -> str:
    schema = default_schema_text()
    block_start = schema.index(f"action {action} appliesTo")
    block_end = schema.index("};", block_start)
    block = schema[block_start:block_end]
    assert "context: MikuContext," in block
    return (
        schema[:block_start]
        + block.replace("context: MikuContext,", f"context: {context},")
        + schema[block_end:]
    )


INCOMPATIBLE_SCHEMAS = {
    # Context narrowed for one action (the audit's example).
    "read_file context without gatewayId/workspaceId": narrow_action_context(
        "read_file", "{ sessionId: String }"
    ),
    "write_file context without sessionId": narrow_action_context(
        "write_file", "{ gatewayId: String, workspaceId: String }"
    ),
    "list_files context without gatewayId": narrow_action_context(
        "list_files", "{ sessionId: String, workspaceId: String }"
    ),
    "read_file context attribute optional": narrow_action_context(
        "read_file", "{ gatewayId: String, sessionId?: String, workspaceId: String }"
    ),
    "write_file context attribute mistyped": narrow_action_context(
        "write_file", "{ gatewayId: String, sessionId: String, workspaceId: Long }"
    ),
    "context requires an attribute the adapter never sends": narrow_action_context(
        "list_files",
        "{ gatewayId: String, sessionId: String, workspaceId: String, approved: Bool }",
    ),
    # Resource attributes.
    "pathKey removed": default_schema_text().replace("  pathKey: String,\n", "", 2),
    "File pathKey optional": default_schema_text().replace(
        "  path: String,\n  pathKey: String,\n};\n\naction",
        "  path: String,\n  pathKey?: String,\n};\n\naction",
    ),
    "Directory pathKey mistyped": default_schema_text().replace(
        "pathKey: String", "pathKey: Long", 1
    ),
    "File workspaceId removed": default_schema_text().replace(
        "entity File in [Workspace, Directory] {\n  workspaceId: String,\n",
        "entity File in [Workspace, Directory] {\n",
    ),
    "extra required File attribute": default_schema_text().replace(
        "entity File in [Workspace, Directory] {\n",
        "entity File in [Workspace, Directory] {\n  owner: String,\n",
    ),
    # Hierarchy.
    "File only in Workspace": default_schema_text().replace(
        "entity File in [Workspace, Directory]", "entity File in [Workspace]"
    ),
    "Directory only in Workspace": default_schema_text().replace(
        "entity Directory in [Workspace, Directory]", "entity Directory in [Workspace]"
    ),
    "Directory only in Directory": default_schema_text().replace(
        "entity Directory in [Workspace, Directory]", "entity Directory in [Directory]"
    ),
    "Directory has no parents": default_schema_text().replace(
        "entity Directory in [Workspace, Directory]", "entity Directory"
    ),
    # Pairings.
    "list_files no longer applies to Workspace": default_schema_text().replace(
        "resource: [Workspace, Directory]", "resource: [Directory]"
    ),
    "write_file no longer applies to File": default_schema_text().replace(
        "action write_file appliesTo {\n  principal: [Agent],\n  resource: [File],",
        "action write_file appliesTo {\n  principal: [Agent],\n  resource: [Directory],",
    ),
}


@pytest.mark.parametrize("name", sorted(INCOMPATIBLE_SCHEMAS))
def test_incompatible_schema_fails_closed_at_load(name):
    schema = INCOMPATIBLE_SCHEMAS[name]
    assert schema != default_schema_text(), name
    cedarpy.Schema.from_str(schema)  # still a syntactically valid schema
    assert_load_fails("schema_binding_mismatch", policies="", schema=schema)


def test_wider_schema_is_accepted_because_the_adapter_never_uses_the_extra_pairing():
    """A schema may allow more than the adapter builds; that grants nothing."""
    wider = default_schema_text().replace(
        "action read_file appliesTo {\n  principal: [Agent],\n  resource: [File],",
        "action read_file appliesTo {\n  principal: [Agent],\n  resource: [File, Directory],",
    )
    assert wider != default_schema_text()
    engine(schema=wider)


def test_parent_types_are_checked_transitively_by_cedar():
    """Cedar accepts a parent whose type is any *transitive* ancestor type. With
    ``File in [Directory]`` and ``Directory in [Workspace]``, a root-level File
    whose parent is the Workspace is still valid, so the adapter's hierarchy is
    fully satisfied and the probe correctly accepts the schema."""
    schema = default_schema_text().replace(
        "entity File in [Workspace, Directory]", "entity File in [Directory]"
    )
    cedar = engine(schema=schema)
    assert evaluate(cedar, "write_file", "drafts/x.txt").effect == "allow"
    assert evaluate(cedar, "write_file", "drafts/SECRET.txt").reason == "policy_denied"


def test_probe_failure_inside_cedar_is_a_binding_mismatch(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("SECRET_CANARY")

    monkeypatch.setattr(cedarpy, "is_authorized", broken)
    assert_load_fails("schema_binding_mismatch")


@pytest.mark.parametrize(
    "replacement",
    [
        lambda *a, **k: cedarpy.AuthzResult(
            {"decision": "Deny", "diagnostics": {"reason": [], "errors": []}}
        ),
        lambda *a, **k: cedarpy.AuthzResult(
            {"decision": "Allow", "diagnostics": {"reason": ["policy0"], "errors": ["x"]}}
        ),
        lambda *a, **k: cedarpy.AuthzResult(
            {"decision": "Allow", "diagnostics": {"reason": [], "errors": []}}
        ),
        lambda *a, **k: None,
    ],
)
def test_probe_requires_a_clean_allow(monkeypatch, replacement):
    monkeypatch.setattr(cedarpy, "is_authorized", replacement)
    assert_load_fails("schema_binding_mismatch")


# --- M3-09: a forbid that errors at runtime, alongside an Allow. -------------


def test_forbid_that_errors_at_runtime_cannot_be_skipped_into_an_allow():
    """Cedar skips a policy whose condition errors. A forbid that errors would
    therefore let a permit's Allow through; the adapter must deny instead."""
    policies = (
        "permit (principal, action, resource);\n"
        "forbid (principal, action, resource) when { 9223372036854775807 + 1 > 0 };"
    )
    cedar = engine(policies=policies)
    native = cedarpy.is_authorized(
        {
            "principal": {"type": "Agent", "id": "test-agent"},
            "action": {"type": "Action", "id": "list_files"},
            "resource": {"type": "Workspace", "id": "test-workspace"},
            "context": {"gatewayId": "g", "sessionId": "s", "workspaceId": "w"},
        },
        policies,
        [],
    )
    assert native.decision == cedarpy.Decision.Allow
    assert native.diagnostics.errors
    for tool, path in [("list_files", "."), ("read_file", "a.txt"), ("write_file", "a/b.txt")]:
        decision = evaluate(cedar, tool, path)
        assert decision.effect == "deny"
        assert decision.reason == "policy_error"
        assert decision.policy_revision is None
