"""Milestone 3.2: action hierarchy (N-01), resource literals (N-02), templates
(N-03) and engine state (N-04).

Every authorization claim here is checked with real Cedar evaluation through
``CedarPolicyEngine`` or raw ``cedarpy``, not only through helper functions.
"""

import json

import cedarpy
import pytest

from miku.policy import cedar as cedar_module
from miku.policy.cedar import (
    SUPPORTED_ACTIONS,
    CedarPolicyEngine,
    PolicyLoadError,
    default_schema_text,
    policies_have_templates,
    resource_literal_failure,
    schema_action_hierarchy_is_flat,
)
from tests.cedar_support import (
    TEST_POLICIES,
    bundle,
    context,
    derived,
    engine,
    evaluate,
    request,
)

SCHEMA = default_schema_text()

ACTION_IN_WRITE = (
    'permit (principal == Agent::"test-agent", action in Action::"write_file",'
    ' resource in Workspace::"test-workspace");'
)


def assert_load_fails(code: str, *, policies: str = TEST_POLICIES, schema: str | None = None):
    with pytest.raises(PolicyLoadError) as error:
        engine(policies=policies, schema=schema)
    assert error.value.code == code
    assert str(error.value) == code  # sanitized: the closed code only, never Cedar text
    return error.value


def with_parent(action: str, parent_clause: str, schema: str = SCHEMA) -> str:
    """Give ``action`` a ``memberOf`` clause written in Cedar schema syntax."""
    declaration = f"action {action} appliesTo"
    assert schema.count(declaration) == 1
    return schema.replace(declaration, f"action {action} in {parent_clause} appliesTo")


def rendered_actions(schema_text: str) -> dict[str, list[dict[str, str]]]:
    """Cedar's own derived Action entities and their (transitive) parents."""
    schema = cedarpy.Schema.from_str(schema_text)
    rendered = json.loads(str(cedarpy.Entities.from_json_str("[]", schema=schema)))
    return {entity["uid"]["id"]: entity["parents"] for entity in rendered}


# --- N-01: action hierarchy. -------------------------------------------------


def test_packaged_schema_loads_with_independent_actions():
    assert rendered_actions(SCHEMA) == {action: [] for action in SUPPORTED_ACTIONS}
    assert schema_action_hierarchy_is_flat(cedarpy.Schema.from_str(SCHEMA))
    cedar = engine()
    assert evaluate(cedar, "list_files", ".").effect == "allow"
    assert evaluate(cedar, "read_file", "public/notes.txt").effect == "allow"
    assert evaluate(cedar, "write_file", "drafts/new.txt").effect == "allow"


HIERARCHY_SCHEMAS = {
    # The two demonstrated cases.
    "list_files in write_file": with_parent("list_files", "[write_file]"),
    "read_file in write_file": with_parent("read_file", "[write_file]"),
    # An arbitrary custom action group.
    "read_file in custom group": with_parent("read_file", "[everything]")
    + "\naction everything;\n",
    "two actions share a group": with_parent(
        "list_files", "[readers]", with_parent("read_file", "[readers]")
    )
    + "\naction readers;\n",
    # Transitive: read_file -> grp1 -> grp2.
    "transitive group": with_parent("read_file", "[grp1]")
    + "\naction grp1 in [grp2];\naction grp2;\n",
    "transitive through another supported action": with_parent(
        "list_files", "[read_file]", with_parent("read_file", "[write_file]")
    ),
    # Alternate valid Cedar schema syntax for the same memberOf edge.
    "unbracketed parent": with_parent("list_files", "write_file"),
    "quoted and qualified parent": SCHEMA.replace(
        "action list_files appliesTo",
        'action "list_files" in [Action::"write_file"] appliesTo',
    ),
    "annotated declaration": SCHEMA.replace(
        "action list_files appliesTo", '@doc("x")\naction list_files in [write_file] appliesTo'
    ),
    "group in another namespace": "namespace Grp { action all; }\n"
    + with_parent("list_files", '[Grp::Action::"all"]'),
    # A supported action used as a group by an extra action, or any extra action.
    "extra action inside a supported action": SCHEMA + "\naction admin in [write_file];\n",
    "extra unrelated action": SCHEMA + "\naction admin;\n",
}


@pytest.mark.parametrize("name", sorted(HIERARCHY_SCHEMAS))
def test_action_hierarchy_schema_is_rejected_at_load(name):
    schema = HIERARCHY_SCHEMAS[name]
    cedarpy.Schema.from_str(schema)  # a syntactically valid Cedar schema
    assert not schema_action_hierarchy_is_flat(cedarpy.Schema.from_str(schema))
    assert_load_fails("schema_action_hierarchy", schema=schema)


@pytest.mark.parametrize(
    ("schema_name", "tool", "path"),
    [
        ("list_files in write_file", "list_files", "."),
        ("read_file in write_file", "read_file", "public/notes.txt"),
        ("transitive group", "read_file", "public/notes.txt"),
    ],
)
def test_hierarchy_really_widens_action_in_permits_in_raw_cedar(schema_name, tool, path):
    """The threat is real: raw Cedar with such a schema lets an ``action in`` permit
    authorize a different action. This is what the load-time check prevents."""
    schema_text = HIERARCHY_SCHEMAS[schema_name]
    parent = rendered_actions(schema_text)[tool][0]["id"]
    schema = cedarpy.Schema.from_str(schema_text)
    # The adapter's own request and entities (built under the packaged schema),
    # re-validated against the hierarchical schema without the Action entities.
    cedar_request, built = engine()._build(request(tool, path), derived(tool, path))
    entities = cedarpy.Entities.from_json_str(
        json.dumps([e for e in json.loads(str(built)) if e["uid"]["type"] != "Action"]),
        schema=schema,
    )
    policy = (
        f'permit (principal == Agent::"test-agent", action in Action::"{parent}",'
        ' resource in Workspace::"test-workspace");'
    )
    result = cedarpy.is_authorized(cedar_request, policy, entities, schema=schema)
    assert result.decision == cedarpy.Decision.Allow
    assert result.diagnostics.errors == []


def test_independence_probe_catches_a_hierarchy_by_real_evaluation(monkeypatch):
    """Defense in depth: with the structural check disabled, the evaluation probe
    still refuses the schema, and with both disabled the widening is observable."""
    schema = HIERARCHY_SCHEMAS["list_files in write_file"]
    monkeypatch.setattr(cedar_module, "schema_action_hierarchy_is_flat", lambda schema: True)
    assert_load_fails("schema_binding_mismatch", policies=ACTION_IN_WRITE, schema=schema)

    monkeypatch.setattr(CedarPolicyEngine, "_probe_action_independence", lambda self: True)
    unsafe = engine(policies=ACTION_IN_WRITE, schema=schema)
    assert evaluate(unsafe, "list_files", ".").effect == "allow"  # the N-01 widening


def test_json_schema_memberof_cannot_be_loaded():
    """The engine parses only Cedar schema text, so JSON ``memberOf`` cannot reach it."""
    json_schema = json.dumps(
        {
            "": {
                "entityTypes": {"Agent": {}, "Workspace": {}},
                "actions": {
                    "write_file": {},
                    "list_files": {"memberOf": [{"id": "write_file"}]},
                },
            }
        }
    )
    assert_load_fails("schema_invalid", schema=json_schema)


def test_cyclic_action_hierarchy_is_rejected():
    assert_load_fails("schema_invalid", schema=with_parent("list_files", "[list_files]"))


@pytest.mark.parametrize(
    ("tool", "path"),
    [("list_files", "."), ("list_files", "public"), ("read_file", "public/notes.txt")],
)
def test_action_in_write_file_cannot_authorize_other_actions(tool, path):
    cedar = engine(policies=ACTION_IN_WRITE)
    decision = evaluate(cedar, tool, path)
    assert decision.effect == "deny"
    assert decision.reason == "policy_denied"
    assert evaluate(cedar, "write_file", "drafts/new.txt").effect == "allow"


def test_exact_action_permits_still_work():
    policies = (
        'permit (principal == Agent::"test-agent", action == Action::"list_files",'
        ' resource == Workspace::"test-workspace");\n'
        'permit (principal == Agent::"test-agent",'
        ' action in [Action::"read_file", Action::"write_file"],'
        ' resource in Directory::"test-workspace/public");'
    )
    cedar = engine(policies=policies)
    assert evaluate(cedar, "list_files", ".").effect == "allow"
    assert evaluate(cedar, "read_file", "public/a.txt").effect == "allow"
    assert evaluate(cedar, "write_file", "public/a.txt").effect == "allow"
    assert evaluate(cedar, "list_files", "public").effect == "deny"
    assert evaluate(cedar, "write_file", "drafts/a.txt").effect == "deny"


def test_hierarchy_schema_fails_before_any_cedar_evaluation(monkeypatch):
    """No probe, no policy parse, and no engine instance exist for such a schema."""
    calls: list[object] = []
    real = cedarpy.is_authorized

    def record(*args, **kwargs):
        calls.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(cedarpy, "is_authorized", record)
    monkeypatch.setattr(
        cedarpy.PolicySet, "from_str", lambda text: pytest.fail("policies were parsed")
    )
    cedar = None
    with pytest.raises(PolicyLoadError) as error:
        cedar = CedarPolicyEngine(
            bundle(ACTION_IN_WRITE, HIERARCHY_SCHEMAS["list_files in write_file"])
        )
    assert error.value.code == "schema_action_hierarchy"
    assert calls == []
    assert cedar is None


@pytest.mark.parametrize(
    "rendering",
    [
        "not json",
        "{}",
        "[1]",
        '[{"uid": {"type": "Action", "id": "list_files"}, "attrs": {}}]',  # no parents
        '[{"uid": {"type": "Action", "id": "list_files"}, "parents": [], "attrs": {}},'
        ' {"uid": {"type": "Action", "id": "list_files"}, "parents": [], "attrs": {}}]',
        '[{"uid": {"type": "Action", "id": "list_files", "x": 1}, "parents": []}]',
    ],
)
def test_unexpected_action_rendering_fails_closed(monkeypatch, rendering):
    class Rendered:
        def __str__(self) -> str:
            return rendering

    monkeypatch.setattr(cedarpy.Entities, "from_json_str", lambda *a, **k: Rendered())
    assert not schema_action_hierarchy_is_flat(cedarpy.Schema.from_str(SCHEMA))


# --- N-03: unlinked templates. -----------------------------------------------

TEMPLATES = [
    "forbid (principal, action, resource in ?resource);",
    "permit (principal == ?principal, action, resource);",
    'permit (principal == ?principal, action == Action::"read_file", resource in ?resource);',
]


@pytest.mark.parametrize("template", TEMPLATES)
def test_unlinked_template_is_rejected(template):
    assert policies_have_templates(template)
    assert_load_fails("policy_template_unsupported", policies=template)
    assert_load_fails("policy_template_unsupported", policies=TEST_POLICIES + "\n" + template)


def test_unlinked_template_would_enforce_nothing(monkeypatch):
    """Why it is rejected: loaded anyway, the template forbid denies nothing."""
    policies = TEST_POLICIES + "\nforbid (principal, action, resource in ?resource);"
    monkeypatch.setattr(cedar_module, "policies_have_templates", lambda text: False)
    cedar = engine(policies=policies)
    assert evaluate(cedar, "write_file", "drafts/new.txt").effect == "allow"


def test_static_policies_have_no_templates():
    assert not policies_have_templates(TEST_POLICIES)
    assert not policies_have_templates("")
    assert policies_have_templates("permit (")  # unparseable fails closed


# --- N-02: workspace and resource literals. ----------------------------------

WRONG_CASE_FORBID = (
    'forbid (principal, action, resource in Directory::"Test-Workspace/drafts/private");'
)


def test_reviewer_wrong_case_workspace_literal_is_rejected():
    policies = TEST_POLICIES.replace(
        'resource in Directory::"test-workspace/drafts/private"',
        'resource in Directory::"Test-Workspace/drafts/private"',
    )
    assert policies != TEST_POLICIES
    assert_load_fails("policy_workspace_ambiguous", policies=policies)


def test_wrong_case_literal_alone_is_caught_with_a_workspace_scope():
    policies = "permit (principal, action, resource);\n" + WRONG_CASE_FORBID
    engine(policies=policies)  # identifiers are case-exact; nothing to compare against
    with pytest.raises(PolicyLoadError) as error:
        CedarPolicyEngine(bundle(policies), workspace_ids={"test-workspace"})
    assert error.value.code == "policy_workspace_unknown"
    # Without the check this forbid silently never matches.
    assert evaluate(engine(policies=policies), "write_file", "drafts/private/x.txt").effect == (
        "allow"
    )


@pytest.mark.parametrize(
    "policy",
    [
        'forbid (principal, action, resource in Workspace::"Test-Workspace");',
        'forbid (principal, action, resource == File::"Test-Workspace/a.txt");',
        'forbid (principal, action, resource) when { context.workspaceId == "Test-Workspace" };',
        "forbid (principal, action, resource is File)"
        ' when { "TEST-WORKSPACE" != resource.workspaceId };',
    ],
)
def test_case_colliding_workspace_ids_are_ambiguous(policy):
    assert resource_literal_failure(TEST_POLICIES + "\n" + policy) == "policy_workspace_ambiguous"
    assert_load_fails("policy_workspace_ambiguous", policies=TEST_POLICIES + "\n" + policy)


@pytest.mark.parametrize(
    "policy",
    [
        'forbid (principal, action, resource in Directory::"test-workspace");',  # no path
        'forbid (principal, action, resource in Directory::"test-workspace/");',
        'forbid (principal, action, resource == File::"test-workspace/a//b.txt");',
        'forbid (principal, action, resource == File::"test-workspace/../x.txt");',
        'forbid (principal, action, resource == File::"/a.txt");',  # empty workspace
        'forbid (principal, action, resource in Directory::"bad ws/x");',
        'forbid (principal, action, resource in Workspace::"a/b");',
        'forbid (principal, action, resource in Workspace::"");',
        'forbid (principal, action, resource) when { context.workspaceId == "bad ws" };',
        'forbid (principal, action, resource is File) when { resource.workspaceId != "" };',
    ],
)
def test_malformed_resource_literals_are_rejected(policy):
    assert resource_literal_failure(policy) == "policy_resource_literal_invalid"
    assert_load_fails("policy_resource_literal_invalid", policies=policy)


def test_multi_workspace_policies_still_load():
    policies = (
        'permit (principal, action == Action::"list_files", resource == Workspace::"ws-a");\n'
        'permit (principal, action == Action::"list_files", resource == Workspace::"ws-b");\n'
        'forbid (principal, action, resource in Directory::"ws-b/private");\n'
        'forbid (principal, action, resource) when { context.workspaceId == "ws-c" };'
    )
    assert resource_literal_failure(policies) is None
    cedar = engine(policies=policies)
    assert evaluate(cedar, "list_files", ".", ctx=context("ws-a")).effect == "allow"
    assert evaluate(cedar, "list_files", ".", ctx=context("ws-b")).effect == "allow"
    assert evaluate(cedar, "list_files", "private", ctx=context("ws-b")).effect == "deny"
    CedarPolicyEngine(bundle(policies), workspace_ids={"ws-a", "ws-b", "ws-c"})
    with pytest.raises(PolicyLoadError) as error:
        CedarPolicyEngine(bundle(policies), workspace_ids={"ws-a", "ws-b"})
    assert error.value.code == "policy_workspace_unknown"


def test_fixture_loads_with_its_workspace_scope():
    cedar = CedarPolicyEngine(bundle(), workspace_ids=["test-workspace"])
    assert cedar.revision == engine().revision  # the scope is not part of the revision
    assert evaluate(cedar, "write_file", "drafts/PRIVATE/x.txt").reason == "policy_denied"


@pytest.mark.parametrize("scope", [[], ["bad ws"], [""], "test-workspace", [1]])
def test_invalid_workspace_scope_fails_closed(scope):
    with pytest.raises(PolicyLoadError) as error:
        CedarPolicyEngine(bundle(), workspace_ids=scope)
    assert error.value.code == "workspace_scope_invalid"


# --- N-04: engine state is set once. ------------------------------------------


@pytest.mark.parametrize("name", ["_revision", "_policies", "_schema"])
def test_engine_state_cannot_be_reassigned_or_deleted(name):
    cedar = engine()
    before = cedar.revision
    with pytest.raises(AttributeError):
        setattr(cedar, name, "sha256:" + "0" * 64)
    with pytest.raises(AttributeError):
        delattr(cedar, name)
    assert cedar.revision == before
    assert evaluate(cedar, "write_file", "drafts/new.txt").policy_revision == before
