"""CedarPolicyEngine: real Cedar decisions, fail-closed handling, and revisions."""

import re
from uuid import UUID

import cedarpy
import pytest

from miku.domain.models import (
    DirectoryResource,
    FileResource,
    ListFilesArguments,
    ListFilesCall,
    RequestContext,
    ToolRequest,
    WorkspaceResource,
)
from miku.policy.cedar import (
    BINDING_VERSION,
    MAX_BUNDLE_TEXT_BYTES,
    CedarPolicyBundle,
    CedarPolicyEngine,
    PolicyLoadError,
    compute_policy_revision,
    default_schema_text,
)
from tests.cedar_support import (
    FIXTURES,
    TEST_POLICIES,
    bundle,
    context,
    derived,
    engine,
    evaluate,
    request,
)

REVISION = re.compile(r"^sha256:[0-9a-f]{64}$")


@pytest.fixture(scope="module")
def cedar() -> CedarPolicyEngine:
    return engine()


def assert_allowed(decision, cedar):
    assert decision.effect == "allow"
    assert decision.reason == "policy_allowed"
    assert decision.policy_revision == cedar.revision


def assert_denied(decision, reason="policy_denied"):
    assert decision.effect == "deny"
    assert decision.reason == reason


# 1. Valid Allow decisions.


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("list_files", "."),
        ("list_files", "public"),
        ("read_file", "public/notes.txt"),
        ("read_file", "public/deep/er/notes.txt"),
        ("write_file", "drafts/new.txt"),
        ("write_file", "drafts/nested/new.txt"),
    ],
)
def test_cedar_allow_requires_a_matching_permit(cedar, tool, path):
    assert_allowed(evaluate(cedar, tool, path), cedar)


# 2. Explicit and implicit Cedar Deny.


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("read_file", "public/secret.txt"),  # read-public matches; forbid overrides
        ("read_file", "public/deep/top-secret.md"),
        ("write_file", "drafts/secret.txt"),
    ],
)
def test_explicit_forbid_overrides_permit(cedar, tool, path):
    decision = evaluate(cedar, tool, path)
    assert_denied(decision)
    assert decision.policy_revision == cedar.revision


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("read_file", "notes.txt"),
        ("read_file", "private/notes.txt"),
        ("write_file", "public/notes.txt"),  # read permission is not write permission
        ("write_file", "notes.txt"),
        ("list_files", "drafts"),
    ],
)
def test_no_matching_permit_is_an_implicit_deny(cedar, tool, path):
    assert_denied(evaluate(cedar, tool, path))


def test_empty_policy_set_denies_everything():
    empty = engine(policies="")
    for tool, path in [("list_files", "."), ("read_file", "a.txt"), ("write_file", "a.txt")]:
        assert_denied(evaluate(empty, tool, path))


# 3. NoDecision.


def test_real_cedar_nodecision_denies(cedar, monkeypatch):
    """Real Cedar refuses to build a request whose context does not match the
    schema (NoDecision). The adapter never builds such a request itself, so the
    request is altered after construction to exercise the real NoDecision path."""
    build = cedar._build

    def missing_context(request_, resource):
        cedar_request, entities = build(request_, resource)
        del cedar_request["context"]["sessionId"]
        return cedar_request, entities

    monkeypatch.setattr(cedar, "_build", missing_context)
    observed: list[object] = []
    real = cedarpy.is_authorized

    def record(*args, **kwargs):
        observed.append(result := real(*args, **kwargs))
        return result

    monkeypatch.setattr(cedarpy, "is_authorized", record)
    assert_denied(evaluate(cedar, "list_files", "."), "policy_error")
    assert [result.decision for result in observed] == [cedarpy.Decision.NoDecision]


def test_schema_requiring_unsupplied_context_is_rejected_at_load():
    """M3-02: a schema the adapter cannot satisfy must not yield an engine.

    Before Milestone 3.1 this schema loaded and every call then hit NoDecision."""
    schema = default_schema_text().replace(
        "workspaceId: String,\n};", "workspaceId: String,\n  approved: Bool,\n};", 1
    )
    assert "approved" in schema
    with pytest.raises(PolicyLoadError) as error:
        engine(policies="permit (principal, action, resource);", schema=schema)
    assert error.value.code == "schema_binding_mismatch"


def fake_result(decision: str, *, reasons=("policy0",), errors=()):
    return cedarpy.AuthzResult(
        {
            "decision": decision,
            "diagnostics": {"reason": list(reasons), "errors": list(errors)},
        }
    )


def test_injected_nodecision_denies(cedar, monkeypatch):
    monkeypatch.setattr(
        cedarpy, "is_authorized", lambda *a, **k: fake_result("NoDecision", reasons=())
    )
    assert_denied(evaluate(cedar, "list_files", "."), "policy_error")


# 4. Allow accompanied by evaluation errors.


def test_real_allow_with_evaluation_errors_denies():
    """Cedar returns Allow from one permit while another errors at runtime.
    The validator accepts the overflow policy, so this can happen to a valid bundle."""
    policies = (
        'permit (principal, action == Action::"list_files", resource);\n'
        'permit (principal, action == Action::"list_files", resource)'
        " when { 9223372036854775807 + 1 > 0 };"
    )
    erroring = engine(policies=policies)
    native = cedarpy.is_authorized(
        {
            "principal": {"type": "Agent", "id": "test-agent"},
            "action": {"type": "Action", "id": "list_files"},
            "resource": {"type": "Workspace", "id": "test-workspace"},
            "context": {"gatewayId": "g", "sessionId": "s", "workspaceId": "w"},
        },
        policies,
        [{"uid": {"type": "Agent", "id": "test-agent"}, "attrs": {}, "parents": []}],
    )
    assert native.decision == cedarpy.Decision.Allow
    assert native.diagnostics.errors
    decision = evaluate(erroring, "list_files", ".")
    assert_denied(decision, "policy_error")
    assert decision.policy_revision is None


def test_injected_allow_with_errors_denies(cedar, monkeypatch):
    monkeypatch.setattr(
        cedarpy, "is_authorized", lambda *a, **k: fake_result("Allow", errors=["boom"])
    )
    assert_denied(evaluate(cedar, "list_files", "."), "policy_error")


# 5. Missing or malformed principal / context.


def test_malformed_principal_identity_denies(cedar):
    bad_context = RequestContext.model_construct(
        gateway_id="test-gateway",
        agent_id='test-agent" || true',
        session_id="test-session",
        workspace_id="test-workspace",
    )
    forged = ToolRequest.model_construct(
        request_id=UUID("00000000-0000-4000-8000-000000000001"),
        context=bad_context,
        call=ListFilesCall(arguments=ListFilesArguments(path=".")),
    )
    assert_denied(
        cedar.evaluate(forged, WorkspaceResource(workspace_id="test-workspace")), "policy_error"
    )


@pytest.mark.parametrize("missing", ["agent_id", "session_id", "gateway_id", "workspace_id"])
def test_missing_context_field_denies(cedar, missing):
    values = context().model_dump()
    del values[missing]
    forged_context = RequestContext.model_construct(**values)
    forged = ToolRequest.model_construct(
        request_id=UUID("00000000-0000-4000-8000-000000000001"),
        context=forged_context,
        call=ListFilesCall(),
    )
    assert_denied(
        cedar.evaluate(forged, WorkspaceResource(workspace_id="test-workspace")), "policy_error"
    )


@pytest.mark.parametrize("value", [None, {}, "list_files", object()])
def test_non_request_input_denies(cedar, value):
    assert_denied(
        cedar.evaluate(value, WorkspaceResource(workspace_id="test-workspace")), "policy_error"
    )


def test_unknown_principal_is_implicitly_denied(cedar):
    other_agent = context(agent_id="other-agent")
    assert_denied(evaluate(cedar, "list_files", ".", ctx=other_agent))


# 6. Missing or malformed resource.


@pytest.mark.parametrize(
    "resource",
    [
        None,
        {},
        {"kind": "workspace"},
        {"kind": "file", "workspace_id": "test-workspace", "path": "../x"},
        {"kind": "directory", "workspace_id": "test-workspace", "path": "."},
        {"kind": "workspace", "workspace_id": "test-workspace", "allowed": True},
        DirectoryResource.model_construct(
            kind="directory", workspace_id="test-workspace", path="public/../private"
        ),
        FileResource.model_construct(kind="file", workspace_id="test-workspace", path="/abs.txt"),
        'File::"test-workspace/public/notes.txt"',
    ],
)
def test_malformed_resource_denies(cedar, resource):
    assert_denied(
        cedar.evaluate(request("read_file", "public/notes.txt"), resource), "policy_error"
    )


@pytest.mark.parametrize(
    ("tool", "path", "resource"),
    [
        # Resource substituted for a permitted one: never trusted over the request.
        (
            "read_file",
            "private/notes.txt",
            FileResource(workspace_id="test-workspace", path="public/notes.txt"),
        ),
        ("list_files", "private", DirectoryResource(workspace_id="test-workspace", path="public")),
        ("list_files", "private", WorkspaceResource(workspace_id="test-workspace")),
        ("list_files", ".", DirectoryResource(workspace_id="test-workspace", path="public")),
    ],
)
def test_resource_not_derived_from_the_request_denies(cedar, tool, path, resource):
    assert_denied(cedar.evaluate(request(tool, path), resource), "policy_error")


# 7. Invalid action.


@pytest.mark.parametrize(
    ("tool", "path", "resource"),
    [
        (
            "read_file",
            "public/notes.txt",
            DirectoryResource(workspace_id="test-workspace", path="public"),
        ),
        ("write_file", "drafts/a.txt", WorkspaceResource(workspace_id="test-workspace")),
        ("list_files", "public", FileResource(workspace_id="test-workspace", path="public")),
    ],
)
def test_action_resource_type_mismatch_denies(cedar, tool, path, resource):
    assert_denied(cedar.evaluate(request(tool, path), resource), "policy_error")


def test_unknown_tool_action_denies(cedar):
    class Unknown:
        tool = "delete_file"
        arguments = ListFilesArguments(path=".")

    forged = ToolRequest.model_construct(
        request_id=UUID("00000000-0000-4000-8000-000000000001"),
        context=context(),
        call=Unknown(),
    )
    assert_denied(
        cedar.evaluate(forged, WorkspaceResource(workspace_id="test-workspace")), "policy_error"
    )


def test_schema_without_a_required_action_is_rejected():
    schema = default_schema_text().split("action write_file")[0]
    with pytest.raises(PolicyLoadError) as error:
        engine(policies="", schema=schema)
    assert error.value.code == "schema_binding_mismatch"


def test_policy_naming_an_unknown_action_is_rejected():
    with pytest.raises(PolicyLoadError) as error:
        engine(policies='permit (principal, action == Action::"delete_file", resource);')
    assert error.value.code == "policy_validation_failed"


# 8. Invalid schema.


@pytest.mark.parametrize(
    ("schema", "code"),
    [
        ("", "schema_binding_mismatch"),
        ("this is not a schema", "schema_invalid"),
        ("entity Directory in [Missing];", "schema_invalid"),
        # Optional context attributes would let policies see absent values.
        (
            default_schema_text().replace("gatewayId: String", "gatewayId?: String"),
            "schema_binding_mismatch",
        ),
        # Wrong attribute type.
        (default_schema_text().replace("path: String", "path: Long", 1), "schema_binding_mismatch"),
        # list_files no longer applies to Directory.
        (
            default_schema_text().replace(
                "resource: [Workspace, Directory]", "resource: [Workspace]"
            ),
            "schema_binding_mismatch",
        ),
        # Principal type renamed.
        (
            default_schema_text().replace("principal: [Agent]", "principal: [User]"),
            "schema_invalid",
        ),
    ],
)
def test_invalid_or_incompatible_schema_is_rejected(schema, code):
    with pytest.raises(PolicyLoadError) as error:
        engine(schema=schema)
    assert error.value.code == code


def test_schema_with_incompatible_hierarchy_is_rejected_at_load():
    """M3-02: a hierarchy the adapter cannot satisfy fails at load, not per call.

    Before Milestone 3.1 this schema loaded, allowed root files, and denied nested
    ones with policy_error at evaluation."""
    schema = default_schema_text().replace(
        "entity File in [Workspace, Directory]", "entity File in [Workspace]"
    )
    with pytest.raises(PolicyLoadError) as error:
        engine(policies="permit (principal, action, resource);", schema=schema)
    assert error.value.code == "schema_binding_mismatch"


def test_incompatible_hierarchy_still_denies_if_it_reaches_evaluation(cedar, monkeypatch):
    """Defense in depth: entity validation still rejects a parent edge the schema
    does not allow at evaluation time."""
    narrowed = cedarpy.Schema.from_str(
        default_schema_text().replace(
            "entity File in [Workspace, Directory]", "entity File in [Workspace]"
        )
    )
    # The engine refuses ordinary reassignment of its state (N-04), so the test
    # swaps the schema underneath it directly.
    monkeypatch.setitem(cedar.__dict__, "_schema", narrowed)
    assert_denied(evaluate(cedar, "read_file", "public/notes.txt"), "policy_error")


# 9. Invalid policy.


@pytest.mark.parametrize(
    ("policies", "code"),
    [
        ("permit (", "policy_invalid"),
        ("allow everything;", "policy_invalid"),
        (
            "permit (principal, action, resource) when { context.missing };",
            "policy_validation_failed",
        ),
        (
            'permit (principal, action == Action::"list_files", resource)'
            ' when { resource.path == "" };',
            "policy_validation_failed",
        ),
        ('permit (principal == User::"x", action, resource);', "policy_validation_failed"),
        (
            TEST_POLICIES + "\npermit (principal, action, resource) when { 1 };",
            "policy_validation_failed",
        ),
    ],
)
def test_invalid_policy_is_rejected(policies, code):
    with pytest.raises(PolicyLoadError) as error:
        engine(policies=policies)
    assert error.value.code == code
    assert str(error.value) == code  # no Cedar text, policy text, or paths


def test_bundle_must_be_a_bundle():
    with pytest.raises(PolicyLoadError):
        CedarPolicyEngine("permit (principal, action, resource);")  # type: ignore[arg-type]
    with pytest.raises(PolicyLoadError):
        CedarPolicyEngine(CedarPolicyBundle(schema_text=None, policies_text=""))  # type: ignore[arg-type]


def test_bundle_files_are_bounded_and_strict(tmp_path):
    good = CedarPolicyBundle.from_files(FIXTURES / "policies.cedar")
    assert good.schema_text == default_schema_text()
    assert CedarPolicyEngine(good).revision == engine().revision

    with pytest.raises(PolicyLoadError):
        CedarPolicyBundle.from_files(tmp_path / "missing.cedar")
    invalid_utf8 = tmp_path / "bad.cedar"
    invalid_utf8.write_bytes(b"\xff\xfe permit")
    with pytest.raises(PolicyLoadError):
        CedarPolicyBundle.from_files(invalid_utf8)
    oversized = tmp_path / "big.cedar"
    oversized.write_bytes(b" " * (MAX_BUNDLE_TEXT_BYTES + 1))
    with pytest.raises(PolicyLoadError):
        CedarPolicyBundle.from_files(oversized)
    with pytest.raises(PolicyLoadError):
        CedarPolicyBundle.from_files(FIXTURES / "policies.cedar", tmp_path / "missing.cedarschema")


# 10-12. Directory-scoped list_files.


def test_directory_scoped_listing(cedar):
    assert_allowed(evaluate(cedar, "list_files", "public"), cedar)


def test_root_only_policy_cannot_list_subdirectories():
    root_only = engine(
        policies='permit (principal == Agent::"test-agent", action == Action::"list_files",'
        ' resource == Workspace::"test-workspace");'
    )
    assert_allowed(evaluate(root_only, "list_files", "."), root_only)
    for path in ["public", "private", "public/nested", "a/b/c"]:
        assert_denied(evaluate(root_only, "list_files", path))


@pytest.mark.parametrize(
    "path", [".", "private", "publicity", "PUBLICITY", "pub", "public/nested", "Public/Nested"]
)
def test_directory_policy_does_not_reach_parent_siblings_or_children(path):
    public_only = engine(
        policies='permit (principal == Agent::"test-agent", action == Action::"list_files",'
        ' resource == Directory::"test-workspace/public");'
    )
    assert_allowed(evaluate(public_only, "list_files", "public"), public_only)
    assert_denied(evaluate(public_only, "list_files", path))


@pytest.mark.parametrize("path", ["Public", "PUBLIC", "pUbLiC"])
def test_case_variants_are_the_same_directory_entity(path):
    """M3-01: Windows treats these names as the directory ``public``, so Cedar
    must too. (Before Milestone 3.1 they were distinct entities and were denied
    here; the backend separately refuses a spelling that differs from the stored
    name, see tests/security/test_case_insensitive_policy.py.)"""
    public_only = engine(
        policies='permit (principal == Agent::"test-agent", action == Action::"list_files",'
        ' resource == Directory::"test-workspace/public");'
    )
    assert_allowed(evaluate(public_only, "list_files", path), public_only)


def test_directory_subtree_policy_still_excludes_parent_and_siblings():
    subtree = engine(
        policies='permit (principal, action == Action::"list_files", resource)'
        ' when { resource in Directory::"test-workspace/public" };'
    )
    for allowed in ["public", "public/nested", "public/a/b"]:
        assert_allowed(evaluate(subtree, "list_files", allowed), subtree)
    for denied in [".", "private", "publicity", "other/public"]:
        assert_denied(evaluate(subtree, "list_files", denied))


def test_listing_permission_is_not_read_permission():
    list_only = engine(
        policies='permit (principal, action == Action::"list_files", resource)'
        ' when { resource in Workspace::"test-workspace" };'
    )
    assert_allowed(evaluate(list_only, "list_files", "public"), list_only)
    assert_denied(evaluate(list_only, "read_file", "public/notes.txt"))


# 13. Cross-workspace authorization.


def test_policy_for_one_workspace_denies_another(cedar):
    other = context(workspace_id="other-workspace")
    for tool, path in [
        ("list_files", "."),
        ("list_files", "public"),
        ("read_file", "public/notes.txt"),
        ("write_file", "drafts/new.txt"),
    ]:
        assert_denied(evaluate(cedar, tool, path, ctx=other))


@pytest.mark.parametrize(
    "resource",
    [
        WorkspaceResource(workspace_id="other-workspace"),
        FileResource(workspace_id="other-workspace", path="public/notes.txt"),
    ],
)
def test_resource_from_another_workspace_than_context_denies(resource):
    permissive_in_scope = engine(
        policies="permit (principal, action, resource)"
        ' when { context.workspaceId == "test-workspace" };'
    )
    tool = "list_files" if isinstance(resource, WorkspaceResource) else "read_file"
    path = "." if tool == "list_files" else "public/notes.txt"
    decision = permissive_in_scope.evaluate(request(tool, path), resource)
    assert_denied(decision, "policy_error")


def test_workspace_named_entity_ids_cannot_collide():
    """Entity ids are "<workspace>/<path>", so a directory named like a workspace
    in one workspace is not the same entity as that workspace's directory."""
    cedar = engine(
        policies='permit (principal, action == Action::"list_files",'
        ' resource == Directory::"test-workspace/public");'
    )
    assert_denied(evaluate(cedar, "list_files", "test-workspace/public", ctx=context("x")))


# 14-15. Revision stability and change.


def test_revision_is_stable_and_well_formed(cedar):
    first, second = engine(), engine()
    assert first.revision == second.revision == cedar.revision
    assert REVISION.fullmatch(cedar.revision)
    assert cedar.revision == compute_policy_revision(default_schema_text(), TEST_POLICIES)
    assert cedar.revision == bundle().revision
    assert evaluate(cedar, "list_files", ".").policy_revision == cedar.revision


def test_revision_changes_with_policy_schema_or_binding():
    base = compute_policy_revision(default_schema_text(), TEST_POLICIES)
    assert engine(policies=TEST_POLICIES + "\n").revision != base
    assert engine(policies=TEST_POLICIES.replace("public", "shared")).revision != base
    assert engine(schema=default_schema_text() + "\n// comment\n").revision != base
    assert (
        compute_policy_revision(default_schema_text(), TEST_POLICIES, BINDING_VERSION + "x") != base
    )


def test_revision_fields_are_unambiguous():
    assert compute_policy_revision("ab", "c") != compute_policy_revision("a", "bc")
    assert compute_policy_revision("a", "b") != compute_policy_revision("b", "a")


def test_bundle_and_engine_are_immutable(cedar):
    with pytest.raises(AttributeError):
        bundle().policies_text = "permit (principal, action, resource);"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        cedar.revision = "sha256:" + "0" * 64  # type: ignore[misc]


# 16. Cedar exceptions and unexpected adapter responses.


def raise_runtime(*args, **kwargs):
    raise RuntimeError("cedar internal failure SECRET_CANARY")


@pytest.mark.parametrize(
    "replacement",
    [
        raise_runtime,
        lambda *a, **k: None,
        lambda *a, **k: {"decision": "Allow"},
        lambda *a, **k: True,
        lambda *a, **k: "Allow",
        lambda *a, **k: fake_result("Allow", reasons=()),
        lambda *a, **k: fake_result("Permit"),
        lambda *a, **k: cedarpy.AuthzResult({"diagnostics": {}}),
        lambda *a, **k: cedarpy.AuthzResult({"decision": "Allow", "diagnostics": {"errors": "x"}}),
        lambda *a, **k: cedarpy.AuthzResult(
            {"decision": "Allow", "diagnostics": {"reason": "policy0"}}
        ),
    ],
)
def test_unexpected_cedar_responses_deny(cedar, monkeypatch, replacement):
    monkeypatch.setattr(cedarpy, "is_authorized", replacement)
    decision = evaluate(cedar, "list_files", ".")
    assert_denied(decision, "policy_error")
    assert "SECRET_CANARY" not in repr(decision)


def test_entity_construction_failure_denies(cedar, monkeypatch):
    def broken(*args, **kwargs):
        raise ValueError("entity does not conform")

    monkeypatch.setattr(cedarpy.Entities, "from_json_str", staticmethod(broken))
    assert_denied(evaluate(cedar, "list_files", "."), "policy_error")


def test_injected_clean_results_map_exactly(cedar, monkeypatch):
    monkeypatch.setattr(cedarpy, "is_authorized", lambda *a, **k: fake_result("Allow"))
    assert_allowed(evaluate(cedar, "read_file", "private/x.txt"), cedar)
    monkeypatch.setattr(cedarpy, "is_authorized", lambda *a, **k: fake_result("Deny", reasons=()))
    assert_denied(evaluate(cedar, "list_files", "."))


def test_load_time_cedar_exceptions_fail_closed(monkeypatch):
    monkeypatch.setattr(cedarpy, "validate_policies", raise_runtime)
    with pytest.raises(PolicyLoadError) as error:
        engine()
    assert error.value.code == "schema_binding_mismatch"


def test_evaluate_never_raises_and_passes_only_trusted_values(cedar, monkeypatch):
    seen: list[dict] = []

    def record(cedar_request, policies, entities, schema=None, verbose=False):
        seen.append(cedar_request)
        return fake_result("Deny", reasons=())

    monkeypatch.setattr(cedarpy, "is_authorized", record)
    evaluate(cedar, "write_file", "drafts/a/b.txt")
    assert seen == [
        {
            "principal": {"type": "Agent", "id": "test-agent"},
            "action": {"type": "Action", "id": "write_file"},
            "resource": {"type": "File", "id": "test-workspace/drafts/a/b.txt"},
            "context": {
                "gatewayId": "test-gateway",
                "sessionId": "test-session",
                "workspaceId": "test-workspace",
            },
        }
    ]
    # Write content never reaches Cedar.
    assert "x" not in str(seen[0]["context"].values())


def test_derived_helper_matches_executor_resources():
    assert derived("list_files", ".") == WorkspaceResource(workspace_id="test-workspace")
    assert derived("list_files", "a/b") == DirectoryResource(
        workspace_id="test-workspace", path="a/b"
    )
    assert derived("read_file", "a/b.txt") == FileResource(
        workspace_id="test-workspace", path="a/b.txt"
    )
