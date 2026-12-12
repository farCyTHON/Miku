"""Authorization resources: canonical, server-derived, root distinguishable from directories."""

import pytest
from pydantic import TypeAdapter, ValidationError

from miku.domain.models import (
    DirectoryResource,
    FileResource,
    Resource,
    WorkspaceResource,
    resource_for,
)

RESOURCE = TypeAdapter(Resource)


def test_root_listing_uses_workspace_and_subdirectories_use_directory():
    assert resource_for("list_files", "ws", ()) == WorkspaceResource(workspace_id="ws")
    nested = resource_for("list_files", "ws", ("nested",))
    deep = resource_for("list_files", "ws", ("a", "b"))
    assert nested == DirectoryResource(workspace_id="ws", path="nested")
    assert deep == DirectoryResource(workspace_id="ws", path="a/b")
    assert deep.components == ("a", "b")
    assert len({resource_for("list_files", "ws", ()), nested, deep}) == 3


@pytest.mark.parametrize("tool", ["read_file", "write_file"])
def test_file_tools_use_the_exact_file(tool):
    resource = resource_for(tool, "ws", ("a", "b.txt"))
    assert resource == FileResource(workspace_id="ws", path="a/b.txt")
    assert resource.components == ("a", "b.txt")


@pytest.mark.parametrize(
    "path",
    [
        "",
        ".",
        "./nested",
        "nested/",
        "/nested",
        "nested//deep",
        "..",
        "nested/../secret",
        "C:/Windows",
        "nested\\deep",
        "secret:stream",
        ".miku-stage-x.tmp",
        "CON",
        "caf\u00e9",
    ],
)
@pytest.mark.parametrize("model", [DirectoryResource, FileResource])
def test_path_resources_reject_root_non_canonical_or_unsafe_paths(model, path):
    with pytest.raises(ValidationError):
        model(workspace_id="ws", path=path)


def test_resource_union_rejects_unknown_kinds_and_extra_authority():
    with pytest.raises(ValidationError):
        RESOURCE.validate_python({"kind": "folder", "workspace_id": "ws", "path": "a"})
    with pytest.raises(ValidationError):
        RESOURCE.validate_python({"kind": "directory", "workspace_id": "ws", "path": "a", "x": 1})
    with pytest.raises(ValidationError):
        RESOURCE.validate_python({"kind": "workspace", "workspace_id": "ws", "path": "a"})
    assert isinstance(
        RESOURCE.validate_python({"kind": "directory", "workspace_id": "ws", "path": "a"}),
        DirectoryResource,
    )


def test_constructed_bypass_values_are_rejected_on_revalidation():
    forged = DirectoryResource.model_construct(kind="directory", workspace_id="ws", path="a/../b")
    with pytest.raises(ValidationError):
        RESOURCE.validate_python(forged)


def test_resources_are_immutable():
    resource = DirectoryResource(workspace_id="ws", path="public")
    with pytest.raises(ValidationError):
        resource.path = "secret"  # type: ignore[misc]
