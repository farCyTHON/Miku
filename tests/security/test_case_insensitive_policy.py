"""M3-01 regression: case variants cannot evade Cedar restrictions on Windows.

Every test here runs the real ``ToolExecutor``, the real ``CedarPolicyEngine``
(the fixture policy set, explicitly injected; production never does this), and
the real handle-based ``RestrictedWorkspace`` on local NTFS. Before Milestone 3.1,
``write_file drafts/SECRET.txt`` was allowed and created the file, because the
forbid matched the case-sensitive ``path`` attribute.
"""

import pytest

from miku.authorization.service import ToolExecutor
from miku.domain.models import DirectoryResource, FileResource
from miku.policy.cedar import PolicyLoadError
from miku.workspace.errors import WorkspaceError
from miku.workspace.models import FileContent, FileListing, WriteReceipt
from tests.cedar_support import TEST_POLICIES, engine, request
from tests.security.test_cedar_authorization import RecordingCedar, seed, snapshot


@pytest.fixture
def cedar_case(workspace_case):
    seed(workspace_case.root)
    # Stored with mixed case on purpose: the policy names it in lowercase.
    (workspace_case.root / "drafts" / "Private").mkdir()
    (workspace_case.root / "drafts" / "Private" / "plan.txt").write_bytes(b"PRIVATE_PLAN\n")
    policy = RecordingCedar(engine())
    executor = ToolExecutor(
        workspace_case.workspace, policy_engine=policy, permits=workspace_case.permits.service
    )
    return workspace_case, executor, policy


def run(
    executor: ToolExecutor, tool: str, path: str, content: str = "MUST_NOT_BE_WRITTEN", case=None
):
    """M4.4: Cedar-allowed writes drive the real approval/permit flow; denials
    still surface from the first call, before any approval creation."""
    if tool != "write_file":
        return executor.execute(request(tool, path, content=content))
    assert case is not None
    return case.permits.approved_write_request(
        lambda: request(tool, path, content=content), executor=executor
    )


def assert_denied_without_side_effects(case, executor, tool, path, code="policy_denied"):
    before = snapshot(case.root)
    outside_before = snapshot(case.outside)
    with pytest.raises(WorkspaceError) as error:
        run(executor, tool, path, case=case)
    assert error.value.code == code
    assert snapshot(case.root) == before
    assert snapshot(case.outside) == outside_before


@pytest.mark.parametrize(
    "path",
    [
        "drafts/secret.txt",  # 1. the original spelling
        "drafts/SECRET.txt",  # 2. the audit's demonstrated bypass
        "drafts/Secret.txt",  # 3. mixed-case variants
        "drafts/sEcReT.TXT",
        "drafts/top-SECRET-plan.md",
        "drafts/nested/SeCrEt",
    ],
)
def test_secret_name_restriction_denies_every_case_variant(cedar_case, path):
    case, executor, _ = cedar_case
    assert_denied_without_side_effects(case, executor, "write_file", path)


@pytest.mark.parametrize("path", ["public/secret.txt", "public/SECRET.txt", "Public/Secret.TXT"])
def test_secret_name_restriction_denies_reads_of_every_spelling(cedar_case, path):
    case, executor, _ = cedar_case
    assert_denied_without_side_effects(case, executor, "read_file", path)


def test_unrelated_names_remain_accessible_and_keep_their_spelling(cedar_case):
    """4. The key is for matching only: the file is created with the requested
    spelling, and the resource handed to the policy keeps the original path."""
    case, executor, policy = cedar_case
    assert run(executor, "write_file", "drafts/Notes.TXT", "draft", case=case) == WriteReceipt(
        bytes_written=5
    )
    assert sorted(entry.name for entry in (case.root / "drafts").iterdir()) == [
        "Notes.TXT",
        "Private",
    ]
    assert policy.resources[-1] == FileResource(
        workspace_id="test-workspace", path="drafts/Notes.TXT"
    )
    assert run(executor, "read_file", "public/notes.txt") == FileContent(content="public notes\n")


@pytest.mark.parametrize(
    "path",
    [
        "drafts/private/plan.txt",  # policy spelling (stored as "Private")
        "drafts/Private/plan.txt",  # stored spelling: the pre-3.1 bypass shape
        "drafts/PRIVATE/plan.txt",
        "drafts/Private/new.txt",  # creating a new file inside it
        "drafts/pRiVaTe/new.txt",
    ],
)
def test_directory_restriction_is_case_insensitive(cedar_case, path):
    """5. ``forbid ... resource in Directory::"test-workspace/drafts/private"``."""
    case, executor, _ = cedar_case
    assert_denied_without_side_effects(case, executor, "write_file", path)


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("list_files", "PUBLICITY"),  # name-prefix sibling, any case
        ("list_files", "Private"),  # sibling
        ("list_files", "Public/Nested"),  # child of an exact-directory permit
        ("read_file", "PRIVATE/notes.txt"),  # sibling of public
        ("read_file", "Publicity/x.txt"),
        ("write_file", "Public/new.txt"),  # parent scope of drafts is not drafts
        ("write_file", "DRAFTS2/x.txt"),
        ("write_file", "new.txt"),  # workspace root, not drafts
    ],
)
def test_parent_and_sibling_isolation_survives_case_folding(cedar_case, tool, path):
    """6. Folding never merges different names, so scopes do not widen."""
    case, executor, _ = cedar_case
    assert_denied_without_side_effects(case, executor, tool, path)


def test_policy_allowed_case_variant_still_needs_the_stored_spelling(cedar_case):
    """Cedar treats PUBLIC as the directory public (same Windows name), but the
    backend still refuses any spelling that differs from the stored name, so a
    variant spelling can never alias a different on-disk entry."""
    case, executor, policy = cedar_case
    assert isinstance(run(executor, "list_files", "public"), FileListing)
    assert_denied_without_side_effects(case, executor, "list_files", "PUBLIC", "unsafe_entry")
    assert policy.resources[-1] == DirectoryResource(workspace_id="test-workspace", path="PUBLIC")


def test_pre_remediation_policy_style_is_rejected_at_load():
    """A forbid on the case-exact ``path`` attribute is refused, not loaded."""
    legacy = TEST_POLICIES.replace("resource.pathKey like", "resource.path like")
    assert "resource.path like" in legacy
    with pytest.raises(PolicyLoadError) as error:
        engine(policies=legacy)
    assert error.value.code == "policy_not_case_normalized"
