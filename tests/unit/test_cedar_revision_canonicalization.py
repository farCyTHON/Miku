"""Milestone 3.3: policy revisions are independent of the line-ending representation."""

import pytest

from miku.policy import cedar as cedar_module
from miku.policy.cedar import (
    BINDING_VERSION,
    TEXT_CANONICALIZATION,
    CedarPolicyBundle,
    CedarPolicyEngine,
    PolicyLoadError,
    canonical_bundle_text,
    compute_policy_revision,
    default_schema_text,
)
from tests.cedar_support import FIXTURES, TEST_POLICIES, engine

SCHEMA = default_schema_text()


def crlf(text: str) -> str:
    return text.replace("\n", "\r\n")


def bare_cr(text: str) -> str:
    return text.replace("\n", "\r")


def mixed(text: str) -> str:
    """Rotate LF, CRLF and bare CR across successive lines.

    A bare CR directly before an empty line followed by LF would *be* a CRLF,
    so that position uses CRLF instead; the result is still mixed.
    """
    endings = ["\n", "\r\n", "\r"]
    lines = text.split("\n")
    out: list[str] = []
    for index, line in enumerate(lines[:-1]):
        ending = endings[index % 3]
        if ending == "\r" and lines[index + 1] == "" and index + 1 < len(lines) - 1:
            ending = "\r\n"
        out.append(line + ending)
    result = "".join(out) + lines[-1]
    assert "\r\n" in result and "\r" in result.replace("\r\n", "")
    return result


def write(path, text: str):
    path.write_bytes(text.encode("utf-8"))
    return path


def test_canonicalization_rules():
    assert canonical_bundle_text("a\r\nb\rc\nd") == "a\nb\nc\nd"
    assert canonical_bundle_text("a\r\r\nb") == "a\n\nb"  # CR then CRLF: two line breaks
    assert canonical_bundle_text("a\n\rb") == "a\n\nb"  # LF then bare CR: two line breaks
    preserved = "\ufeff// c\t x  \u2028\u00a0\x0b\x0cy"
    assert canonical_bundle_text(preserved) == preserved
    assert canonical_bundle_text(canonical_bundle_text(mixed(TEST_POLICIES))) == TEST_POLICIES
    with pytest.raises(TypeError):
        canonical_bundle_text(b"x")  # type: ignore[arg-type]


def test_fixture_files_contain_line_breaks():
    """Guard: the tests below would be vacuous for single-line inputs."""
    assert TEST_POLICIES.count("\n") > 10
    assert SCHEMA.count("\n") > 10
    assert "\r" not in TEST_POLICIES and "\r" not in SCHEMA


@pytest.mark.parametrize("variant", [crlf, bare_cr, mixed])
def test_lf_and_crlf_schema_files_have_one_revision(tmp_path, variant):
    policies = write(tmp_path / "p.cedar", TEST_POLICIES)
    lf = CedarPolicyBundle.from_files(policies, write(tmp_path / "lf.cedarschema", SCHEMA))
    other = CedarPolicyBundle.from_files(
        policies, write(tmp_path / "x.cedarschema", variant(SCHEMA))
    )
    assert lf == other
    assert lf.revision == other.revision
    assert CedarPolicyEngine(lf).revision == CedarPolicyEngine(other).revision == lf.revision


@pytest.mark.parametrize("variant", [crlf, bare_cr, mixed])
def test_lf_and_crlf_policy_files_have_one_revision(tmp_path, variant):
    lf = CedarPolicyBundle.from_files(write(tmp_path / "lf.cedar", TEST_POLICIES))
    other = CedarPolicyBundle.from_files(write(tmp_path / "x.cedar", variant(TEST_POLICIES)))
    assert lf == other
    assert other.policies_text == TEST_POLICIES
    assert CedarPolicyEngine(other).revision == CedarPolicyEngine(lf).revision
    assert CedarPolicyEngine(other).revision == engine().revision


def test_checked_in_fixture_matches_in_memory_bundle_on_any_checkout():
    """The original M3.3 failure: a CRLF checkout changed the file-loaded revision."""
    from_file = CedarPolicyBundle.from_files(FIXTURES / "policies.cedar")
    assert from_file.schema_text == SCHEMA
    assert from_file.policies_text == TEST_POLICIES
    assert CedarPolicyEngine(from_file).revision == engine().revision


def test_in_memory_bundles_are_canonicalized_too():
    raw = CedarPolicyBundle(schema_text=crlf(SCHEMA), policies_text=mixed(TEST_POLICIES))
    assert raw.schema_text == SCHEMA and raw.policies_text == TEST_POLICIES
    assert CedarPolicyEngine(raw).revision == engine().revision
    assert compute_policy_revision(crlf(SCHEMA), bare_cr(TEST_POLICIES)) == compute_policy_revision(
        SCHEMA, TEST_POLICIES
    )


def test_engine_parses_the_canonical_text_it_hashes(monkeypatch):
    parsed: list[str] = []
    real = cedar_module.cedarpy.PolicySet.from_str

    def record(text):
        parsed.append(text)
        return real(text)

    monkeypatch.setattr(cedar_module.cedarpy.PolicySet, "from_str", record)
    raw = CedarPolicyBundle(schema_text=SCHEMA, policies_text=TEST_POLICIES)
    object.__setattr__(raw, "policies_text", crlf(TEST_POLICIES))  # bypass __post_init__
    cedar = CedarPolicyEngine(raw)
    assert TEST_POLICIES in parsed
    assert not any("\r" in text for text in parsed)
    assert cedar.revision == compute_policy_revision(SCHEMA, TEST_POLICIES)


def test_policy_content_changes_still_change_the_revision():
    base = CedarPolicyEngine(CedarPolicyBundle(SCHEMA, crlf(TEST_POLICIES))).revision
    changed = TEST_POLICIES.replace("drafts/private", "drafts/privatf", 1)
    assert changed != TEST_POLICIES
    assert compute_policy_revision(SCHEMA, crlf(changed)) != base
    extra = (
        TEST_POLICIES + '\nforbid (principal, action, resource in Directory::"test-workspace/x");'
    )
    assert CedarPolicyEngine(CedarPolicyBundle(SCHEMA, crlf(extra))).revision != base


def test_schema_changes_still_change_the_revision():
    changed = SCHEMA.replace("entity Agent;", "entity Agent;\nentity Unused;", 1)
    assert changed != SCHEMA
    assert compute_policy_revision(crlf(changed), TEST_POLICIES) != compute_policy_revision(
        crlf(SCHEMA), TEST_POLICIES
    )


@pytest.mark.parametrize(
    "edit",
    [
        lambda text: "// comment\n" + text,
        lambda text: text + "\n// trailing comment",
        lambda text: text.replace("\n", " \n", 1),  # trailing space before a line break
        lambda text: text.replace("\n", "\t\n", 1),
        lambda text: text + "\n",  # an extra line break is not a line-ending change
        lambda text: "\ufeff" + text,
        lambda text: text.replace("\n", "\u2028", 1),  # not a CR/LF line ending
    ],
)
def test_comments_and_other_whitespace_remain_in_the_revision(edit):
    base = compute_policy_revision(SCHEMA, TEST_POLICIES)
    assert compute_policy_revision(SCHEMA, edit(TEST_POLICIES)) != base
    assert compute_policy_revision(edit(SCHEMA), TEST_POLICIES) != base
    assert compute_policy_revision(SCHEMA, crlf(edit(TEST_POLICIES))) != base


def test_revision_payload_still_binds_every_input():
    base = compute_policy_revision(SCHEMA, TEST_POLICIES)
    assert compute_policy_revision(SCHEMA, TEST_POLICIES, BINDING_VERSION + "x") != base
    assert compute_policy_revision(SCHEMA, TEST_POLICIES, cedarpy_version="0") != base
    assert compute_policy_revision(SCHEMA, TEST_POLICIES, cedar_engine_version="0") != base
    assert TEXT_CANONICALIZATION == "miku-text-lf/1"


@pytest.mark.parametrize(
    "payload",
    [b"\xff\xfe permit", b"permit (principal, action, resource);\r\n\xc3", b"\xed\xa0\x80"],
)
def test_malformed_utf8_fails_closed(tmp_path, payload):
    bad = tmp_path / "bad.bin"
    bad.write_bytes(payload)
    with pytest.raises(PolicyLoadError) as error:
        CedarPolicyBundle.from_files(bad)
    assert error.value.code == "bundle_unreadable"
    with pytest.raises(PolicyLoadError) as error:
        CedarPolicyBundle.from_files(write(tmp_path / "p.cedar", TEST_POLICIES), bad)
    assert error.value.code == "bundle_unreadable"
