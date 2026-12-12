"""The case-insensitive policy key (M3-01) and the Windows semantics it relies on."""

import os
import string

import pytest

from miku.workspace.errors import WorkspaceError
from miku.workspace.paths import PATH_KEY_CHARACTERS, path_key, validate_path

# Every character validate_path admits in a component.
GRAMMAR = string.ascii_letters + string.digits + "_. -"


def test_key_lowers_ascii_letters_only():
    assert path_key(("Drafts", "SECRET.txt")) == "drafts/secret.txt"
    assert path_key(("a_B-c.D e",)) == "a_b-c.d e"
    assert path_key(("0123", "x.Y")) == "0123/x.y"


def test_key_is_identical_for_every_case_variant():
    variants = ["secret.txt", "SECRET.txt", "Secret.TXT", "sEcReT.tXt"]
    assert {path_key(("drafts", name)) for name in variants} == {"drafts/secret.txt"}


def test_key_never_merges_names_that_differ_other_than_by_case():
    names = ["secret", "secret2", "secret.", "secre", "secret_", "s ecret", "public", "publicity"]
    valid = [name for name in names if not name.endswith(".")]
    assert len({path_key((name,)) for name in valid}) == len(valid)


def test_key_preserves_component_boundaries():
    assert path_key(("a", "b")) != path_key(("a_b",))
    assert path_key(("A", "B")) == "a/b"


@pytest.mark.parametrize(
    "parts",
    [
        (),
        ("",),
        ("..",),
        ("a/b",),
        ("ſecret",),  # U+017F: str.casefold() would turn this into "secret"
        ("Key",),  # KELVIN SIGN: str.lower() would turn this into "key"
        ("İx",),  # LATIN CAPITAL I WITH DOT ABOVE
        ("ﬁle",),  # U+FB01 ligature: casefold() gives "file"
        ("Ａ",),  # fullwidth A
        ("trailing.",),
        ("con",),
        (".miku-stage-x",),
    ],
)
def test_key_rejects_anything_outside_the_path_grammar(parts):
    with pytest.raises(WorkspaceError) as error:
        path_key(parts)
    assert error.value.code == "invalid_path"


def test_key_rejects_non_tuple_input():
    with pytest.raises(WorkspaceError):
        path_key(["a"])  # type: ignore[arg-type]
    with pytest.raises(WorkspaceError):
        path_key("a")  # type: ignore[arg-type]


def test_key_alphabet_is_the_lowercased_grammar_plus_separator():
    assert set(GRAMMAR.lower() + "/") == PATH_KEY_CHARACTERS
    for character in GRAMMAR:
        if character not in " .":
            assert set(path_key(("x" + character,))) <= PATH_KEY_CHARACTERS


def test_key_matches_validate_path_output():
    for path in ["A/b/C.txt", "x", "Deep/er/STILL/file.md"]:
        assert path_key(validate_path(path)) == path.lower()


windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows name comparison semantics")


def _windows_names_equal(left: str, right: str) -> bool:
    import ctypes

    compare = ctypes.WinDLL("kernel32", use_last_error=True).CompareStringOrdinal
    compare.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_int,
        ctypes.c_wchar_p,
        ctypes.c_int,
        ctypes.c_bool,
    ]
    compare.restype = ctypes.c_int
    result = compare(left, len(left), right, len(right), True)
    assert result in (1, 2, 3)
    return result == 2  # CSTR_EQUAL


@windows_only
def test_key_equality_is_exactly_windows_ordinal_ignore_case_on_the_grammar():
    """For every pair of grammar characters, Windows treats them as the same
    name character exactly when their keys are equal. Neither coarser (which would
    over-restrict) nor finer (which would allow a bypass)."""
    mismatches = [
        (a, b)
        for a in GRAMMAR
        for b in GRAMMAR
        if _windows_names_equal("x" + a + "y", "x" + b + "y")
        != (path_key(("x" + a + "y",)) == path_key(("x" + b + "y",)))
    ]
    assert mismatches == []


@windows_only
def test_python_case_mappings_that_reach_ascii_are_not_windows_equivalences():
    """The non-ASCII characters that str.lower()/str.casefold() map onto ASCII are
    not equal to any ASCII character under Windows ordinal ignore-case. They are
    rejected by the grammar anyway; this documents why the key avoids lower()."""
    risky = ["ß", "İ", "ı", "ſ", "K", "Å", "ﬁ", "Ａ"]
    for character in risky:
        for ascii_character in GRAMMAR:
            assert not _windows_names_equal(character, ascii_character)


@windows_only
def test_ntfs_name_equivalence_never_exceeds_key_equivalence(tmp_path):
    """On the real volume: if NTFS resolves one spelling to another's file, their
    keys are equal. (A per-directory case-sensitive folder only resolves fewer
    names, so the key stays conservative there; see docs/MILESTONE_3_1.md.)"""
    characters = [c for c in GRAMMAR if c not in " ."]
    for stored in characters:
        target = tmp_path / ("n" + stored + "x")
        target.write_bytes(b"")
        try:
            for requested in characters:
                same_file = (tmp_path / ("n" + requested + "x")).exists()
                if same_file:
                    assert path_key(("n" + stored + "x",)) == path_key(("n" + requested + "x",))
        finally:
            target.unlink()
