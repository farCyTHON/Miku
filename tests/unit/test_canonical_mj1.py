"""M4.0: miku-json/1 canonical serialization and domain-separated hashing."""

import hashlib
import json
from collections import OrderedDict
from enum import StrEnum

import pytest

from miku.domain import canonical
from miku.domain.canonical import CanonicalError, canonical_mj1, parse_mj1

# --- Golden byte vectors: written by hand from the MJ1 rules, not by json.dumps. ---

GOLDEN = [
    ({}, b"{}"),
    ([], b"[]"),
    ("", b'""'),
    (0, b"0"),
    (9007199254740991, b"9007199254740991"),
    (True, b"true"),
    (False, b"false"),
    ({"b": 1, "a": 2}, b'{"a":2,"b":1}'),
    ({"b": 1, "a": {"d": [3, 1], "c": True}}, b'{"a":{"c":true,"d":[3,1]},"b":1}'),
    ({"z": {"y": {"x": {}}}, "a_1": [[], [{}]]}, b'{"a_1":[[],[{}]],"z":{"y":{"x":{}}}}'),
    ((1, 2, 3), b"[1,2,3]"),
    ([3, 2, 1], b"[3,2,1]"),
    (
        "\x00\x01\x07\x08\t\n\x0b\x0c\r\x0e\x1f",
        b'"\\u0000\\u0001\\u0007\\b\\t\\n\\u000b\\f\\r\\u000e\\u001f"',
    ),
    ('"\\/', b'"\\"\\\\/"'),
    ("\x7f", b'"\x7f"'),
    ("\u2028\u2029", b'"\xe2\x80\xa8\xe2\x80\xa9"'),
    ("\U0001f600", b'"\xf0\x9f\x98\x80"'),
    ("\u00e9", b'"\xc3\xa9"'),
    ("e\u0301", b'"e\xcc\x81"'),
    ("\ufeffx", b'"\xef\xbb\xbfx"'),
    ({"k": "a b\tc"}, b'{"k":"a b\\tc"}'),
]


@pytest.mark.parametrize(("value", "expected"), GOLDEN)
def test_golden_vectors_are_byte_exact(value, expected):
    assert canonical_mj1(value) == expected


@pytest.mark.parametrize(("value", "expected"), GOLDEN)
def test_golden_vectors_parse_back(value, expected):
    parsed = parse_mj1(expected)
    assert canonical_mj1(parsed) == expected


def test_no_unicode_normalization_composed_and_decomposed_differ():
    assert canonical_mj1("\u00e9") != canonical_mj1("e\u0301")


def test_key_order_is_independent_of_insertion_order():
    a = {"alpha": 1, "beta": {"y": 2, "x": 1}, "gamma": [1]}
    b = {"gamma": [1], "beta": {"x": 1, "y": 2}, "alpha": 1}
    assert canonical_mj1(a) == canonical_mj1(b)


@pytest.mark.parametrize(
    ("value", "code"),
    [
        (1.0, "mj1_unsupported_type"),
        (float("nan"), "mj1_unsupported_type"),
        (float("inf"), "mj1_unsupported_type"),
        (b"bytes", "mj1_unsupported_type"),
        (object(), "mj1_unsupported_type"),
        ({1, 2}, "mj1_unsupported_type"),
        (OrderedDict(a=1), "mj1_unsupported_type"),
        (None, "mj1_null_not_allowed"),
        ({"a": None}, "mj1_null_not_allowed"),
        ([None], "mj1_null_not_allowed"),
        (-1, "mj1_integer_out_of_range"),
        (2**53, "mj1_integer_out_of_range"),
        (10**30, "mj1_integer_out_of_range"),
        ("\ud800", "mj1_invalid_string"),
        ("a\udfffb", "mj1_invalid_string"),
        ({"A": 1}, "mj1_invalid_key"),
        ({"1a": 1}, "mj1_invalid_key"),
        ({"": 1}, "mj1_invalid_key"),
        ({"a-b": 1}, "mj1_invalid_key"),
        ({"a" * 65: 1}, "mj1_invalid_key"),
        ({1: 1}, "mj1_invalid_key"),
        ({"k\u00e9": 1}, "mj1_invalid_key"),
    ],
)
def test_unsupported_values_are_rejected_with_closed_codes(value, code):
    with pytest.raises(CanonicalError) as caught:
        canonical_mj1(value)
    assert caught.value.code == code


def test_maximum_length_key_is_accepted():
    assert canonical_mj1({"a" * 64: 1}) == b'{"' + b"a" * 64 + b'":1}'


def test_boolean_is_not_an_integer_and_subclasses_are_rejected():
    class Flag(StrEnum):
        ON = "on"

    class MyInt(int):
        pass

    assert canonical_mj1(True) == b"true"  # a bool is a bool, never 1
    assert canonical_mj1(1) == b"1"
    for value in (Flag.ON, MyInt(1)):
        with pytest.raises(CanonicalError, match="mj1_unsupported_type"):
            canonical_mj1(value)


def test_null_only_where_the_schema_allows_it():
    assert canonical_mj1({"a": None}, allow_null=True) == b'{"a":null}'
    assert parse_mj1(b'{"a":null}', allow_null=True) == {"a": None}
    with pytest.raises(CanonicalError, match="mj1_null_not_allowed"):
        parse_mj1(b'{"a":null}')


def test_depth_is_bounded():
    deep: object = 0
    for _ in range(canonical.MAX_DEPTH + 1):
        deep = [deep]
    with pytest.raises(CanonicalError, match="mj1_too_deep"):
        canonical_mj1(deep)


def test_circular_structures_are_rejected():
    loop: list[object] = []
    loop.append(loop)
    with pytest.raises(CanonicalError, match="mj1_too_deep"):
        canonical_mj1(loop)


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b'{"a":1,"a":2}', "mj1_duplicate_key"),
        (b'{"a":{"b":1,"b":1}}', "mj1_duplicate_key"),
        (b'{"a":1.0}', "mj1_unsupported_type"),
        (b'{"a":1e3}', "mj1_unsupported_type"),
        (b'{"a":NaN}', "mj1_unsupported_type"),
        (b'{"a":Infinity}', "mj1_unsupported_type"),
        (b'{"a":-1}', "mj1_integer_out_of_range"),
        (b'{"a":-0}', "mj1_not_canonical"),
        (b'{"a": 1}', "mj1_not_canonical"),
        (b'{"b":1,"a":2}', "mj1_not_canonical"),
        (b'{"a":"\\u0041"}', "mj1_not_canonical"),
        (b'{"a":"\\/"}', "mj1_not_canonical"),
        (b'{"a":1}\n', "mj1_not_canonical"),
        (b"\xef\xbb\xbf{}", "mj1_not_canonical"),
        (b'{"a":"\xff"}', "mj1_malformed"),
        (b'{"a":"\\ud800"}', "mj1_invalid_string"),
        (b'{"a":', "mj1_malformed"),
        (b"", "mj1_malformed"),
        (b'{"A":1}', "mj1_invalid_key"),
    ],
)
def test_parser_rejects_non_canonical_and_ambiguous_input(data, code):
    with pytest.raises(CanonicalError) as caught:
        parse_mj1(data)
    assert caught.value.code == code


def test_parser_requires_bytes():
    with pytest.raises(CanonicalError, match="mj1_malformed"):
        parse_mj1('{"a":1}')  # type: ignore[arg-type]


def test_errors_never_echo_input():
    secret = "SECRET-CANARY-VALUE"
    with pytest.raises(CanonicalError) as caught:
        canonical_mj1({"key": [secret, 1.5]})
    assert secret not in str(caught.value) and "1.5" not in str(caught.value)


def test_json_dumps_is_not_trusted_without_validation():
    # json.dumps happily emits these; MJ1 must not.
    for value in ({"a": 1.5}, {"A": 1}, {"a": None}, [True + 0.0]):
        json.dumps(value)
        with pytest.raises(CanonicalError):
            canonical_mj1(value)


# --- Domain-separated hashing ---------------------------------------------------------


def reference(tag: str, data: bytes) -> str:
    return "sha256:" + hashlib.sha256(tag.encode() + b"\x00" + data).hexdigest()


def test_frozen_content_digest_vector():
    assert canonical.content_digest(b"") == (
        "sha256:03cde6a68254b3c12d5b1d40cd347335a57bfd901f4dc8bff16910f6a46f74d5"
    )
    assert canonical.content_digest(b"") == reference("miku-content/1", b"")


def test_content_digest_covers_exact_bytes():
    crlf = b"line\r\n"
    lf = b"line\n"
    assert canonical.content_digest(crlf) == reference("miku-content/1", crlf)
    assert canonical.content_digest(crlf) != canonical.content_digest(lf)
    assert canonical.content_digest("\u00e9".encode()) != canonical.content_digest(
        "e\u0301".encode()
    )


def test_tags_separate_domains_for_identical_input():
    document = {"a": 1}
    digests = {
        canonical.intent_digest(document),
        canonical.binding_digest(document),
        canonical.tool_fingerprint(document),
        canonical.workspace_instance_digest(document),
        canonical.content_digest(canonical_mj1(document)),
        canonical.tool_set_fingerprint({"a": "sha256:" + "0" * 64}),
    }
    assert len(digests) == 6
    assert canonical.intent_digest(document) == reference("miku-intent/1", b'{"a":1}')
    assert canonical.binding_digest(document) == reference("miku-binding/1", b'{"a":1}')


def test_separator_prevents_tag_data_ambiguity():
    # "miku-intent/1" + 0x00 + data can never equal another tag's framing.
    assert canonical.tagged_sha256("miku-intent/1", b"x") != reference("miku-intent/1x", b"")


def test_unknown_tags_and_non_bytes_are_rejected():
    with pytest.raises(CanonicalError, match="digest_invalid"):
        canonical.tagged_sha256("miku-other/1", b"")  # type: ignore[arg-type]
    with pytest.raises(CanonicalError, match="digest_invalid"):
        canonical.tagged_sha256("miku-content/1", "text")  # type: ignore[arg-type]


@pytest.mark.parametrize("tag", [1, [], {}, "miku-other/1"])
def test_wrong_tag_types_are_sanitized_digest_errors(tag):
    with pytest.raises(CanonicalError) as caught:
        canonical.tagged_sha256(tag, b"")  # type: ignore[arg-type]
    assert caught.value.code == "digest_invalid"


def test_every_supported_tag_is_valid_and_the_tag_set_is_closed():
    expected = {
        "miku-content/1",
        "miku-intent/1",
        "miku-binding/1",
        "miku-permit-secret/1",
        "miku-operator-credential/1",
        "miku-operator-session/1",
        "miku-tool/1",
        "miku-tool-set/1",
        "miku-workspace-instance/1",
        "miku-policy/1",
        "miku-audit/1",
        "miku-audit-genesis/1",
    }
    assert expected == canonical.DIGEST_TAGS
    for tag in sorted(expected):
        assert canonical.tagged_sha256(tag, b"").startswith("sha256:")  # type: ignore[arg-type]


def test_digests_are_deterministic_and_field_sensitive():
    base = {"a": 1, "b": "x"}
    assert canonical.intent_digest(base) == canonical.intent_digest({"b": "x", "a": 1})
    assert canonical.intent_digest(base) != canonical.intent_digest({"a": 2, "b": "x"})
    assert canonical.intent_digest(base) != canonical.intent_digest({"a": 1, "b": "y"})
    assert canonical.intent_digest(base) != canonical.intent_digest({"a": 1, "c": "x"})


def test_intent_and_binding_digests_reject_null_tool_fingerprint_allows_it():
    with pytest.raises(CanonicalError, match="mj1_null_not_allowed"):
        canonical.intent_digest({"a": None})
    with pytest.raises(CanonicalError, match="mj1_null_not_allowed"):
        canonical.binding_digest({"a": None})
    assert canonical.tool_fingerprint({"a": None}) == reference("miku-tool/1", b'{"a":null}')


def test_tool_set_fingerprint_requires_digest_values():
    with pytest.raises(CanonicalError, match="digest_invalid"):
        canonical.tool_set_fingerprint({"write_file": "not-a-digest"})
    with pytest.raises(CanonicalError, match="digest_invalid"):
        canonical.tool_set_fingerprint({})


def test_audit_chain_digests():
    genesis = canonical.audit_genesis_digest("store-1")
    assert genesis == reference("miku-audit-genesis/1", b"store-1")
    first = canonical.audit_event_digest(genesis, {"seq": 1})
    assert first == reference("miku-audit/1", bytes.fromhex(genesis[7:]) + b'{"seq":1}')
    assert canonical.audit_event_digest(first, {"seq": 2}) != canonical.audit_event_digest(
        genesis, {"seq": 2}
    )
    with pytest.raises(CanonicalError, match="digest_invalid"):
        canonical.audit_event_digest("sha256:" + "A" * 64, {"seq": 1})


def test_permit_secret_hash_binds_secret_and_binding_and_never_echoes():
    secret = bytes(range(32))
    binding_a = "sha256:" + "a" * 64
    binding_b = "sha256:" + "b" * 64
    value = canonical.permit_secret_hash(secret, binding_a)
    assert value == reference("miku-permit-secret/1", secret + bytes.fromhex("a" * 64))
    assert value != canonical.permit_secret_hash(secret, binding_b)
    assert value != canonical.permit_secret_hash(bytes(32), binding_a)
    for bad in (b"short", bytes(33), "x" * 32):
        with pytest.raises(CanonicalError) as caught:
            canonical.permit_secret_hash(bad, binding_a)  # type: ignore[arg-type]
        assert caught.value.code == "secret_invalid"
        assert "short" not in str(caught.value)


@pytest.mark.parametrize(
    "value",
    ["sha256:" + "A" * 64, "sha256:" + "a" * 63, "sha1:" + "a" * 64, "a" * 71, None, 5],
)
def test_digest_format_is_strict(value):
    assert not canonical.is_digest(value)
    with pytest.raises(CanonicalError, match="digest_invalid"):
        canonical.digest_bytes(value)  # type: ignore[arg-type]
