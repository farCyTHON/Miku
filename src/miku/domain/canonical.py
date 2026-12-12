"""Canonical JSON (``miku-json/1``) and domain-separated SHA-256 digests.

Security-sensitive (Milestone 4.0, ``docs/MILESTONE_4_SPEC.md`` section 6). Every
digest that binds an approval, permit, tool contract, workspace instance or audit
event is computed here, from bytes produced here, so there is exactly one
implementation of each rule.

``miku-json/1`` (MJ1) is a strict subset of RFC 8785:

- Values: ``dict`` (keys matching ``^[a-z][a-z0-9_]{0,63}$``), ``list``/``tuple``,
  ``str``, ``int`` in ``0..2**53-1`` and ``bool``. ``None`` only when the caller
  passes ``allow_null=True`` for a schema that permits it. Exact built-in types
  only: no subclasses (so no ``bool`` where an ``int`` is meant, no enums, no
  ``OrderedDict``), no floats, NaN or Infinity, no bytes, no other objects.
- Strings: exact code points, never normalized; lone surrogates are rejected.
- Output: UTF-8, no byte-order mark, no whitespace, keys sorted ascending (ASCII
  keys make code-point order equal RFC 8785's UTF-16 order), array order kept,
  RFC 8785 escapes (``\\"``, ``\\\\``, ``\\b``, ``\\f``, ``\\n``, ``\\r``, ``\\t``, other
  C0 controls as lowercase ``\\u00xx``; everything else literal UTF-8).

The value is fully validated before serialization; ``json.dumps`` is then used
only as a byte-exact encoder, which golden vectors in
``tests/unit/test_canonical_mj1.py`` pin. Errors carry closed codes and never echo
the rejected value.
"""

import hashlib
import json
import re
from typing import Final, Literal, NoReturn, get_args

MJ1_VERSION: Final = "miku-json/1"
MAX_SAFE_INTEGER: Final = 2**53 - 1
MAX_DEPTH: Final = 32
"""Maximum nesting of objects/arrays; deeper documents are rejected, not truncated."""

_KEY = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_BOM: Final = b"\xef\xbb\xbf"

CanonicalFailure = Literal[
    "mj1_unsupported_type",
    "mj1_null_not_allowed",
    "mj1_integer_out_of_range",
    "mj1_invalid_key",
    "mj1_invalid_string",
    "mj1_too_deep",
    "mj1_malformed",
    "mj1_duplicate_key",
    "mj1_not_canonical",
    "digest_invalid",
    "secret_invalid",
]


class CanonicalError(ValueError):
    """MJ1 or digest input is unacceptable. Carries a closed code, never the input."""

    def __init__(self, code: CanonicalFailure) -> None:
        self.code = code
        super().__init__(code)


def _fail(code: CanonicalFailure) -> NoReturn:
    raise CanonicalError(code)


def _validate_string(value: str) -> None:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        _fail("mj1_invalid_string")


def _validate(value: object, *, allow_null: bool, depth: int) -> None:
    if depth > MAX_DEPTH:
        _fail("mj1_too_deep")
    if value is None:
        if not allow_null:
            _fail("mj1_null_not_allowed")
    elif type(value) is bool:
        pass
    elif type(value) is int:
        if not 0 <= value <= MAX_SAFE_INTEGER:
            _fail("mj1_integer_out_of_range")
    elif type(value) is str:
        _validate_string(value)
    elif type(value) is list or type(value) is tuple:
        for item in value:
            _validate(item, allow_null=allow_null, depth=depth + 1)
    elif type(value) is dict:
        for key, item in value.items():
            if type(key) is not str or _KEY.fullmatch(key) is None:
                _fail("mj1_invalid_key")
            _validate(item, allow_null=allow_null, depth=depth + 1)
    else:
        _fail("mj1_unsupported_type")


def canonical_mj1(value: object, *, allow_null: bool = False) -> bytes:
    """Return the canonical MJ1 bytes of ``value`` or raise ``CanonicalError``.

    ``allow_null`` must be True only for schemas that explicitly permit ``null``
    (the ``miku-tool/1`` contract document). Intent and binding documents never do.
    """
    _validate(value, allow_null=allow_null, depth=0)
    text = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
        check_circular=True,
    )
    return text.encode("utf-8", errors="strict")


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in pairs:
        if key in result:
            _fail("mj1_duplicate_key")
        result[key] = item
    return result


def _reject_float(_text: str) -> NoReturn:
    _fail("mj1_unsupported_type")


def parse_mj1(data: bytes, *, allow_null: bool = False) -> object:
    """Parse bytes that must already be canonical MJ1; anything else is rejected.

    Rejects a byte-order mark, malformed UTF-8 or JSON, duplicate keys, floats,
    exponents, NaN/Infinity, values outside MJ1, and any byte sequence that differs
    from the canonical re-serialization (whitespace, key order, ``-0``, alternative
    escapes such as ``\\u0041``).
    """
    if type(data) is not bytes:
        _fail("mj1_malformed")
    if data.startswith(_BOM):
        _fail("mj1_not_canonical")
    try:
        text = data.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_float=_reject_float,
            parse_constant=_reject_float,
        )
    except CanonicalError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        _fail("mj1_malformed")
    if canonical_mj1(value, allow_null=allow_null) != data:
        _fail("mj1_not_canonical")
    return value


# --- Domain-separated hashing (spec section 6.3) -------------------------------

DigestTag = Literal[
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
]
DIGEST_TAGS: Final[frozenset[str]] = frozenset(get_args(DigestTag))
PERMIT_SECRET_BYTES: Final = 32


def tagged_sha256(tag: DigestTag, data: bytes) -> str:
    """Return ``sha256:<hex>`` of ``SHA-256(tag || 0x00 || data)`` for a closed tag."""
    if type(tag) is not str or tag not in DIGEST_TAGS or type(data) is not bytes:
        _fail("digest_invalid")
    return "sha256:" + hashlib.sha256(tag.encode("ascii") + b"\x00" + data).hexdigest()


def is_digest(value: object) -> bool:
    """True only for a ``sha256:<64 lowercase hex>`` string."""
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def digest_bytes(value: str) -> bytes:
    """Return the 32 raw bytes of a ``sha256:<hex>`` digest or raise ``CanonicalError``."""
    if not is_digest(value):
        _fail("digest_invalid")
    return bytes.fromhex(value[7:])


def content_digest(content: bytes) -> str:
    """Digest of the exact bytes a write would store (no normalization of any kind)."""
    return tagged_sha256("miku-content/1", content)


def intent_digest(document: object) -> str:
    """Digest of a ``miku-intent/1`` document (``null`` forbidden)."""
    return tagged_sha256("miku-intent/1", canonical_mj1(document))


def binding_digest(document: object) -> str:
    """Digest of a ``miku-binding/1`` document (``null`` forbidden)."""
    return tagged_sha256("miku-binding/1", canonical_mj1(document))


def tool_fingerprint(document: object) -> str:
    """Fingerprint of one ``miku-tool/1`` contract (``null`` permitted by that schema)."""
    return tagged_sha256("miku-tool/1", canonical_mj1(document, allow_null=True))


def tool_set_fingerprint(fingerprints: dict[str, str]) -> str:
    """Fingerprint of the whole catalog: MJ1 of ``{tool_name: tool_fingerprint}``."""
    if type(fingerprints) is not dict or not fingerprints:
        _fail("digest_invalid")
    if not all(is_digest(value) for value in fingerprints.values()):
        _fail("digest_invalid")
    return tagged_sha256("miku-tool-set/1", canonical_mj1(fingerprints))


def workspace_instance_digest(document: object) -> str:
    """Digest of a ``miku-workspace-instance/1`` identity document (``null`` forbidden)."""
    return tagged_sha256("miku-workspace-instance/1", canonical_mj1(document))


def policy_revision_digest(document: object) -> str:
    """Digest of a ``miku-policy/1`` policy-revision document (``null`` forbidden).

    For the DenyAll production composition the document is a fixed, vacuous
    policy descriptor, so the revision is a deterministic sentinel (M4.2); a
    future Cedar-backed revision hashes the real policy text and mapping version
    through the same tag.
    """
    return tagged_sha256("miku-policy/1", canonical_mj1(document))


def audit_genesis_digest(store_id: str) -> str:
    """The chain's first ``prev_hash``: digest of the store ID's UTF-8 bytes."""
    if type(store_id) is not str or not store_id:
        _fail("digest_invalid")
    _validate_string(store_id)
    return tagged_sha256("miku-audit-genesis/1", store_id.encode("utf-8"))


def audit_event_digest(prev_hash: str, event: object) -> str:
    """``H("miku-audit/1", raw(prev_hash) || MJ1(event))`` for an append-only chain."""
    return tagged_sha256("miku-audit/1", digest_bytes(prev_hash) + canonical_mj1(event))


def permit_secret_hash(secret: bytes, binding: str) -> str:
    """``H("miku-permit-secret/1", secret || raw(binding))``; the secret is never echoed.

    ``secret`` must be exactly ``PERMIT_SECRET_BYTES`` random bytes. Generation and
    storage of secrets belong to a later phase; this only defines the hash.
    """
    if type(secret) is not bytes or len(secret) != PERMIT_SECRET_BYTES:
        _fail("secret_invalid")
    return tagged_sha256("miku-permit-secret/1", secret + digest_bytes(binding))
