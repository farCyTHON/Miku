"""Deterministic tool-contract fingerprints (M4.2, spec section 11).

Security-sensitive. The fingerprint covers everything a client could rely on:
the server's own advertised MCP ``Tool`` definitions (never client-supplied ones)
plus the enforced internal contract derived from the actual implementation —
``_TOOL_ARGUMENTS``, the Pydantic argument models, the executor's resource
derivation, the Cedar action set, the D-1 approval rule and the content-size
constant. Any drift changes the fingerprint, startup refuses, and the trusted
manifest may only be updated in an explicitly reviewed change.

Foreign JSON embedding (ADR-041): the advertised dump and the Pydantic JSON
schemas contain keys outside the MJ1 key grammar (``inputSchema``,
``additionalProperties``, ``_meta``). MJ1's closed grammar is frozen by M4.0
golden vectors and cannot be relaxed. Foreign documents are therefore embedded
after a recursive, injective key encoding that keeps the structure inspectable
while guaranteeing no two distinct foreign keys ever collide:

- every encoded key is prefixed with ``k`` so it always starts with a letter;
- ``[a-z0-9]`` pass through unchanged;
- ``_`` doubles to ``__``;
- ``[A-Z]`` becomes ``_`` plus the lowercase letter;
- any other character is rejected outright (fail closed): MCP tool fields and
  JSON-schema keys are alphanumeric identifiers in practice, and an unusual key
  is exactly the kind of drift that must force explicit review;
- encoded keys longer than the MJ1 limit are rejected.

The encoding is uniquely decodable: ``_`` never appears except introducing a
token, ``__`` and ``_[a-z]`` are unambiguous, so distinct foreign keys map to
distinct MJ1 keys. ``decode_foreign_key`` exists solely for property tests.
"""

import re
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from typing import Final, Literal, cast

from mcp.types import Tool

from miku.domain import canonical
from miku.domain.models import (
    DirectoryResource,
    FileResource,
    WorkspaceResource,
    resource_for,
)
from miku.domain.permits import MAX_WRITE_CONTENT_BYTES
from miku.gateway.server import _TOOL_ARGUMENTS, SERVER_NAME, SERVER_VERSION
from miku.policy.cedar import SUPPORTED_ACTIONS

ENCODED_KEY = re.compile(r"^k[a-z0-9_]{0,62}$", re.ASCII)
_MJ1_KEY_MAX: Final = 64

TOOLS: Final = frozenset({"list_files", "read_file", "write_file"})
"""Exactly the protected tool catalog; missing, extra or duplicate tools fail closed."""

IMPLEMENTATION_ID: Final = "miku-filesystem"
IMPLEMENTATION_VERSION: Final = 1
"""Manually reviewed implementation identity (spec 11.5). Bump only with a
reviewed security-relevant behavior change, in the same change as the tripwire
baseline and the regenerated manifest."""

APPROVAL_REQUIRED: Final = {"list_files": False, "read_file": False, "write_file": True}
"""The D-1 approval rule. This module is its first authoritative representation
in code; no second copy may appear elsewhere."""


def encode_foreign_key(key: str) -> str:
    """Encode one foreign JSON object key into the MJ1 key grammar, injectively."""
    if type(key) is not str or not key:
        raise canonical.CanonicalError("mj1_invalid_key")
    out = ["k"]
    for char in key:
        if "a" <= char <= "z" or "0" <= char <= "9":
            out.append(char)
        elif char == "_":
            out.append("__")
        elif "A" <= char <= "Z":
            out.append("_" + char.lower())
        else:
            # Fail closed rather than inventing an encoding for unusual keys;
            # drift of this kind is exactly what review must see (ADR-041).
            raise canonical.CanonicalError("mj1_invalid_key")
    encoded = "".join(out)
    if len(encoded) > _MJ1_KEY_MAX:
        raise canonical.CanonicalError("mj1_invalid_key")
    return encoded


def decode_foreign_key(encoded: str) -> str:
    """Inverse of ``encode_foreign_key``; used by injectivity property tests only."""
    if ENCODED_KEY.fullmatch(encoded) is None:
        raise canonical.CanonicalError("mj1_invalid_key")
    body = encoded[1:]
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char != "_":
            out.append(char)
            index += 1
        elif index + 1 < len(body) and body[index + 1] == "_":
            out.append("_")
            index += 2
        elif index + 1 < len(body) and "a" <= body[index + 1] <= "z":
            out.append(body[index + 1].upper())
            index += 2
        else:
            raise canonical.CanonicalError("mj1_invalid_key")
    return "".join(out)


def _validate_foreign_scalar(value: object, depth: int) -> None:
    """Strict JSON validation without MJ1's key grammar: exact types, no floats."""
    if depth > canonical.MAX_DEPTH:
        raise canonical.CanonicalError("mj1_too_deep")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if not 0 <= value <= canonical.MAX_SAFE_INTEGER:
            raise canonical.CanonicalError("mj1_integer_out_of_range")
        return
    if type(value) is str:
        canonical._validate_string(value)
        return
    raise canonical.CanonicalError("mj1_unsupported_type")


def embed_foreign(value: object, *, depth: int = 0) -> object:
    """Recursively copy a foreign JSON document with encoded keys, or fail closed.

    The result contains only MJ1-legal values (with ``null`` permitted) so the
    contract document serializes through the one canonical implementation.
    """
    if depth > canonical.MAX_DEPTH:
        raise canonical.CanonicalError("mj1_too_deep")
    if type(value) is dict:
        embedded: dict[str, object] = {}
        for key, item in cast(dict[object, object], value).items():
            encoded = encode_foreign_key(cast(str, key))
            if encoded in embedded:
                # Cannot happen for an injective encoding; fail closed anyway.
                raise canonical.CanonicalError("mj1_duplicate_key")
            embedded[encoded] = embed_foreign(item, depth=depth + 1)
        return embedded
    if type(value) in (list, tuple):
        return [embed_foreign(item, depth=depth + 1) for item in cast(list[object], value)]
    _validate_foreign_scalar(value, depth)
    return value


def _resource_kinds(tool: str) -> list[str]:
    """Derive the resource kinds a tool can authorize against from ``resource_for``.

    This interrogates the executor's actual resource derivation with probe inputs
    instead of copying a table: root listing (empty parts) and nested paths are
    the shapes ``ToolExecutor`` builds. Kinds are the domain literals, sorted.
    """
    workspace_id = "miku-probe"
    tool_name = cast(Literal["list_files", "read_file", "write_file"], tool)
    kinds: set[str] = set()
    if tool == "list_files":
        candidates: tuple[object, ...] = (
            resource_for(tool_name, workspace_id, ()),
            resource_for(tool_name, workspace_id, ("probe",)),
        )
    else:
        candidates = (resource_for(tool_name, workspace_id, ("probe",)),)
    for candidate in candidates:
        if isinstance(candidate, WorkspaceResource):
            kinds.add("workspace")
        elif isinstance(candidate, DirectoryResource):
            kinds.add("directory")
        elif isinstance(candidate, FileResource):
            kinds.add("file")
        else:
            raise canonical.CanonicalError("mj1_unsupported_type")
    return sorted(kinds)


def _argument_model_schema(tool: str) -> object:
    """The enforced argument model's JSON schema, derived from the call union."""
    from miku.domain.models import ListFilesCall, ReadFileCall, WriteFileCall

    for call_model in (ListFilesCall, ReadFileCall, WriteFileCall):
        if call_model.model_fields["tool"].default == tool:
            annotation = call_model.model_fields["arguments"].annotation
            if annotation is None or not hasattr(annotation, "model_json_schema"):
                raise canonical.CanonicalError("mj1_unsupported_type")
            return annotation.model_json_schema()
    raise canonical.CanonicalError("mj1_unsupported_type")


def advertised_dump(tool: Tool) -> object:
    """Serialize one server-side Tool exactly as the contract covers it.

    All nine SDK fields are present with explicit nulls; aliases match the wire
    representation before key encoding. Never call this on client-supplied data.
    """
    if type(tool) is not Tool:
        raise canonical.CanonicalError("mj1_unsupported_type")
    dump = tool.model_dump(mode="json", by_alias=True, exclude_none=False)
    return embed_foreign(dump)


def sdk_version() -> str:
    """The installed MCP SDK version; drift changes every fingerprint."""
    try:
        value = package_version("mcp")
    except PackageNotFoundError:
        raise canonical.CanonicalError("mj1_malformed") from None
    if type(value) is not str or not value:
        raise canonical.CanonicalError("mj1_malformed")
    return value


def build_contract(tool: str, advertised: object) -> dict[str, object]:
    """One ``miku-tool/1`` contract document from trusted internal descriptors.

    ``advertised`` must be the key-encoded dump of the server's own Tool object.
    Every enforced value is derived from the implementation, never restated.
    """
    if tool not in TOOLS or tool not in _TOOL_ARGUMENTS:
        raise canonical.CanonicalError("mj1_unsupported_type")
    if tool not in SUPPORTED_ACTIONS:
        # The Cedar action is the tool spelling by construction; if the adapter's
        # supported set ever disagrees, the contract cannot be trusted.
        raise canonical.CanonicalError("mj1_unsupported_type")
    required, allowed = _TOOL_ARGUMENTS[tool]
    return {
        "v": "miku-tool/1",
        "server": {"name": SERVER_NAME, "version": SERVER_VERSION},
        "sdk": {"package": "mcp", "version": sdk_version()},
        "advertised": advertised,
        "enforced": {
            "required_arguments": sorted(required),
            "allowed_arguments": sorted(allowed),
            "argument_model_schema": embed_foreign(_argument_model_schema(tool)),
            "cedar_action": tool,
            "resource_kinds": _resource_kinds(tool),
            "approval_required": APPROVAL_REQUIRED[tool],
            "max_content_bytes": MAX_WRITE_CONTENT_BYTES if tool == "write_file" else None,
        },
        "implementation": {"id": IMPLEMENTATION_ID, "version": IMPLEMENTATION_VERSION},
    }


def fingerprint_contract(contract: dict[str, object]) -> str:
    """``H("miku-tool/1", MJ1(contract))`` through the single hashing module."""
    return canonical.tool_fingerprint(contract)


def fingerprint_tools(tools: list[Tool]) -> dict[str, str]:
    """Fingerprint every advertised tool; exactly the three expected, or fail.

    Missing, unexpected or duplicate tools are contract drift and fail closed.
    Iteration order of the input is irrelevant: output keys are tool names and
    MJ1 sorts object keys.
    """
    if type(tools) is not list:
        raise canonical.CanonicalError("mj1_unsupported_type")
    names = [tool.name for tool in tools if isinstance(tool, Tool)]
    if len(names) != len(tools) or len(names) != len(set(names)):
        raise canonical.CanonicalError("mj1_unsupported_type")
    if set(names) != set(TOOLS):
        raise canonical.CanonicalError("mj1_unsupported_type")
    result: dict[str, str] = {}
    for tool in tools:
        contract = build_contract(tool.name, advertised_dump(tool))
        result[tool.name] = fingerprint_contract(contract)
    return result


def fingerprint_tool_set(per_tool: dict[str, str]) -> str:
    """``H("miku-tool-set/1", MJ1(sorted per-tool map))`` for the whole catalog."""
    if set(per_tool) != set(TOOLS):
        raise canonical.CanonicalError("digest_invalid")
    return canonical.tool_set_fingerprint(per_tool)
