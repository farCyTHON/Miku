"""The trusted static tool manifest (M4.2, spec 11.2).

Security-sensitive. ``tool_manifest.json`` is trusted package data: it is
computed during development, reviewed in the same change as any contract
modification, shipped inside the installed package and NEVER regenerated,
patched or overridden at runtime — not from MCP arguments, not from environment
variables, not from clients. A runtime mismatch fails startup; there is no
recovery path because any mismatch means the running code is not the reviewed
contract.
"""

import json
from importlib.resources import files
from typing import Final

from miku.domain import canonical
from miku.integrity.fingerprints import TOOLS

MANIFEST_RESOURCE: Final = "tool_manifest.json"
EXPECTED_KEYS: Final = {"v", "tool_set_fingerprint", "tools"}
MANIFEST_VERSION: Final = "miku-tool-manifest/1"


class ManifestError(ValueError):
    """The trusted manifest is missing, malformed or inconsistent. Closed failure."""

    def __init__(self) -> None:
        super().__init__("tool_manifest_invalid")


def load_manifest() -> dict[str, object]:
    """Read and strictly validate the packaged manifest, or fail closed.

    Validation covers exact key sets, digest shapes and internal consistency
    (the per-tool entries exactly cover the catalog); it does not trust the
    values — callers compare them against freshly computed fingerprints.
    """
    try:
        raw = files("miku.integrity").joinpath(MANIFEST_RESOURCE).read_bytes()
    except (FileNotFoundError, OSError, TypeError):
        raise ManifestError() from None
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ManifestError() from None
    if type(document) is not dict or set(document) != EXPECTED_KEYS:
        raise ManifestError()
    if document["v"] != MANIFEST_VERSION:
        raise ManifestError()
    tool_set = document["tool_set_fingerprint"]
    tools = document["tools"]
    if not canonical.is_digest(tool_set):
        raise ManifestError()
    if type(tools) is not dict or set(tools) != set(TOOLS):
        raise ManifestError()
    if not all(type(key) is str and canonical.is_digest(value) for key, value in tools.items()):
        raise ManifestError()
    return document


def verify_manifest(manifest: dict[str, object], per_tool: dict[str, str], tool_set: str) -> bool:
    """True only when freshly computed fingerprints exactly equal the manifest.

    Pure total comparison against an already loaded manifest: the per-tool map
    and the set fingerprint must all match. Loading and comparison are separate
    so callers distinguish package corruption (load failure) from contract drift.
    """
    expected_tools = manifest["tools"]
    if type(expected_tools) is not dict:
        return False
    if set(expected_tools) != set(per_tool):
        return False
    return manifest["tool_set_fingerprint"] == tool_set and all(
        expected_tools.get(name) == fingerprint for name, fingerprint in per_tool.items()
    )
