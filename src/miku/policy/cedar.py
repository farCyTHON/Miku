"""Cedar-backed ``PolicyEngine`` adapter (Milestone 3, ADR-021; hardened in 3.1).

This module is the only place that imports ``cedarpy``. It is NOT selected by any
production composition: ``miku.app`` and ``miku.server_cli`` still use
``DenyAllPolicyEngine``. A Cedar Allow is necessary but not sufficient for future
production execution (durable audit, tool fingerprints, and write permits remain).

``cedarpy`` is a community-maintained binding (k9securityio/cedar-py), not an
official Cedar project binding. It is pinned in ``pyproject.toml``/``uv.lock``.
"""

import hashlib
import json
from collections.abc import Collection
from dataclasses import dataclass
from importlib import metadata
from importlib.resources import files
from pathlib import Path
from typing import Any, Final, Literal
from uuid import UUID

import cedarpy
from pydantic import TypeAdapter

from miku.domain.models import (
    AuthorizationDecision,
    DirectoryResource,
    FileResource,
    Identifier,
    RequestContext,
    Resource,
    Revision,
    ToolRequest,
    WorkspaceResource,
    resource_for,
)
from miku.workspace.paths import PATH_KEY_CHARACTERS, path_key, validate_path

BINDING_VERSION: Final = "miku-cedar-binding/2"
"""Version of the Python-side entity/action/context mapping; part of the revision.

``/2`` (Milestone 3.1): File/Directory entity IDs use the case-insensitive
``path_key`` and both entity types gain a ``pathKey`` attribute.
"""

CEDARPY_VERSION: Final = "4.12.2"
"""The only ``cedarpy`` release this adapter has been verified against.

Must equal the ``pyproject.toml``/``uv.lock`` pin. An engine refuses to load
(``engine_unverified``) under any other installed version, so a dependency bump
cannot silently keep old revisions valid: whoever bumps cedarpy must re-verify
the adapter and update this constant and ``CEDAR_ENGINE_VERSION`` together.
"""

CEDAR_ENGINE_VERSION: Final = "4.12.0"
"""The Cedar core (Rust ``cedar-policy`` crate) version bundled by ``CEDARPY_VERSION``.

cedarpy exposes no runtime API for it. Sources, checked 2026-12-03: the
CycloneDX SBOM shipped in the cedarpy 4.12.2 wheel
(``cedarpy-4.12.2.dist-info/sboms/cedarpy.cyclonedx.json``) lists
``cedar-policy``, ``cedar-policy-core`` and ``cedar-policy-formatter`` at 4.12.0,
and cedarpy's README release table maps cedarpy v4.12.2 to Cedar v4.12.0. The
engine re-reads that SBOM at load time and refuses to load if it disagrees.
"""

_SBOM_PATH: Final = "sboms/cedarpy.cyclonedx.json"

MAX_BUNDLE_TEXT_BYTES: Final = 256 * 1024

TEXT_CANONICALIZATION: Final = "miku-text-lf/1"
"""Version of the bundle text canonicalization rule; part of the revision.

``/1`` (Milestone 3.3): CRLF and then any remaining bare CR become LF. Nothing
else changes. See ``canonical_bundle_text``.
"""

_RESOURCE: Final = TypeAdapter(Resource)
_REVISION: Final = TypeAdapter(Revision)
_IDENTIFIER: Final = TypeAdapter(Identifier)

SUPPORTED_ACTIONS: Final = frozenset({"list_files", "read_file", "write_file"})
"""The only Cedar actions a schema may declare (Milestone 3.2, ADR-027).

Each is an independent ``Action`` entity with no parents: no action group, no
inheritance between them, and no other action in the schema.
"""

_WORKSPACE_TYPES: Final = frozenset({"Workspace", "Directory", "File"})

# Policies the adapter's own mapping relies on. They are validated (never
# evaluated) against a candidate schema, so a schema that does not declare every
# action/resource pairing the adapter produces, with every resource attribute and
# every context attribute present, required and String-typed, is rejected at load
# time. The strict validator reports optional attributes read without ``has``,
# wrong types, missing attributes, and resource types an action does not accept.
_ALL_CONTEXT: Final = (
    'context.gatewayId == "" && context.sessionId == "" && context.workspaceId == ""'
)
_PATH_ATTRS: Final = 'resource.workspaceId == "" && resource.path == "" && resource.pathKey == ""'
_BINDING_PROBE: Final = "\n".join(
    f'permit (principal is Agent, action == Action::"{action}", resource is {kind})'
    f" when {{ {_ALL_CONTEXT}{' && ' + _PATH_ATTRS if kind != 'Workspace' else ''} }};"
    for action, kind in (
        ("list_files", "Workspace"),
        ("list_files", "Directory"),
        ("read_file", "File"),
        ("write_file", "File"),
    )
)

# Load-time evaluation probe: every resource shape the adapter builds (root
# listing, nested directory listing, root-level and nested files) is run through
# the real request/entity construction and ``is_authorized`` against the
# candidate schema. Cedar validates the request (context shape) and the entities
# (attributes, types, and every parent edge) against the schema, so a narrowed
# context, an extra required attribute, or a hierarchy the adapter cannot satisfy
# fails here, before the engine exists, instead of denying every call later.
# The policy also checks the adapter's own hierarchy: each resource must be
# ``in`` the expected ancestor.
_PROBE_CONTEXT: Final = RequestContext(
    gateway_id="miku-probe-gateway",
    agent_id="miku-probe-agent",
    session_id="miku-probe-session",
    workspace_id="miku-probe-workspace",
)
_PROBE_REQUEST_ID: Final = UUID("00000000-0000-4000-8000-000000000000")
_PROBE_WORKSPACE: Final = 'Workspace::"miku-probe-workspace"'
_PROBE_DIRECTORY: Final = 'Directory::"miku-probe-workspace/probe/dir"'
_PROBE_CASES: Final = (
    ("list_files", ".", _PROBE_WORKSPACE),
    ("list_files", "Probe/Dir", _PROBE_WORKSPACE),
    ("list_files", "Probe/Dir", _PROBE_DIRECTORY),
    ("read_file", "Probe.txt", _PROBE_WORKSPACE),
    ("read_file", "Probe/Dir/File.txt", _PROBE_DIRECTORY),
    ("write_file", "Probe.txt", _PROBE_WORKSPACE),
    ("write_file", "Probe/Dir/File.txt", _PROBE_WORKSPACE),
    ("write_file", "Probe/Dir/File.txt", _PROBE_DIRECTORY),
)


def _probe_policy(tool: str, ancestor: str) -> str:
    return (
        f'permit (principal == Agent::"{_PROBE_CONTEXT.agent_id}",'
        f' action == Action::"{tool}", resource in {ancestor})'
        f' when {{ context.gatewayId == "{_PROBE_CONTEXT.gateway_id}"'
        f' && context.sessionId == "{_PROBE_CONTEXT.session_id}"'
        f' && context.workspaceId == "{_PROBE_CONTEXT.workspace_id}" }};'
    )


LoadFailure = Literal[
    "bundle_unreadable",
    "engine_unverified",
    "schema_invalid",
    "schema_action_hierarchy",
    "schema_binding_mismatch",
    "policy_invalid",
    "policy_validation_failed",
    "policy_template_unsupported",
    "policy_not_case_normalized",
    "policy_resource_literal_invalid",
    "policy_workspace_ambiguous",
    "policy_workspace_unknown",
    "workspace_scope_invalid",
]


class PolicyLoadError(Exception):
    """The Cedar bundle cannot become active. Carries a closed code, never Cedar text."""

    def __init__(self, code: LoadFailure) -> None:
        self.code = code
        super().__init__(code)


def canonical_bundle_text(text: str) -> str:
    """Return ``text`` with line endings canonicalized to LF (``TEXT_CANONICALIZATION``).

    Security-sensitive (M3.3). The same schema or policy must have one revision
    whether a checkout stores it with LF or CRLF. CRLF becomes LF, then any
    remaining bare CR becomes LF. Every other character, including spaces,
    tabs, comments, a byte-order mark, and other Unicode line separators, is
    preserved, so any other edit still changes the revision. The engine parses
    exactly this canonical text, so the revision always describes what is
    enforced. A CR or LF inside a Cedar string literal is affected too; such a
    literal can never equal a Miku identifier, path key, or context value,
    because none of those can contain CR or LF.
    """
    if not isinstance(text, str):
        raise TypeError("bundle text must be str")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _decode_bundle_bytes(data: bytes) -> str:
    """Strict UTF-8 decode followed by line-ending canonicalization."""
    return canonical_bundle_text(data.decode("utf-8", errors="strict"))


def default_schema_text() -> str:
    """Return the packaged Miku Cedar schema text, strictly decoded and canonical."""
    data = files("miku.policy").joinpath("miku.cedarschema").read_bytes()
    return _decode_bundle_bytes(data)


def compute_policy_revision(
    schema_text: str,
    policies_text: str,
    binding_version: str = BINDING_VERSION,
    *,
    cedarpy_version: str = CEDARPY_VERSION,
    cedar_engine_version: str = CEDAR_ENGINE_VERSION,
) -> str:
    """Return ``sha256:<hex>`` over a canonical encoding of the bundle and engine.

    The schema and policy text are first canonicalized with
    ``canonical_bundle_text`` (CRLF and bare CR become LF; nothing else
    changes). The encoding is canonical JSON (sorted keys, no whitespace, ASCII
    escapes) of the canonical schema text, canonical policy text, binding
    version, text canonicalization version, cedarpy version and Cedar core
    engine version. A change to any of them other than a line-ending
    representation (including spaces, tabs or comments) changes the revision,
    and no concatenation ambiguity exists between fields.
    """
    payload = json.dumps(
        {
            "binding": binding_version,
            "cedar_engine": cedar_engine_version,
            "cedarpy": cedarpy_version,
            "policies": canonical_bundle_text(policies_text),
            "schema": canonical_bundle_text(schema_text),
            "text": TEXT_CANONICALIZATION,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def installed_engine_versions() -> tuple[str, str]:
    """Return ``(cedarpy_version, cedar_engine_version)`` of the installed binding.

    Security-sensitive: these values go into every policy revision. Both are read
    from the installed distribution (package metadata and the wheel's CycloneDX
    SBOM) and must equal the verified ``CEDARPY_VERSION``/``CEDAR_ENGINE_VERSION``.
    Any mismatch, missing metadata, or unreadable SBOM raises
    ``PolicyLoadError("engine_unverified")``.
    """
    try:
        distribution = metadata.distribution("cedarpy")
        installed = distribution.version
        sbom_text = distribution.read_text(_SBOM_PATH)
        if sbom_text is None:
            raise PolicyLoadError("engine_unverified")
        sbom = json.loads(sbom_text)
        engines = {
            component.get("version")
            for component in sbom["components"]
            if isinstance(component, dict) and component.get("name") == "cedar-policy"
        }
    except PolicyLoadError:
        raise
    except Exception:
        raise PolicyLoadError("engine_unverified") from None
    if installed != CEDARPY_VERSION or engines != {CEDAR_ENGINE_VERSION}:
        raise PolicyLoadError("engine_unverified")
    return installed, CEDAR_ENGINE_VERSION


def _is_path_key_attribute(node: object) -> bool:
    return (
        isinstance(node, dict)
        and set(node) == {"."}
        and isinstance(node["."], dict)
        and node["."].get("attr") == "pathKey"
    )


def _normalized_literal(value: object) -> bool:
    return isinstance(value, str) and set(value) <= PATH_KEY_CHARACTERS


def _case_normalized(node: object) -> bool:
    """Check a Cedar JSON policy tree for case-sensitive path matching.

    Security-sensitive (M3-01). Rejects any read of the case-exact ``path``
    attribute; any ``File``/``Directory`` literal whose path part is not already a
    ``path_key``; any ``pathKey`` comparison or ``like`` pattern with a literal
    that is not lowercase key text; and any other use of ``pathKey``. Such a rule
    could never match a key, so a ``forbid`` written that way would silently miss
    case variants. Unknown shapes are walked generically and pass only if
    nothing below them is rejected.
    """
    if isinstance(node, list):
        return all(_case_normalized(item) for item in node)
    if not isinstance(node, dict):
        return True
    if set(node) == {"type", "id"} and node.get("type") in ("File", "Directory"):
        entity_id = node.get("id")
        if not isinstance(entity_id, str):
            return False
        return _normalized_literal(entity_id.partition("/")[2])
    if (
        set(node) == {"."}
        and isinstance(node["."], dict)
        and node["."].get("attr") in ("path", "pathKey")
    ):
        return False
    if set(node) == {"like"} and isinstance(node["like"], dict):
        body = node["like"]
        if _is_path_key_attribute(body.get("left")):
            pattern = body.get("pattern")
            if not isinstance(pattern, list):
                return False
            for element in pattern:
                if element == "Wildcard":
                    continue
                if not (isinstance(element, dict) and set(element) == {"Literal"}):
                    return False
                if not _normalized_literal(element["Literal"]):
                    return False
            return _case_normalized(body["left"]["."].get("left"))
    for operator in ("==", "!="):
        if set(node) == {operator} and isinstance(node[operator], dict):
            body = node[operator]
            left, right = body.get("left"), body.get("right")
            if _is_path_key_attribute(left) or _is_path_key_attribute(right):
                sides = (left, right)
                for side in sides:
                    if _is_path_key_attribute(side):
                        if not _case_normalized(side["."].get("left")):
                            return False
                    elif not (
                        isinstance(side, dict)
                        and set(side) == {"Value"}
                        and _normalized_literal(side["Value"])
                    ):
                        return False
                return True
    return all(_case_normalized(value) for value in node.values())


def _policy_tree(policies_text: str) -> object:
    """Return Cedar's JSON policy form of ``policies_text``, or None on any failure."""
    try:
        return json.loads(cedarpy.policies_to_json_str(policies_text))
    except Exception:
        return None


def policies_are_case_normalized(policies_text: str) -> bool:
    """Return True only if no policy can match File/Directory paths case-sensitively.

    Parses the policies into Cedar's JSON policy format with cedarpy and checks
    the tree with ``_case_normalized``. Any conversion failure returns False.
    """
    tree = _policy_tree(policies_text)
    return tree is not None and _case_normalized(tree)


def schema_action_hierarchy_is_flat(schema: cedarpy.Schema) -> bool:
    """Return True only if every schema action is an independent Miku action.

    Security-sensitive (N-01, ADR-027). Cedar derives ``Action`` entities, with
    their transitive ``memberOf`` ancestors, from the parsed schema and adds them
    to every entity set built against it; this is what ``action in`` evaluates.
    This check renders that derived set (``Entities.from_json_str("[]",
    schema=...)``, which cedarpy documents as rendering back to Cedar JSON) and
    requires every rendered entity to be one of ``list_files``, ``read_file`` and
    ``write_file``, of type ``Action``, with an empty ``parents`` list. Any action
    group, any inheritance (direct, transitive, or through another namespace),
    any extra action, a missing ``parents`` field, or any rendering failure
    returns False. (A *missing* supported action is left to the binding probes,
    which report ``schema_binding_mismatch``.)
    It inspects Cedar's own parsed form, not the schema source text, so every
    schema syntax that can express ``memberOf`` is covered.
    """
    try:
        rendered = json.loads(str(cedarpy.Entities.from_json_str("[]", schema=schema)))
    except Exception:
        return False
    if not isinstance(rendered, list):
        return False
    seen: set[str] = set()
    for entity in rendered:
        if not isinstance(entity, dict):
            return False
        uid = entity.get("uid")
        if not (
            isinstance(uid, dict)
            and set(uid) == {"type", "id"}
            and uid["type"] == "Action"
            and isinstance(uid["id"], str)
        ):
            return False
        if uid["id"] not in SUPPORTED_ACTIONS or uid["id"] in seen:
            return False
        if entity.get("parents") != []:
            return False
        seen.add(uid["id"])
    return True


def policies_have_templates(policies_text: str) -> bool:
    """Return True if the policies contain any template or template link (N-03).

    Miku has no template-linking API, so a template (a policy with ``?principal``
    or ``?resource`` slots) can never be linked and would enforce nothing. An
    unparseable policy set also returns True, so callers fail closed.
    """
    tree = _policy_tree(policies_text)
    if not isinstance(tree, dict):
        return True
    return tree.get("templates") != {} or tree.get("templateLinks") not in ([], None)


def _is_identifier(value: object) -> bool:
    try:
        _IDENTIFIER.validate_python(value)
    except Exception:
        return False
    return True


def _canonical_path_literal(key: str) -> bool:
    """True if ``key`` is exactly the ``path_key`` of a path Miku can admit."""
    try:
        return path_key(validate_path(key, allow_root=False)) == key
    except Exception:
        return False


def _is_workspace_id_attribute(node: object) -> bool:
    return (
        isinstance(node, dict)
        and set(node) == {"."}
        and isinstance(node["."], dict)
        and node["."].get("attr") == "workspaceId"
    )


def _collect_workspace_literals(node: object, found: list[str]) -> bool:
    """Collect every workspace ID a policy tree names; False if one is malformed.

    Workspace IDs appear as ``Workspace::"<id>"``, as the ``<id>`` prefix of
    ``Directory``/``File`` literals (``"<id>/<pathKey>"``), and as string
    literals compared with ``==``/``!=`` to a ``workspaceId`` attribute. Each
    must be a valid ``Identifier``; a ``Directory``/``File`` literal must also
    carry a canonical, non-empty ``pathKey`` (exactly what the adapter builds).
    Such literals can otherwise never match a real resource.
    """
    if isinstance(node, list):
        return all(_collect_workspace_literals(item, found) for item in node)
    if not isinstance(node, dict):
        return True
    if set(node) == {"type", "id"} and node.get("type") in _WORKSPACE_TYPES:
        entity_id = node.get("id")
        if not isinstance(entity_id, str):
            return False
        if node["type"] == "Workspace":
            workspace, key = entity_id, None
        else:
            workspace, separator, key = entity_id.partition("/")
            if separator != "/" or not _canonical_path_literal(key):
                return False
        if not _is_identifier(workspace):
            return False
        found.append(workspace)
        return True
    for operator in ("==", "!="):
        if set(node) == {operator} and isinstance(node[operator], dict):
            body = node[operator]
            left, right = body.get("left"), body.get("right")
            for attribute, other in ((left, right), (right, left)):
                if (
                    _is_workspace_id_attribute(attribute)
                    and isinstance(other, dict)
                    and set(other) == {"Value"}
                    and isinstance(other["Value"], str)
                ):
                    if not _is_identifier(other["Value"]):
                        return False
                    found.append(other["Value"])
    return all(_collect_workspace_literals(value, found) for value in node.values())


def resource_literal_failure(
    policies_text: str, workspace_ids: frozenset[str] | None = None
) -> LoadFailure | None:
    """Check workspace and resource literals in the policies (N-02, ADR-029).

    Security-sensitive. Returns a load-failure code, or None if the literals are
    acceptable:

    - ``policy_resource_literal_invalid``: a workspace ID that is not a valid
      ``Identifier``, or a ``Directory``/``File`` literal that is not
      ``<Identifier>/<canonical pathKey>``.
    - ``policy_workspace_ambiguous``: two workspace IDs that differ only in ASCII
      case. Identifiers are case-exact, so one of them is almost certainly a
      typo whose rules silently never match.
    - ``policy_workspace_unknown``: ``workspace_ids`` was given and a literal
      names a workspace outside it.

    Multi-workspace bundles are accepted. Without ``workspace_ids`` the engine
    does not know which workspaces are real, so a consistently misspelled
    workspace cannot be detected (documented limitation).
    """
    tree = _policy_tree(policies_text)
    if tree is None:
        return "policy_resource_literal_invalid"
    found: list[str] = []
    if not _collect_workspace_literals(tree, found):
        return "policy_resource_literal_invalid"
    by_folded: dict[str, set[str]] = {}
    for workspace in found:
        by_folded.setdefault(workspace.lower(), set()).add(workspace)
    if any(len(spellings) > 1 for spellings in by_folded.values()):
        return "policy_workspace_ambiguous"
    if workspace_ids is not None and not set(found) <= workspace_ids:
        return "policy_workspace_unknown"
    return None


def _read_bounded_text(path: Path) -> str:
    try:
        with path.open("rb") as source:
            data = source.read(MAX_BUNDLE_TEXT_BYTES + 1)
        if len(data) > MAX_BUNDLE_TEXT_BYTES:
            raise PolicyLoadError("bundle_unreadable")
        return _decode_bundle_bytes(data)
    except PolicyLoadError:
        raise
    except (OSError, UnicodeError, ValueError):
        raise PolicyLoadError("bundle_unreadable") from None


@dataclass(frozen=True, slots=True)
class CedarPolicyBundle:
    """Immutable schema and policy text. Construction does not validate it.

    String fields are stored in canonical form (``canonical_bundle_text``), so a
    bundle built in memory and one loaded from LF or CRLF files are equal and
    have the same revision. Only ``CedarPolicyEngine`` validates a bundle; an
    unvalidated bundle grants nothing on its own.
    """

    schema_text: str
    policies_text: str

    def __post_init__(self) -> None:
        # Non-string fields are left for CedarPolicyEngine to reject.
        for name in ("schema_text", "policies_text"):
            value = getattr(self, name)
            if isinstance(value, str):
                object.__setattr__(self, name, canonical_bundle_text(value))

    @classmethod
    def from_files(
        cls, policies_path: Path, schema_path: Path | None = None
    ) -> "CedarPolicyBundle":
        """Read UTF-8 policy text (and optionally a schema) from controlled files.

        Without ``schema_path`` the packaged Miku schema is used. Any read,
        size, or decoding failure raises ``PolicyLoadError``.
        """
        policies = _read_bounded_text(policies_path)
        if schema_path is None:
            try:
                schema = default_schema_text()
            except (OSError, UnicodeError, ValueError, TypeError):
                raise PolicyLoadError("bundle_unreadable") from None
        else:
            schema = _read_bounded_text(schema_path)
        return cls(schema_text=schema, policies_text=policies)

    @property
    def revision(self) -> str:
        """The deterministic revision for this bundle under the verified engine.

        Uses the verified ``CEDARPY_VERSION``/``CEDAR_ENGINE_VERSION``. An engine
        only exists when the installed binding matches them, so an engine built
        from this bundle has exactly this revision.
        """
        return compute_policy_revision(self.schema_text, self.policies_text)


def _entity(
    kind: str, entity_id: str, attrs: dict[str, str], parent: dict[str, str] | None
) -> dict[str, Any]:
    return {
        "uid": {"type": kind, "id": entity_id},
        "attrs": attrs,
        "parents": [] if parent is None else [parent],
    }


def _uid(kind: str, entity_id: str) -> dict[str, str]:
    return {"type": kind, "id": entity_id}


def _path_entity_id(workspace_id: str, parts: tuple[str, ...]) -> str:
    # Identifiers cannot contain "/", and path components cannot be empty or
    # contain "/", so "<workspace>/<key>" is unambiguous across workspaces. The
    # path part is the case-insensitive key, so names Windows treats as the same
    # are the same Cedar entity (and the same `in` hierarchy node).
    return workspace_id + "/" + path_key(parts)


_FROZEN_STATE: Final = frozenset({"_schema", "_policies", "_revision"})


class CedarPolicyEngine:
    """Evaluate Miku requests with Cedar; deny on anything but a clean Allow.

    The schema, policies, and adapter binding are parsed and validated in the
    constructor, which raises ``PolicyLoadError`` on any failure, so an engine
    instance only exists for a validated bundle. The revision is fixed for the
    lifetime of the instance; there is no reload. The validated state
    (``_schema``, ``_policies``, ``_revision``) is set once and refuses ordinary
    reassignment or deletion (N-04, ADR-030). That stops accidental mutation; it
    is not a boundary against deliberate in-process code, so permit validation
    must not trust this attribute alone.
    """

    def __setattr__(self, name: str, value: object) -> None:
        if name in _FROZEN_STATE and name in self.__dict__:
            raise AttributeError(f"{name} is fixed once the engine is validated")
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        if name in _FROZEN_STATE:
            raise AttributeError(f"{name} is fixed once the engine is validated")
        object.__delattr__(self, name)

    def __init__(
        self,
        bundle: CedarPolicyBundle,
        *,
        workspace_ids: Collection[str] | None = None,
    ) -> None:
        """Validate ``bundle`` completely or raise ``PolicyLoadError``.

        ``workspace_ids``, when given, is the set of workspaces the deployment
        actually serves; every workspace a policy literal names must be in it
        (``policy_workspace_unknown``). It only narrows which bundles load and
        never changes a decision, so it is not part of the revision.
        """
        if not isinstance(bundle, CedarPolicyBundle) or not (
            isinstance(bundle.schema_text, str) and isinstance(bundle.policies_text, str)
        ):
            raise PolicyLoadError("bundle_unreadable")
        # Parse, validate and hash one canonical text (idempotent for bundles).
        schema_text = canonical_bundle_text(bundle.schema_text)
        policies_text = canonical_bundle_text(bundle.policies_text)
        scope: frozenset[str] | None = None
        if workspace_ids is not None:
            if isinstance(workspace_ids, str) or not all(
                _is_identifier(workspace) for workspace in workspace_ids
            ):
                raise PolicyLoadError("workspace_scope_invalid")
            scope = frozenset(workspace_ids)
            if not scope:
                raise PolicyLoadError("workspace_scope_invalid")
        cedarpy_version, engine_version = installed_engine_versions()
        try:
            schema = cedarpy.Schema.from_str(schema_text)
        except Exception:
            raise PolicyLoadError("schema_invalid") from None
        # Before any probe: the probes use `action == ...` and cannot see an
        # action hierarchy, which would silently widen `action in ...` permits.
        if not schema_action_hierarchy_is_flat(schema):
            raise PolicyLoadError("schema_action_hierarchy")
        try:
            binding = cedarpy.validate_policies(_BINDING_PROBE, schema)
            binding_ok = binding.validation_passed is True and not binding.errors
        except Exception:
            binding_ok = False
        if not binding_ok:
            raise PolicyLoadError("schema_binding_mismatch")
        self._schema = schema
        if not (self._probe_evaluation() and self._probe_action_independence()):
            raise PolicyLoadError("schema_binding_mismatch")
        try:
            policies = cedarpy.PolicySet.from_str(policies_text)
        except Exception:
            raise PolicyLoadError("policy_invalid") from None
        try:
            validation = cedarpy.validate_policies(policies_text, schema)
            policies_ok = validation.validation_passed is True and not validation.errors
        except Exception:
            policies_ok = False
        if not policies_ok:
            raise PolicyLoadError("policy_validation_failed")
        if policies_have_templates(policies_text):
            raise PolicyLoadError("policy_template_unsupported")
        if not policies_are_case_normalized(policies_text):
            raise PolicyLoadError("policy_not_case_normalized")
        literal_failure = resource_literal_failure(policies_text, scope)
        if literal_failure is not None:
            raise PolicyLoadError(literal_failure)
        self._policies = policies
        self._revision: str = _REVISION.validate_python(
            compute_policy_revision(
                schema_text,
                policies_text,
                cedarpy_version=cedarpy_version,
                cedar_engine_version=engine_version,
            )
        )

    def _probe_evaluation(self) -> bool:
        """Run every resource shape through the real build and Cedar evaluation.

        Returns True only if each probe yields a genuine, error-free Allow. See
        ``_PROBE_CASES``. Never raises.
        """
        try:
            for tool, path, ancestor in _PROBE_CASES:
                probe_request = ToolRequest.model_validate(
                    {
                        "request_id": _PROBE_REQUEST_ID,
                        "context": _PROBE_CONTEXT,
                        "call": {"tool": tool, "arguments": {"path": path, "content": ""}}
                        if tool == "write_file"
                        else {"tool": tool, "arguments": {"path": path}},
                    }
                )
                parts = validate_path(path, allow_root=tool == "list_files")
                resource = resource_for(probe_request.call.tool, _PROBE_CONTEXT.workspace_id, parts)
                cedar_request, entities = self._build(probe_request, resource)
                result = cedarpy.is_authorized(
                    cedar_request,
                    cedarpy.PolicySet.from_str(_probe_policy(tool, ancestor)),
                    entities,
                    schema=self._schema,
                )
                if not (
                    isinstance(result, cedarpy.AuthzResult)
                    and result.decision is cedarpy.Decision.Allow
                    and result.diagnostics.errors == []
                    and len(result.diagnostics.reasons) == 1
                ):
                    return False
        except Exception:
            return False
        return True

    def _probe_action_independence(self) -> bool:
        """Prove by real evaluation that no Miku action inherits from another.

        Defense in depth behind ``schema_action_hierarchy_is_flat``: for every
        probe shape, ``permit (principal, action in Action::"<other>", resource)``
        must yield a clean Deny for each other supported action. Never raises.
        """
        try:
            for tool, path, _ancestor in _PROBE_CASES:
                probe_request = ToolRequest.model_validate(
                    {
                        "request_id": _PROBE_REQUEST_ID,
                        "context": _PROBE_CONTEXT,
                        "call": {"tool": tool, "arguments": {"path": path, "content": ""}}
                        if tool == "write_file"
                        else {"tool": tool, "arguments": {"path": path}},
                    }
                )
                parts = validate_path(path, allow_root=tool == "list_files")
                resource = resource_for(probe_request.call.tool, _PROBE_CONTEXT.workspace_id, parts)
                cedar_request, entities = self._build(probe_request, resource)
                for other in sorted(SUPPORTED_ACTIONS - {tool}):
                    result = cedarpy.is_authorized(
                        cedar_request,
                        cedarpy.PolicySet.from_str(
                            f'permit (principal, action in Action::"{other}", resource);'
                        ),
                        entities,
                        schema=self._schema,
                    )
                    if not (
                        isinstance(result, cedarpy.AuthzResult)
                        and result.decision is cedarpy.Decision.Deny
                        and result.diagnostics.errors == []
                        and result.diagnostics.reasons == []
                    ):
                        return False
        except Exception:
            return False
        return True

    @property
    def revision(self) -> str:
        """The revision of the validated bundle this engine enforces (set once)."""
        return self._revision

    def evaluate(self, request: ToolRequest, resource: Resource) -> AuthorizationDecision:
        """Return Allow only for a clean Cedar Allow; otherwise a denial.

        Never raises. Malformed input, inconsistent resources, Cedar Deny,
        NoDecision, any diagnostic error (even alongside Allow), unexpected
        result shapes, and exceptions all deny.
        """
        try:
            cedar_request, entities = self._build(request, resource)
            result = cedarpy.is_authorized(
                cedar_request, self._policies, entities, schema=self._schema
            )
            return self._interpret(result)
        except Exception:
            return AuthorizationDecision(effect="deny", reason="policy_error")

    def _build(self, request: object, resource: object) -> tuple[dict[str, Any], Any]:
        """Revalidate inputs and build the Cedar request and entities from them only."""
        valid = ToolRequest.model_validate(request)
        target = _RESOURCE.validate_python(resource)
        context = valid.context
        tool = valid.call.tool
        if target.workspace_id != context.workspace_id:
            raise ValueError("resource workspace does not match the trusted context")
        # The resource must be exactly the one Miku derives from this request's
        # validated path; a mismatched or substituted resource is malformed.
        parts = validate_path(valid.call.arguments.path, allow_root=tool == "list_files")
        if resource_for(tool, context.workspace_id, parts) != target:
            raise ValueError("resource does not match the validated request")

        workspace_uid = _uid("Workspace", context.workspace_id)
        entities: list[dict[str, Any]] = [
            _entity("Agent", context.agent_id, {}, None),
            _entity("Workspace", context.workspace_id, {}, None),
        ]
        parent = workspace_uid
        directory_parts = parts if isinstance(target, DirectoryResource) else parts[:-1]
        for depth in range(1, len(directory_parts) + 1):
            prefix = directory_parts[:depth]
            directory_id = _path_entity_id(context.workspace_id, prefix)
            attrs = {
                "workspaceId": context.workspace_id,
                "path": "/".join(prefix),
                "pathKey": path_key(prefix),
            }
            entities.append(_entity("Directory", directory_id, attrs, parent))
            parent = _uid("Directory", directory_id)
        if isinstance(target, WorkspaceResource):
            resource_uid = workspace_uid
        elif isinstance(target, DirectoryResource):
            resource_uid = parent
        elif isinstance(target, FileResource):
            file_id = _path_entity_id(context.workspace_id, parts)
            attrs = {
                "workspaceId": context.workspace_id,
                "path": target.path,
                "pathKey": path_key(parts),
            }
            entities.append(_entity("File", file_id, attrs, parent))
            resource_uid = _uid("File", file_id)
        else:  # pragma: no cover - the discriminated union is closed
            raise ValueError("unknown resource kind")

        cedar_request: dict[str, Any] = {
            "principal": _uid("Agent", context.agent_id),
            "action": _uid("Action", tool),
            "resource": resource_uid,
            "context": {
                "gatewayId": context.gateway_id,
                "sessionId": context.session_id,
                "workspaceId": context.workspace_id,
            },
        }
        # Validating entities against the schema rejects any hierarchy or
        # attribute shape the schema does not allow.
        handle = cedarpy.Entities.from_json_str(json.dumps(entities), schema=self._schema)
        return cedar_request, handle

    def _interpret(self, result: object) -> AuthorizationDecision:
        """Map a Cedar result to a decision; only an error-free Allow permits."""
        if not isinstance(result, cedarpy.AuthzResult):
            return AuthorizationDecision(effect="deny", reason="policy_error")
        decision = result.decision
        errors = result.diagnostics.errors
        reasons = result.diagnostics.reasons
        if not isinstance(errors, list) or errors or not isinstance(reasons, list):
            return AuthorizationDecision(effect="deny", reason="policy_error")
        if decision is cedarpy.Decision.Allow and reasons:
            return AuthorizationDecision(
                effect="allow", reason="policy_allowed", policy_revision=self._revision
            )
        if decision is cedarpy.Decision.Deny:
            return AuthorizationDecision(
                effect="deny", reason="policy_denied", policy_revision=self._revision
            )
        # NoDecision, an Allow without a determining policy, or an unknown value.
        return AuthorizationDecision(effect="deny", reason="policy_error")
