"""M4.0: canonical intents, resource identity and permit bindings (no storage, no I/O)."""

import ast
import copy
import subprocess
import sys
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from miku.domain import canonical
from miku.domain.models import ToolRequest
from miku.domain.permits import (
    APPROVAL_REQUIRED,
    APPROVAL_TTL_SECONDS,
    MAX_WRITE_CONTENT_BYTES,
    PERMIT_TTL_SECONDS,
    BootState,
    ListFilesIntent,
    PermitBinding,
    PermitDomainError,
    ReadFileIntent,
    ToolFingerprints,
    WriteFileIntent,
    approval_expires_at_ms,
    build_intent,
    encode_write_content,
    parse_intent,
    permit_expires_at_ms,
)

ROOT = Path(__file__).resolve().parents[2]
FINGERPRINTS = {
    "list_files": "sha256:" + "1" * 64,
    "read_file": "sha256:" + "2" * 64,
    "write_file": "sha256:" + "3" * 64,
}
CONTEXT = {
    "gateway_id": "miku-local",
    "agent_id": "demo-agent",
    "session_id": "session-1",
    "workspace_id": "demo-workspace",
}
FROZEN_WRITE_DIGEST = "sha256:28a2e4046659e4ee7b00877153bc54c593b243f31e80834eb35dda013c2b4459"


def boot(**overrides: object) -> BootState:
    fingerprints = dict(FINGERPRINTS)
    fingerprints.update(overrides.pop("fingerprints", {}))  # type: ignore[call-overload]
    values: dict[str, object] = {
        "boot_id": "11111111-1111-4111-8111-111111111111",
        "gateway_id": "miku-local",
        "workspace_id": "demo-workspace",
        "workspace_instance": "sha256:" + "4" * 64,
        "tool_server": "miku-gateway/0.1.0",
        "tool_fingerprints": ToolFingerprints(**fingerprints),
        "tool_set_fingerprint": canonical.tool_set_fingerprint(fingerprints),
        "policy_revision": "sha256:" + "5" * 64,
    }
    values.update(overrides)
    return BootState.model_validate(values)


def request(tool: str, path: str, content: str = "hello\n", **context: str) -> ToolRequest:
    arguments = {"path": path}
    if tool == "write_file":
        arguments["content"] = content
    return ToolRequest.model_validate(
        {
            "request_id": UUID("00000000-0000-4000-8000-000000000001"),
            "context": CONTEXT | context,
            "call": {"tool": tool, "arguments": arguments},
        }
    )


def write_intent(path: str = "Docs/A.md", content: str = "hello\n", **context: str):
    return build_intent(request("write_file", path, content, **context), boot())


# --- Construction ----------------------------------------------------------------------


def test_write_intent_document_matches_the_specification():
    intent = write_intent()
    assert isinstance(intent, WriteFileIntent)
    assert intent.document() == {
        "v": "miku-intent/1",
        "gateway_id": "miku-local",
        "agent_id": "demo-agent",
        "session_id": "session-1",
        "workspace_id": "demo-workspace",
        "workspace_instance": "sha256:" + "4" * 64,
        "tool_server": "miku-gateway/0.1.0",
        "tool": "write_file",
        "action": "write_file",
        "tool_fingerprint": FINGERPRINTS["write_file"],
        "tool_set_fingerprint": canonical.tool_set_fingerprint(FINGERPRINTS),
        "policy_revision": "sha256:" + "5" * 64,
        "resource": {"kind": "file", "path": "Docs/A.md", "path_key": "docs/a.md"},
        "arguments": {
            "path": "Docs/A.md",
            "content_sha256": canonical.content_digest(b"hello\n"),
            "content_bytes": 6,
        },
    }
    assert "hello" not in intent.canonical_bytes().decode()  # raw content never included
    assert intent.requires_approval


def test_frozen_intent_digest_vector():
    assert write_intent().digest == FROZEN_WRITE_DIGEST


def test_intent_digest_covers_exactly_the_canonical_bytes():
    intent = write_intent()
    assert intent.digest == canonical.tagged_sha256("miku-intent/1", intent.canonical_bytes())
    assert intent.digest == build_intent(request("write_file", "Docs/A.md"), boot()).digest


@pytest.mark.parametrize(
    "content",
    ["", "hello", "line\r\nnext", "\u00e9", "e\u0301", "\U0001f600", "\x00tab\t", "\ufeff"],
)
def test_content_digest_and_size_are_of_the_exact_utf8_bytes(content):
    intent = write_intent(content=content)
    exact = content.encode("utf-8", errors="strict")
    assert encode_write_content(content) == exact
    assert intent.arguments.content_sha256 == canonical.content_digest(exact)
    assert intent.arguments.content_bytes == len(exact)


def test_content_is_never_normalized():
    assert write_intent(content="a\r\n").digest != write_intent(content="a\n").digest
    assert write_intent(content="\u00e9").digest != write_intent(content="e\u0301").digest


def test_encode_write_content_rejects_unencodable_text_and_non_strings():
    for bad in ("\ud800", b"bytes", None):
        with pytest.raises(PermitDomainError) as caught:
            encode_write_content(bad)  # type: ignore[arg-type]
        assert caught.value.code == "invalid_content"


def test_oversized_utf8_content_is_rejected():
    content = "\u00e9" * (MAX_WRITE_CONTENT_BYTES // 2 + 1)  # within the char limit, over bytes
    with pytest.raises(PermitDomainError, match="limit_exceeded"):
        write_intent(content=content)
    exact = "a" * MAX_WRITE_CONTENT_BYTES
    assert write_intent(content=exact).arguments.content_bytes == MAX_WRITE_CONTENT_BYTES


def test_read_and_list_intents_are_built_but_need_no_approval():
    read = build_intent(request("read_file", "Docs/A.md"), boot())
    root = build_intent(request("list_files", "."), boot())
    sub = build_intent(request("list_files", "Docs"), boot())
    assert isinstance(read, ReadFileIntent) and isinstance(root, ListFilesIntent)
    assert read.resource.model_dump() == {
        "kind": "file",
        "path": "Docs/A.md",
        "path_key": "docs/a.md",
    }
    assert root.resource.model_dump() == {"kind": "workspace"}
    assert root.arguments.path == "."
    assert sub.resource.model_dump() == {"kind": "directory", "path": "Docs", "path_key": "docs"}
    assert read.tool_fingerprint == FINGERPRINTS["read_file"]
    assert root.tool_fingerprint == FINGERPRINTS["list_files"]
    assert not (read.requires_approval or root.requires_approval or sub.requires_approval)
    assert frozenset({"write_file"}) == APPROVAL_REQUIRED


def test_exact_spelling_differs_but_policy_key_is_shared():
    upper = write_intent(path="Docs/A.md")
    lower = write_intent(path="docs/a.md")
    assert upper.resource.path_key == lower.resource.path_key == "docs/a.md"
    assert upper.resource.path != lower.resource.path
    assert upper.digest != lower.digest


@pytest.mark.parametrize(
    "path",
    [
        "../x",
        "a/../b",
        "/abs",
        "C:/x",
        "a\\b",
        "a//b",
        "a/",
        "./a",
        ".",
        "",
        "CON",
        "a.",
        "a ",
        ".miku-stage-1.tmp",
        "a:b",
        "x" * 300,
    ],
)
def test_invalid_or_non_canonical_paths_are_rejected(path):
    with pytest.raises((PermitDomainError, ValidationError)) as caught:
        write_intent(path=path)
    if isinstance(caught.value, PermitDomainError):
        assert caught.value.code == "invalid_path"


def test_root_is_only_valid_for_listing():
    with pytest.raises(PermitDomainError, match="invalid_path"):
        build_intent(request("read_file", "."), boot())


def test_server_identity_comes_from_trusted_context_and_boot_only():
    with pytest.raises(PermitDomainError, match="gateway_mismatch"):
        write_intent(gateway_id="other-gateway")
    with pytest.raises(PermitDomainError, match="workspace_mismatch"):
        write_intent(workspace_id="other-workspace")
    smuggled = {
        "request_id": uuid4(),
        "context": CONTEXT,
        "call": {
            "tool": "write_file",
            "arguments": {"path": "a", "content": "x", "session_id": "attacker"},
        },
    }
    with pytest.raises(PermitDomainError, match="invalid_request"):
        build_intent(smuggled, boot())  # type: ignore[arg-type]


def test_boot_state_requires_a_consistent_tool_set_fingerprint():
    with pytest.raises(ValidationError):
        boot(tool_set_fingerprint="sha256:" + "9" * 64)
    with pytest.raises(PermitDomainError, match="invalid_intent"):
        build_intent(request("write_file", "a"), {"boot_id": "x"})  # type: ignore[arg-type]


# --- One-field mutation matrix ---------------------------------------------------------

BASE = write_intent()


@pytest.mark.parametrize(
    ("label", "intent"),
    [
        ("agent", write_intent(agent_id="other-agent")),
        ("session", write_intent(session_id="session-2")),
        ("path spelling", write_intent(path="docs/A.md")),
        ("path and path_key", write_intent(path="Docs/B.md")),
        ("content digest", write_intent(content="hellO\n")),
        ("content byte count", write_intent(content="hello\n\n")),
        (
            "gateway",
            build_intent(
                request("write_file", "Docs/A.md", gateway_id="gw-2"), boot(gateway_id="gw-2")
            ),
        ),
        (
            "workspace",
            build_intent(
                request("write_file", "Docs/A.md", workspace_id="ws-2"), boot(workspace_id="ws-2")
            ),
        ),
        (
            "workspace instance",
            build_intent(
                request("write_file", "Docs/A.md"), boot(workspace_instance="sha256:" + "6" * 64)
            ),
        ),
        (
            "policy revision",
            build_intent(
                request("write_file", "Docs/A.md"), boot(policy_revision="sha256:" + "7" * 64)
            ),
        ),
        (
            "tool fingerprint",
            build_intent(
                request("write_file", "Docs/A.md"),
                boot(fingerprints={"write_file": "sha256:" + "8" * 64}),
            ),
        ),
        (
            "tool-set fingerprint",
            build_intent(
                request("write_file", "Docs/A.md"),
                boot(fingerprints={"read_file": "sha256:" + "8" * 64}),
            ),
        ),
        (
            "tool server",
            build_intent(
                request("write_file", "Docs/A.md"), boot(tool_server="miku-gateway/0.2.0")
            ),
        ),
        ("tool and action", build_intent(request("read_file", "Docs/A.md"), boot())),
    ],
)
def test_each_field_change_changes_the_intent_digest(label, intent):
    assert intent.digest != BASE.digest, label


def test_tool_set_change_alone_keeps_the_write_fingerprint():
    other = build_intent(
        request("write_file", "Docs/A.md"),
        boot(fingerprints={"read_file": "sha256:" + "8" * 64}),
    )
    assert other.tool_fingerprint == BASE.tool_fingerprint
    assert other.tool_set_fingerprint != BASE.tool_set_fingerprint
    assert other.digest != BASE.digest


def test_resource_type_is_part_of_identity():
    directory = build_intent(request("list_files", "Docs"), boot())
    file = build_intent(request("read_file", "Docs"), boot())
    assert directory.resource.kind == "directory" and file.resource.kind == "file"
    assert directory.digest != file.digest
    root = build_intent(request("list_files", "."), boot())
    assert root.digest != directory.digest


# --- Strict document validation ----------------------------------------------------------


def mutated(**changes: object) -> dict[str, object]:
    document = copy.deepcopy(BASE.document())
    for dotted, value in changes.items():
        target = document
        *parents, leaf = dotted.split("__")
        for parent in parents:
            target = target[parent]  # type: ignore[assignment]
        if value is KeyError:
            del target[leaf]
        else:
            target[leaf] = value
    return document


@pytest.mark.parametrize(
    "document",
    [
        mutated(v="miku-intent/2"),
        mutated(v=KeyError),
        mutated(session_id=KeyError),
        mutated(workspace_instance=KeyError),
        mutated(tool_set_fingerprint=KeyError),
        mutated(arguments__content_sha256=KeyError),
        mutated(arguments__content_bytes=KeyError),
        mutated(resource__path_key=KeyError),
        mutated(extra="x"),
        mutated(arguments__content="hello\n"),
        mutated(resource__extra="x"),
        mutated(action="read_file"),
        mutated(tool="read_file"),
        mutated(resource__kind="directory"),
        mutated(resource__path_key="docs/b.md"),
        mutated(resource__path_key="Docs/A.md"),
        mutated(arguments__path="docs/a.md"),
        mutated(arguments__content_bytes=True),
        mutated(arguments__content_bytes=6.0),
        mutated(arguments__content_bytes="6"),
        mutated(arguments__content_bytes=-1),
        mutated(arguments__content_bytes=MAX_WRITE_CONTENT_BYTES + 1),
        mutated(arguments__content_sha256="sha256:" + "A" * 64),
        mutated(arguments__content_sha256="sha256:abc"),
        mutated(policy_revision="sha1:" + "5" * 40),
        mutated(agent_id="bad agent"),
        mutated(session_id=""),
        mutated(session_id=None),
        mutated(tool_server="no-version"),
        mutated(resource__path="../x", arguments__path="../x"),
    ],
)
def test_invalid_intent_documents_are_rejected(document):
    with pytest.raises(ValidationError):
        WriteFileIntent.model_validate(document)
    with pytest.raises(PermitDomainError, match="invalid_intent"):
        parse_intent(_mj1_or_raw(document))


def _mj1_or_raw(document: dict[str, object]) -> bytes:
    import json

    try:
        return canonical.canonical_mj1(document)
    except canonical.CanonicalError:
        return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()


def test_list_intent_resource_combinations_are_strict():
    root = build_intent(request("list_files", "."), boot()).document()
    root["arguments"] = {"path": "Docs"}
    with pytest.raises(ValidationError):
        ListFilesIntent.model_validate(root)
    sub = build_intent(request("list_files", "Docs"), boot()).document()
    sub["resource"] = {"kind": "file", "path": "Docs", "path_key": "docs"}
    with pytest.raises(ValidationError):
        ListFilesIntent.model_validate(sub)
    read = build_intent(request("read_file", "Docs/A.md"), boot()).document()
    read["resource"] = {"kind": "workspace"}
    with pytest.raises(ValidationError):
        ReadFileIntent.model_validate(read)


def test_parse_intent_round_trips_and_requires_canonical_bytes():
    for intent in (
        BASE,
        build_intent(request("read_file", "Docs/A.md"), boot()),
        build_intent(request("list_files", "."), boot()),
        build_intent(request("list_files", "Docs"), boot()),
    ):
        assert parse_intent(intent.canonical_bytes()) == intent
    pretty = canonical.canonical_mj1(BASE.document()).replace(b",", b", ")
    with pytest.raises(PermitDomainError, match="invalid_intent"):
        parse_intent(pretty)
    with pytest.raises(PermitDomainError, match="invalid_intent"):
        parse_intent(BASE.canonical_bytes()[:-1] + b',"tool":"write_file"}')


def test_intents_are_immutable():
    with pytest.raises(ValidationError):
        BASE.session_id = "other"  # type: ignore[misc]


def test_unvalidated_model_copies_are_rejected_when_revalidated():
    """Document why production source must not use validation-bypassing copies."""
    forged_resource = BASE.resource.model_copy(update={"path_key": "forged"})
    forged_intent = BASE.model_copy(update={"resource": forged_resource})
    assert forged_intent.resource.path_key == "forged"
    with pytest.raises(ValidationError):
        WriteFileIntent.model_validate(forged_intent)

    forged_boot = boot().model_copy(update={"tool_set_fingerprint": "sha256:" + "9" * 64})
    assert forged_boot.tool_set_fingerprint == "sha256:" + "9" * 64
    with pytest.raises(ValidationError):
        BootState.model_validate(forged_boot)


# --- Permit binding ------------------------------------------------------------------------

IDS = {
    "approval_id": UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
    "permit_id": UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
    "origin_request_id": UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
    "boot_id": UUID("dddddddd-dddd-4ddd-8ddd-dddddddddddd"),
}


def binding(**changes: object) -> PermitBinding:
    values: dict[str, object] = dict(IDS) | {"issued_at_ms": 1_765_500_000_000}
    values.update(changes)
    intent = values.pop("intent", BASE)
    return PermitBinding.for_permit(intent, **values)  # type: ignore[arg-type]


def test_ttls_are_the_approved_values():
    assert APPROVAL_TTL_SECONDS == 240
    assert PERMIT_TTL_SECONDS == 120
    assert approval_expires_at_ms(1000) == 241_000
    assert permit_expires_at_ms(1000) == 121_000
    for bad in (-1, True, 1.0, canonical.MAX_SAFE_INTEGER):
        with pytest.raises(PermitDomainError, match="invalid_binding"):
            permit_expires_at_ms(bad)  # type: ignore[arg-type]


def test_binding_document_and_digest():
    value = binding()
    assert value.document() == {
        "v": "miku-binding/1",
        "intent_hash": BASE.digest,
        "approval_id": str(IDS["approval_id"]),
        "permit_id": str(IDS["permit_id"]),
        "origin_request_id": str(IDS["origin_request_id"]),
        "boot_id": str(IDS["boot_id"]),
        "issued_at_ms": 1_765_500_000_000,
        "expires_at_ms": 1_765_500_120_000,
    }
    assert value.digest == canonical.binding_digest(value.document())


@pytest.mark.parametrize(
    "changes",
    [
        {"intent": write_intent(content="other")},
        {"approval_id": UUID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")},
        {"permit_id": UUID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")},
        {"origin_request_id": UUID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")},
        {"boot_id": UUID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")},
        {"issued_at_ms": 1_765_500_000_001},
    ],
)
def test_each_binding_field_changes_the_binding_digest(changes):
    assert binding(**changes).digest != binding().digest


def test_bindings_exist_only_for_approval_required_intents():
    with pytest.raises(PermitDomainError, match="invalid_binding"):
        binding(intent=build_intent(request("read_file", "Docs/A.md"), boot()))
    with pytest.raises(PermitDomainError, match="invalid_binding"):
        binding(intent=build_intent(request("list_files", "."), boot()))


def test_binding_rejects_reused_identifiers_wrong_lifetime_and_non_uuid4():
    with pytest.raises(PermitDomainError, match="invalid_binding"):
        binding(permit_id=IDS["approval_id"])
    document = binding().document()
    for field, value in [
        ("expires_at_ms", 1_765_500_300_000),
        ("expires_at_ms", 1_765_500_000_000),
        ("approval_id", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"),
        ("permit_id", "bbbbbbbb-bbbb-1bbb-8bbb-bbbbbbbbbbbb"),
        ("issued_at_ms", True),
        ("v", "miku-binding/2"),
        ("intent_hash", "sha256:" + "Z" * 64),
    ]:
        with pytest.raises(ValidationError):
            PermitBinding.model_validate(document | {field: value})
    with pytest.raises(ValidationError):
        PermitBinding.model_validate(document | {"extra": 1})


def test_secret_hash_is_bound_to_the_binding_digest():
    secret = bytes(range(32))
    assert canonical.permit_secret_hash(secret, binding().digest) != canonical.permit_secret_hash(
        secret, binding(issued_at_ms=1_765_500_000_001).digest
    )


def test_unvalidated_binding_copy_is_rejected_when_revalidated():
    forged = binding().model_copy(update={"expires_at_ms": 1_765_500_000_001})
    assert forged.expires_at_ms == 1_765_500_000_001
    with pytest.raises(ValidationError):
        PermitBinding.model_validate(forged)


# --- Layering: the domain must not reach storage, transport or the filesystem -----------

FORBIDDEN_IMPORTS = (
    "sqlite3",
    "mcp",
    "starlette",
    "uvicorn",
    "anyio",
    "httpx2",
    "cedarpy",
    "os",
    "pathlib",
    "shutil",
    "socket",
    "subprocess",
    "ctypes",
    "logging",
    "miku.gateway",
    "miku.policy",
    "miku.authorization",
    "miku.workspace.sandbox",
    "miku.workspace._windows",
    "miku.logging",
)


@pytest.mark.parametrize("module", ["canonical.py", "permits.py"])
def test_domain_modules_import_no_storage_transport_or_io(module):
    tree = ast.parse((ROOT / "src" / "miku" / "domain" / module).read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    for name in names:
        assert not any(name == bad or name.startswith(bad + ".") for bad in FORBIDDEN_IMPORTS), name


def test_importing_the_domain_loads_no_storage_or_transport_modules():
    probe = (
        "import sys, miku.domain.permits\n"
        "bad = ('sqlite3', 'mcp', 'starlette', 'uvicorn', 'anyio', 'cedarpy', 'httpx2',"
        " 'miku.gateway', 'miku.policy', 'miku.authorization', 'miku.workspace.sandbox',"
        " 'miku.workspace._windows')\n"
        "print(sorted(m for m in sys.modules\n"
        "             if any(m == b or m.startswith(b + '.') for b in bad)))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, check=True, cwd=ROOT
    )
    assert result.stdout.strip() == "[]"
