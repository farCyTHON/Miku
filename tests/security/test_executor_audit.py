"""M4.4 executor-path audit: request_received, request_rejected, policy_decided and
policy_revision_mismatch (spec 12.2, 12.4, 12.5, 13.3).

Real SQLite, real NTFS workspaces, real operator approvals through
``tests/permit_support.py``. Every event is read back from the durable chain and
parsed through MJ1; the chain is verified after each scenario. Audit failures
are injected at the single ``append_event`` boundary, selectively by event
type (and phase where needed) so the targeted step is genuinely reached.
"""

from __future__ import annotations

import sys
import uuid

import pytest
from pydantic import ValidationError

from miku.audit.chain import AuditEventType, PolicyDecidedPayload, PolicyPhase, verify_chain
from miku.authorization import permits
from miku.authorization.service import ApprovalRequiredError, ToolExecutor
from miku.domain import canonical
from miku.domain.models import AuthorizationDecision, RequestContext, ToolRequest
from miku.domain.permits import BootState, build_intent
from miku.policy.deny import DenyAllPolicyEngine
from miku.storage import repositories
from miku.storage.errors import StoreError, StoreFailure
from miku.workspace.errors import WorkspaceError
from tests.permit_support import (
    PermitCase,
    attempt_rows,
    permit_case,
    permit_id_for_approval,
    permit_state,
)

if sys.platform != "win32":
    pytest.skip(
        "The handle backend currently supports Windows x64/local NTFS only", allow_module_level=True
    )

OTHER_REVISION = "sha256:" + "2" * 64


@pytest.fixture
def case(tmp_path, monkeypatch):
    composition = permit_case(tmp_path)
    calls: list[object] = []
    real_execute = composition.integrity.workspace._execute

    def recorded(*args, **kwargs):
        calls.append(args)
        return real_execute(*args, **kwargs)

    monkeypatch.setattr(composition.integrity.workspace, "_execute", recorded)
    composition.workspace_calls = calls  # type: ignore[attr-defined]
    try:
        yield composition
    finally:
        composition.close()


# --- helpers ---------------------------------------------------------------------------


class ConstantPolicy:
    """A test policy returning one fixed decision and counting evaluations."""

    def __init__(self, decision: AuthorizationDecision) -> None:
        self.decision = decision
        self.calls = 0

    def evaluate(self, request, resource):
        self.calls += 1
        return self.decision


class DriftAfter:
    """Allow at the boot revision for the first ``n`` evaluations, then another."""

    def __init__(self, boot_revision: str, n: int) -> None:
        self.boot_revision = boot_revision
        self.n = n
        self.calls = 0

    def evaluate(self, request, resource):
        self.calls += 1
        revision = self.boot_revision if self.calls <= self.n else OTHER_REVISION
        return AuthorizationDecision(
            effect="allow", reason="policy_allowed", policy_revision=revision
        )


def _allow(revision: str) -> AuthorizationDecision:
    return AuthorizationDecision(effect="allow", reason="policy_allowed", policy_revision=revision)


def _executor(case: PermitCase, policy) -> ToolExecutor:
    return ToolExecutor(case.integrity.workspace, policy_engine=policy, permits=case.service)


def _all_events(case: PermitCase) -> list[dict[str, object]]:
    conn = case.integrity.store.connect(read_only=True)
    try:
        rows = conn.execute(
            "SELECT event_type, request_id, permit_id, payload_mj1 FROM audit_events ORDER BY seq"
        ).fetchall()
    finally:
        conn.close()
    out = []
    for event_type, request_id, permit_id, payload in rows:
        parsed = canonical.parse_mj1(bytes(payload))
        assert isinstance(parsed, dict)
        out.append(
            {"type": event_type, "request_id": request_id, "permit_id": permit_id, "p": parsed}
        )
    return out


def _for(case: PermitCase, request: ToolRequest) -> list[dict[str, object]]:
    rid = str(request.request_id)
    return [e for e in _all_events(case) if e["request_id"] == rid]


def _types(events: list[dict[str, object]]) -> list[object]:
    return [e["type"] for e in events]


def _assert_chain_valid(case: PermitCase) -> None:
    conn = case.integrity.store.connect(read_only=True)
    try:
        verify_chain(conn)
    finally:
        conn.close()


def _audit_blob(case: PermitCase) -> bytes:
    conn = case.integrity.store.connect(read_only=True)
    try:
        return b"\n".join(
            b" ".join(c if isinstance(c, bytes) else str(c).encode() for c in r)
            for r in conn.execute("SELECT * FROM audit_events").fetchall()
        )
    finally:
        conn.close()


def _break_audit(monkeypatch, event_type: AuditEventType, *, phase: str | None = None) -> None:
    """Fail only appends of one event type (optionally one policy phase)."""
    real_append = repositories.append_event

    def selective(conn, **kwargs):
        if kwargs["event_type"] is event_type and (
            phase is None or str(kwargs["payload"].phase) == phase
        ):
            raise StoreError(StoreFailure.AUDIT_UNAVAILABLE)
        return real_append(conn, **kwargs)

    monkeypatch.setattr(repositories, "append_event", selective)


def _context(case: PermitCase, **changes: str) -> RequestContext:
    values = {
        "gateway_id": case.context.gateway_id,
        "agent_id": case.context.agent_id,
        "session_id": case.context.session_id,
        "workspace_id": case.context.workspace_id,
    }
    values.update(changes)
    return RequestContext(**values)


def _request(context: RequestContext, tool: str, path: str, content: str = "") -> ToolRequest:
    arguments = {"path": path} if tool != "write_file" else {"path": path, "content": content}
    return ToolRequest.model_validate(
        {
            "request_id": uuid.uuid4(),
            "context": context,
            "call": {"tool": tool, "arguments": arguments},
        }
    )


def _approve_first_call(case: PermitCase, executor: ToolExecutor, path: str, content: str) -> str:
    with pytest.raises(ApprovalRequiredError) as raised:
        executor.execute(case.request("write_file", path, content))
    case.approve(raised.value.approval_id)
    return permit_id_for_approval(case, raised.value.approval_id)


# --- request_received ---------------------------------------------------------------------


def test_valid_read_records_receipt_then_initial_and_pre_io_decisions(case):
    (case.integrity.root / "r.txt").write_text("body")
    request = case.request("read_file", "r.txt")
    case.executor.execute(request)
    events = _for(case, request)
    assert _types(events) == ["request_received", "policy_decided", "policy_decided"]
    assert events[0]["p"] == {
        "tool": "read_file",
        "gateway_id": case.context.gateway_id,
        "agent_id": case.context.agent_id,
        "session_id": case.context.session_id,
        "workspace_id": case.context.workspace_id,
    }
    revision = case.boot.policy_revision
    assert [e["p"] for e in events[1:]] == [
        {
            "phase": "initial",
            "effect": "allow",
            "reason": "policy_allowed",
            "policy_revision": revision,
            "intent_hash": build_intent(request, case.boot).digest,
            "resource": {"kind": "file", "path": "r.txt", "path_key": "r.txt"},
        },
        {
            "phase": "pre_io",
            "effect": "allow",
            "reason": "policy_allowed",
            "policy_revision": revision,
        },
    ]
    _assert_chain_valid(case)


@pytest.mark.parametrize(
    "tool,path,kind",
    [
        ("read_file", "Docs/A.txt", "file"),
        ("list_files", ".", "workspace"),
        ("list_files", "Docs", "directory"),
    ],
)
def test_read_intent_exact_document_and_chain(case, tool, path, kind):
    docs = case.integrity.root / "Docs"
    docs.mkdir()
    (case.integrity.root / "ROOT-LIST-CANARY.txt").touch()
    (docs / "A.txt").write_text("CONTENT-CANARY")
    (docs / "LIST-CANARY.txt").touch()
    boot = case.boot
    resource = {"kind": kind}
    if path != ".":
        resource.update(path=path, path_key=path.lower())
    expected = {
        "v": "miku-intent/1",
        "gateway_id": case.context.gateway_id,
        "agent_id": case.context.agent_id,
        "session_id": case.context.session_id,
        "workspace_id": case.context.workspace_id,
        "workspace_instance": boot.workspace_instance,
        "tool_server": boot.tool_server,
        "tool": tool,
        "action": tool,
        "tool_fingerprint": boot.tool_fingerprints.for_tool(tool),
        "tool_set_fingerprint": boot.tool_set_fingerprint,
        "policy_revision": boot.policy_revision,
        "arguments": {"path": path},
        "resource": resource,
    }
    encoded = canonical.canonical_mj1(expected)
    digest = canonical.tagged_sha256("miku-intent/1", encoded)
    requests = [case.request(tool, path) for _ in range(2)]
    assert requests[0].request_id != requests[1].request_id
    for request in requests:
        intent = build_intent(request, boot)
        assert intent.canonical_bytes() == encoded
        assert not intent.requires_approval
        case.executor.execute(request)
        events = _for(case, request)
        assert _types(events) == ["request_received", "policy_decided", "policy_decided"]
        assert events[1]["p"]["phase"] == "initial"
        assert events[1]["p"]["intent_hash"] == digest
        assert events[1]["p"]["resource"] == resource == intent.resource.model_dump()
        assert "arguments" not in events[1]["p"]
        assert "resource" not in events[0]["p"]
        assert events[2]["p"]["phase"] == "pre_io"
        assert "intent_hash" not in events[2]["p"]
        assert "resource" not in events[2]["p"]
        assert all(e["permit_id"] is None for e in events)
    assert not attempt_rows(case)
    assert "approval_requested" not in _types(_all_events(case))
    blob = _audit_blob(case)
    assert b"CANARY" not in blob
    assert case.integrity.settings.mcp_bearer_token.get_secret_value().encode() not in blob
    # The only permitted occurrence is the exact requested file in each initial decision.
    assert blob.count(b"A.txt") == (2 if kind == "file" else 0)
    conn = case.integrity.store.connect(read_only=True)
    try:
        assert conn.execute(
            "SELECT (SELECT count(*) FROM approval_requests), (SELECT count(*) FROM permits),"
            " (SELECT count(*) FROM execution_attempts)"
        ).fetchone() == (0, 0, 0)
    finally:
        conn.close()
    _assert_chain_valid(case)


@pytest.mark.parametrize("with_hash", [False, True])
def test_legacy_decision_bytes_and_new_targets_share_chain(case, with_hash):
    legacy = {
        "phase": "initial",
        "effect": "allow",
        "reason": "policy_allowed",
        "policy_revision": case.boot.policy_revision,
    }
    if with_hash:
        legacy["intent_hash"] = OTHER_REVISION
    raw = canonical.canonical_mj1(legacy)
    payload = PolicyDecidedPayload.model_validate_json(raw)
    assert canonical.canonical_mj1(payload.model_dump(mode="json")) == raw
    rid = str(uuid.uuid4())
    repositories.audit_policy_decided(
        case.integrity.store, boot_id=case.boot.boot_id, request_id=rid, payload=payload
    )
    targets = []
    for name in ("Docs", "Notes"):
        (case.integrity.root / name).mkdir()
        request = case.request("list_files", name)
        case.executor.execute(request)
        decision = _for(case, request)[1]["p"]
        assert decision["resource"] == {"kind": "directory", "path": name, "path_key": name.lower()}
        targets.append(decision["intent_hash"])
    assert targets[0] != targets[1]
    conn = case.integrity.store.connect(read_only=True)
    try:
        assert (
            conn.execute(
                "SELECT payload_mj1 FROM audit_events WHERE request_id = ?", (rid,)
            ).fetchone()[0]
            == raw
        )
        verify_chain(conn)
    finally:
        conn.close()


def test_decision_resource_contract_rejects_unbound_or_unvalidated_metadata():
    fields = dict(
        phase=PolicyPhase.INITIAL,
        effect="allow",
        reason="policy_allowed",
        policy_revision=OTHER_REVISION,
        intent_hash=OTHER_REVISION,
    )
    for resource in (
        {"kind": "file", "path": "../bad", "path_key": "../bad"},
        {"kind": "directory", "path": "Docs", "path_key": "other"},
        {"kind": "workspace", "path": "."},
        {"kind": "workspace", "entries": ["CANARY"]},
        {"kind": "file", "path": "A", "path_key": "a", "secret_hash": OTHER_REVISION},
    ):
        with pytest.raises(ValidationError):
            PolicyDecidedPayload.model_validate(fields | {"resource": resource})
    for change in (
        {"phase": PolicyPhase.PRE_IO},
        {"phase": PolicyPhase.REDEEM},
        {"intent_hash": None},
    ):
        with pytest.raises(ValidationError):
            PolicyDecidedPayload.model_validate(
                fields | change | {"resource": {"kind": "workspace"}}
            )


@pytest.mark.parametrize("tool", ["read_file", "list_files"])
def test_read_intent_binds_identity_path_and_boot(case, tool):
    request = case.request(tool, "A")
    boot = case.boot
    original = build_intent(request, boot).digest
    assert build_intent(case.request(tool, "a"), boot).digest != original
    for field in ("agent_id", "session_id"):
        changed = _request(_context(case, **{field: "changed"}), tool, "A")
        assert build_intent(changed, boot).digest != original
    for field in ("workspace_instance", "policy_revision", tool, "write_file"):
        values = boot.model_dump()
        if field in values["tool_fingerprints"]:
            values["tool_fingerprints"][field] = OTHER_REVISION
            values["tool_set_fingerprint"] = canonical.tool_set_fingerprint(
                values["tool_fingerprints"]
            )
        else:
            values[field] = OTHER_REVISION
        assert build_intent(request, BootState.model_validate(values)).digest != original


@pytest.mark.parametrize("tool", ["read_file", "list_files"])
@pytest.mark.parametrize("failure", ["intent", "initial", "pre_io", "revision"])
def test_read_intent_failures_stop_before_data_access(case, monkeypatch, tool, failure):
    (case.integrity.root / "A").write_text("CANARY")
    request = case.request(tool, "A" if tool == "read_file" else ".")
    monkeypatch.setattr(case.integrity.workspace, "_" + tool, lambda *a: pytest.fail())
    executor = case.executor
    expected = ["request_received"]
    public = "audit_unavailable"
    if failure == "intent":

        def broken(*args):
            raise permits.PermitDomainError("invalid_intent")

        monkeypatch.setattr(permits, "build_intent", broken)
        expected += ["policy_decided", "request_rejected"]
        public = "invalid_request"
    elif failure == "revision":
        executor = _executor(case, ConstantPolicy(_allow(OTHER_REVISION)))
        expected += ["policy_decided", "policy_revision_mismatch"]
        public = "policy_error"
    else:
        _break_audit(monkeypatch, AuditEventType.POLICY_DECIDED, phase=failure)
        if failure == "pre_io":
            expected.append("policy_decided")
    with pytest.raises(WorkspaceError) as raised:
        executor.execute(request)
    assert raised.value.code == public
    events = _for(case, request)
    assert _types(events) == expected
    if failure == "intent":
        assert "intent_hash" not in events[1]["p"]
        assert "resource" not in events[1]["p"]
        assert events[2]["p"] == {"stage": "intent", "code": "invalid_request"}
    if failure != "pre_io":
        assert not case.workspace_calls
    assert not attempt_rows(case)
    _assert_chain_valid(case)


def test_receipt_audit_failure_denies_before_policy_or_workspace(case, monkeypatch):
    policy = ConstantPolicy(_allow(case.boot.policy_revision))
    executor = _executor(case, policy)
    (case.integrity.root / "r.txt").write_text("body")
    request = case.request("read_file", "r.txt")
    _break_audit(monkeypatch, AuditEventType.REQUEST_RECEIVED)
    with pytest.raises(WorkspaceError) as raised:
        executor.execute(request)
    assert raised.value.code == "audit_unavailable"
    monkeypatch.undo()
    assert _for(case, request) == []
    assert policy.calls == 0
    assert case.workspace_calls == []  # type: ignore[attr-defined]
    _assert_chain_valid(case)


# --- request_rejected ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("make", "code"),
    [
        (
            lambda c: _request(_context(c, workspace_id="other-ws"), "read_file", "a.txt"),
            "workspace_mismatch",
        ),
        (lambda c: c.request("read_file", "../CANARY-ESCAPE-PATH"), "invalid_path"),
        (lambda c: c.request("list_files", "Docs/../CANARY-DIR"), "invalid_path"),
        (lambda c: c.request("write_file", "CANARY:STREAM", "x"), "invalid_path"),
        (lambda c: c.request("write_file", "big.txt", "\u00e9" * 600_000), "limit_exceeded"),
    ],
)
def test_validation_rejection_records_receipt_then_closed_rejection(case, make, code):
    policy = ConstantPolicy(_allow(case.boot.policy_revision))
    executor = _executor(case, policy)
    request = make(case)
    with pytest.raises(WorkspaceError) as raised:
        executor.execute(request)
    assert raised.value.code == code
    events = _for(case, request)
    assert _types(events) == ["request_received", "request_rejected"]
    assert events[1]["p"] == {"stage": "validation", "code": code}
    # Validation stopped the request: Cedar never ran, so no decision exists.
    assert policy.calls == 0
    assert "policy_decided" not in _types(_all_events(case))
    assert case.workspace_calls == []  # type: ignore[attr-defined]
    blob = _audit_blob(case)
    assert b"CANARY" not in blob and b"\xc3\xa9\xc3\xa9" not in blob
    _assert_chain_valid(case)


@pytest.mark.parametrize(
    ("seconds", "code"), [(-1.0, "invalid_request"), (1e-12, "execution_timeout")]
)
def test_rejection_before_revalidation_records_no_request_id_and_no_receipt(case, seconds, code):
    request = case.request("read_file", "a.txt")
    with pytest.raises(WorkspaceError) as raised:
        case.executor.execute(request, max_execution_seconds=seconds)
    assert raised.value.code == code
    events = _all_events(case)
    rejected = [e for e in events if e["type"] == "request_rejected"]
    assert rejected == [
        {
            "type": "request_rejected",
            "request_id": None,
            "permit_id": None,
            "p": {"stage": "request", "code": code},
        }
    ]
    assert "request_received" not in _types(events)
    assert case.workspace_calls == []  # type: ignore[attr-defined]


def test_unrevalidatable_request_is_rejected_without_trusting_its_fields(case):
    forged = ToolRequest.model_construct(
        request_id=uuid.uuid4(), context=case.context, call="CANARY-NOT-A-CALL"
    )
    with pytest.raises(WorkspaceError) as raised:
        case.executor.execute(forged)
    assert raised.value.code == "invalid_request"
    events = [e for e in _all_events(case) if str(e["type"]).startswith(("request_", "policy_"))]
    assert _types(events) == ["request_rejected"]
    assert events[0]["request_id"] is None
    assert events[0]["p"] == {"stage": "request", "code": "invalid_request"}
    assert b"CANARY" not in _audit_blob(case)


def test_intent_stage_rejection_records_entry_allow_then_rejection(case):
    """build_intent refuses a context gateway that differs from the boot's."""
    policy = ConstantPolicy(_allow(case.boot.policy_revision))
    executor = _executor(case, policy)
    request = _request(_context(case, gateway_id="other-gateway"), "write_file", "g.txt", "x")
    with pytest.raises(WorkspaceError) as raised:
        executor.execute(request)
    assert raised.value.code == "invalid_request"
    events = _for(case, request)
    assert _types(events) == ["request_received", "policy_decided", "request_rejected"]
    assert events[1]["p"]["phase"] == "initial"
    assert events[2]["p"] == {"stage": "intent", "code": "invalid_request"}
    assert "approval_requested" not in _types(_all_events(case))
    assert case.workspace_calls == []  # type: ignore[attr-defined]
    _assert_chain_valid(case)


def test_rejection_audit_failure_denies_with_audit_unavailable(case, monkeypatch):
    request = case.request("read_file", "../escape")
    _break_audit(monkeypatch, AuditEventType.REQUEST_REJECTED)
    with pytest.raises(WorkspaceError) as raised:
        case.executor.execute(request)
    assert raised.value.code == "audit_unavailable"
    monkeypatch.undo()
    assert _types(_for(case, request)) == ["request_received"]
    assert case.workspace_calls == []  # type: ignore[attr-defined]
    _assert_chain_valid(case)


# --- policy_decided ----------------------------------------------------------------------------


def test_write_flow_distinguishes_initial_redeem_and_pre_io(case):
    first = case.request("write_file", "w.txt", "WRITE-CANARY-BODY")
    with pytest.raises(ApprovalRequiredError) as raised:
        case.executor.execute(first)
    first_events = _for(case, first)
    # The entry decision commits before (and separately from) approval creation.
    assert _types(first_events) == ["request_received", "policy_decided", "approval_requested"]
    assert first_events[1]["p"]["phase"] == "initial"
    case.approve(raised.value.approval_id)
    permit_id = permit_id_for_approval(case, raised.value.approval_id)
    second = case.request("write_file", "w.txt", "WRITE-CANARY-BODY")
    case.executor.execute(second)
    events = _for(case, second)
    assert _types(events)[:4] == [
        "request_received",
        "policy_decided",
        "permit_reserved",
        "policy_decided",
    ]
    assert events[1]["p"]["phase"] == "redeem" and events[1]["permit_id"] is None
    assert events[3]["p"]["phase"] == "pre_io" and events[3]["permit_id"] == permit_id
    assert all("resource" not in e["p"] for e in first_events + events)
    assert b"WRITE-CANARY-BODY" not in _audit_blob(case)
    assert (case.integrity.root / "w.txt").read_text() == "WRITE-CANARY-BODY"
    _assert_chain_valid(case)


def test_deny_all_decision_is_recorded_with_the_absent_revision_marker(case):
    executor = _executor(case, DenyAllPolicyEngine())
    request = case.request("write_file", "d.txt", "x")
    with pytest.raises(WorkspaceError) as raised:
        executor.execute(request)
    assert raised.value.code == "policy_denied"
    events = _for(case, request)
    assert _types(events) == ["request_received", "policy_decided"]
    assert events[1]["p"] == {
        "phase": "initial",
        "effect": "deny",
        "reason": "policy_unavailable",
        "policy_revision": "absent",
    }
    assert "approval_requested" not in _types(_all_events(case))
    assert case.workspace_calls == []  # type: ignore[attr-defined]


def test_cedar_deny_with_revision_records_that_revision(case):
    policy = ConstantPolicy(
        AuthorizationDecision(
            effect="deny", reason="policy_denied", policy_revision=case.boot.policy_revision
        )
    )
    request = case.request("read_file", "a.txt")
    with pytest.raises(WorkspaceError, match="policy_denied"):
        _executor(case, policy).execute(request)
    assert _for(case, request)[1]["p"] == {
        "phase": "initial",
        "effect": "deny",
        "reason": "policy_denied",
        "policy_revision": case.boot.policy_revision,
        "intent_hash": build_intent(request, case.boot).digest,
        "resource": {"kind": "file", "path": "a.txt", "path_key": "a.txt"},
    }


def test_engine_failure_records_no_fabricated_decision(case):
    class Broken:
        def evaluate(self, request, resource):
            raise RuntimeError("CANARY-NATIVE-MESSAGE")

    request = case.request("read_file", "a.txt")
    with pytest.raises(WorkspaceError, match="policy_error"):
        _executor(case, Broken()).execute(request)
    assert _types(_for(case, request)) == ["request_received"]
    assert b"CANARY" not in _audit_blob(case)


def test_initial_decision_audit_failure_prevents_execution(case, monkeypatch):
    (case.integrity.root / "r.txt").write_text("body")
    request = case.request("read_file", "r.txt")
    _break_audit(monkeypatch, AuditEventType.POLICY_DECIDED, phase="initial")
    with pytest.raises(WorkspaceError, match="audit_unavailable"):
        case.executor.execute(request)
    assert case.workspace_calls == []  # type: ignore[attr-defined]


def test_redeem_decision_audit_failure_rolls_back_admission_before_the_pop(case, monkeypatch):
    """The redeem-phase decision commits with the admission decision; if it
    cannot, the admission rolls back before the registry is touched."""
    permit_id = _approve_first_call(case, case.executor, "rd.txt", "x")
    _break_audit(monkeypatch, AuditEventType.POLICY_DECIDED, phase="redeem")
    with pytest.raises(WorkspaceError, match="audit_unavailable"):
        case.executor.execute(case.request("write_file", "rd.txt", "x"))
    monkeypatch.undo()
    assert permit_state(case, permit_id) == "ISSUED"
    assert case.registry.contains(permit_id)  # never popped: the failure preceded it
    assert attempt_rows(case) == []
    assert case.workspace_calls == []  # type: ignore[attr-defined]
    assert not (case.integrity.root / "rd.txt").exists()
    _assert_chain_valid(case)


def test_pre_io_decision_audit_failure_stops_a_reserved_write(case, monkeypatch):
    permit_id = _approve_first_call(case, case.executor, "pi.txt", "x")
    _break_audit(monkeypatch, AuditEventType.POLICY_DECIDED, phase="pre_io")
    with pytest.raises(WorkspaceError, match="audit_unavailable"):
        case.executor.execute(case.request("write_file", "pi.txt", "x"))
    monkeypatch.undo()
    assert not (case.integrity.root / "pi.txt").exists()
    assert not any(p.name.startswith(".miku-stage-") for p in case.integrity.root.iterdir())
    assert permit_state(case, permit_id) == "FAILED"
    rows = attempt_rows(case)
    assert len(rows) == 1 and rows[0][2] == "DONE" and rows[0][4] == "store_unavailable"
    _assert_chain_valid(case)


# --- policy_revision_mismatch --------------------------------------------------------------------


def test_matching_revisions_record_no_mismatch(case):
    case.approved_write("ok.txt", "fine")
    (case.integrity.root / "r.txt").write_text("body")
    case.executor.execute(case.request("read_file", "r.txt"))
    assert "policy_revision_mismatch" not in _types(_all_events(case))


def test_gate_entry_revision_mismatch_is_recorded_and_public_code_unchanged(case):
    policy = ConstantPolicy(_allow(OTHER_REVISION))
    request = case.request("write_file", "m.txt", "MISMATCH-CANARY")
    with pytest.raises(WorkspaceError) as raised:
        _executor(case, policy).execute(request)
    assert raised.value.code == "policy_error"
    events = _for(case, request)
    assert _types(events) == ["request_received", "policy_decided", "policy_revision_mismatch"]
    assert events[1]["p"] == {
        "phase": "initial",
        "effect": "allow",
        "reason": "policy_allowed",
        "policy_revision": OTHER_REVISION,
    }
    assert events[2]["p"] == {
        "phase": "initial",
        "reason": "boot_revision_mismatch",
        "expected_revision": case.boot.policy_revision,
        "observed_revision": OTHER_REVISION,
    }
    assert events[2]["permit_id"] is None
    assert "approval_requested" not in _types(_all_events(case))
    assert case.workspace_calls == []  # type: ignore[attr-defined]
    assert not (case.integrity.root / "m.txt").exists()
    assert b"MISMATCH-CANARY" not in _audit_blob(case)
    _assert_chain_valid(case)


def test_gate_entry_mismatch_audit_failure_denies_and_leaves_no_partial_record(case, monkeypatch):
    policy = ConstantPolicy(_allow(OTHER_REVISION))
    request = case.request("write_file", "mf.txt", "x")
    _break_audit(monkeypatch, AuditEventType.POLICY_REVISION_MISMATCH)
    with pytest.raises(WorkspaceError) as raised:
        _executor(case, policy).execute(request)
    assert raised.value.code == "audit_unavailable"
    monkeypatch.undo()
    # The decision and the mismatch share one transaction: neither survives.
    assert _types(_for(case, request)) == ["request_received"]
    assert case.workspace_calls == []  # type: ignore[attr-defined]
    assert not (case.integrity.root / "mf.txt").exists()
    _assert_chain_valid(case)


def test_pre_io_drift_on_a_read_is_recorded(case):
    (case.integrity.root / "r.txt").write_text("body")
    policy = DriftAfter(case.boot.policy_revision, n=1)
    request = case.request("read_file", "r.txt")
    with pytest.raises(WorkspaceError, match="policy_error"):
        _executor(case, policy).execute(request)
    events = _for(case, request)
    assert _types(events) == [
        "request_received",
        "policy_decided",
        "policy_decided",
        "policy_revision_mismatch",
    ]
    assert events[2]["p"]["phase"] == "pre_io"
    assert events[2]["p"]["policy_revision"] == OTHER_REVISION
    assert events[3]["p"] == {
        "phase": "pre_io",
        "reason": "evaluation_revision_drift",
        "expected_revision": case.boot.policy_revision,
        "observed_revision": OTHER_REVISION,
    }
    assert events[3]["permit_id"] is None


def test_pre_io_drift_on_a_reserved_write_names_the_permit_and_fails_it(case):
    policy = DriftAfter(case.boot.policy_revision, n=2)  # call 1 entry, call 2 entry
    executor = _executor(case, policy)
    permit_id = _approve_first_call(case, executor, "dw.txt", "x")
    request = case.request("write_file", "dw.txt", "x")
    with pytest.raises(WorkspaceError, match="policy_error"):
        executor.execute(request)
    mismatch = [e for e in _for(case, request) if e["type"] == "policy_revision_mismatch"]
    assert len(mismatch) == 1 and mismatch[0]["permit_id"] == permit_id
    assert mismatch[0]["p"]["reason"] == "evaluation_revision_drift"
    assert permit_state(case, permit_id) == "FAILED"
    assert not (case.integrity.root / "dw.txt").exists()
    _assert_chain_valid(case)


@pytest.mark.parametrize("outcome", ["deny", "drift"])
@pytest.mark.parametrize("failure", ["none", "append", "append_and_terminal"])
def test_pre_io_policy_failure_persistence(case, monkeypatch, outcome, failure):
    permit_id = _approve_first_call(case, case.executor, "policy.txt", "x")
    request = case.request("write_file", "policy.txt", "x")
    revision = case.boot.policy_revision

    class Policy:
        calls = 0

        def evaluate(self, request, resource):
            self.calls += 1
            if self.calls == 1:
                return _allow(revision)
            if outcome == "drift":
                return _allow(OTHER_REVISION)
            return AuthorizationDecision(
                effect="deny", reason="policy_denied", policy_revision=revision
            )

    if failure != "none":
        if outcome == "drift":
            _break_audit(monkeypatch, AuditEventType.POLICY_REVISION_MISMATCH)
        else:
            _break_audit(monkeypatch, AuditEventType.POLICY_DECIDED, phase="pre_io")
    if failure == "append_and_terminal":
        _break_audit(monkeypatch, AuditEventType.EXECUTION_FAILED)
    monkeypatch.setattr(case.integrity.workspace, "_write_file", lambda *a, **kw: pytest.fail())
    with pytest.raises(WorkspaceError) as raised:
        _executor(case, Policy()).execute(request)
    public = "policy_denied" if outcome == "deny" else "policy_error"
    assert raised.value.code == (public if failure == "none" else "audit_unavailable")
    assert not case.registry.contains(permit_id)
    assert not (case.integrity.root / "policy.txt").exists()
    assert not list(case.integrity.root.glob(".miku-stage-*"))
    (row,) = attempt_rows(case)
    events = [e for e in _all_events(case) if e["permit_id"] == permit_id]
    terminal = [e for e in events if e["type"] == "execution_failed"]
    assert "commit_issued" not in _types(events)
    assert _types(events).count("policy_revision_mismatch") == int(
        outcome == "drift" and failure == "none"
    )
    pre = [e for e in events if e["p"].get("phase") == "pre_io" and e["type"] == "policy_decided"]
    if outcome == "deny" and failure != "none":
        assert not pre
    else:
        assert len(pre) == 1
        assert pre[0]["p"]["effect"] == ("deny" if outcome == "deny" else "allow")
    if failure == "append_and_terminal":
        assert permit_state(case, permit_id) == "REDEEMING"
        assert row[2:5] == ("RESERVED", None, None)
        assert not terminal
    else:
        assert permit_state(case, permit_id) == "FAILED"
        assert row[2:5] == ("DONE", "FAILED", "policy_error")
        assert len(terminal) == 1
        assert terminal[0]["p"]["attempt_id"] == row[0]
        assert terminal[0]["p"]["error_code"] == "policy_error"
    _assert_chain_valid(case)


def test_pre_io_drift_audit_failure_denies_with_audit_unavailable(case, monkeypatch):
    policy = DriftAfter(case.boot.policy_revision, n=2)
    executor = _executor(case, policy)
    permit_id = _approve_first_call(case, executor, "df.txt", "x")
    _break_audit(monkeypatch, AuditEventType.POLICY_REVISION_MISMATCH)
    with pytest.raises(WorkspaceError, match="audit_unavailable"):
        executor.execute(case.request("write_file", "df.txt", "x"))
    monkeypatch.undo()
    assert "policy_revision_mismatch" not in _types(_all_events(case))
    assert not (case.integrity.root / "df.txt").exists()
    assert permit_state(case, permit_id) == "FAILED"
    _assert_chain_valid(case)
