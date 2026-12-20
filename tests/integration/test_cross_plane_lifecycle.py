"""M4.7.2: cross-plane end-to-end security validation.

A real human operator approves a pending write through the production-composed
HTTP control plane; the original MCP client redeems that approval through the
genuine gateway execution path. Every test boots the real ``server_cli.main()``
production composition — real Cedar engine, real MCP uvicorn listener, real
control listener, real store and audit chain, the one shared SecretRegistry.
"""

from __future__ import annotations

import asyncio
import hashlib
import sys
import uuid

import pytest

if sys.platform != "win32":
    pytest.skip("startup composition requires Windows", allow_module_level=True)

from miku.authorization.permits import SecretRegistry
from miku.domain.operators import ROLE_APPROVER, ROLE_VIEWER
from tests.cross_plane_support import CrossPlaneComposition, structured

APPROVER_CREDENTIAL = "op1_" + "A" * 43
VIEWER_CREDENTIAL = "op1_" + "V" * 43

CONTENT = "cross-plane approved content\n"


def boot(tmp_path, monkeypatch, *, operators=("approver",), clock=None) -> CrossPlaneComposition:
    """Boot the production composition with operators provisioned beforehand."""
    if "approver" in operators:
        from tests.cross_plane_support import provision_operator

        provision_operator(
            tmp_path, name="capstone-approver", roles=ROLE_APPROVER, credential=APPROVER_CREDENTIAL
        )
    if "viewer" in operators:
        from tests.cross_plane_support import provision_operator

        provision_operator(tmp_path, name="viewer", roles=ROLE_VIEWER, credential=VIEWER_CREDENTIAL)
    return CrossPlaneComposition(tmp_path, monkeypatch, clock=clock)


def mcp_write(comp: CrossPlaneComposition, path: str, content: str):
    """One genuine write_file call through the real MCP transport."""

    async def operation(session):
        return await session.call_tool("write_file", {"path": path, "content": content})

    return comp.run_mcp_client(operation)


def first_write_requires_approval(comp: CrossPlaneComposition, path: str, content: str) -> str:
    result = mcp_write(comp, path, content)
    payload = structured(result)
    assert result.is_error is True
    assert payload["error"]["code"] == "approval_required"
    return str(payload["error"]["approval_id"])


def list_pending(comp: CrossPlaneComposition, session_token: str) -> list[dict]:
    status, payload = comp.control_request(
        "GET", "/control/v1/approvals?state=PENDING_APPROVAL", token=session_token
    )
    assert status == 200, payload
    assert payload is not None
    return list(payload["approvals"])


def read_content(comp: CrossPlaneComposition, session_token: str, approval_id: str):
    return comp.control_request(
        "GET", f"/control/v1/approvals/{approval_id}/content", token=session_token
    )


def approve(
    comp: CrossPlaneComposition,
    session_token: str,
    approval_id: str,
    *,
    intent_hash: str,
    content_sha256: str,
):
    return comp.control_request(
        "POST",
        f"/control/v1/approvals/{approval_id}/approve",
        token=session_token,
        body={"intent_hash": intent_hash, "content_sha256": content_sha256},
    )


def control_approval_flow(
    comp: CrossPlaneComposition, session_token: str, approval_id: str
) -> tuple[str, str, dict]:
    """The genuine operator decision flow over real control-plane HTTP:
    inspect metadata, read the digest-verified content, approve with exact
    echoes. Returns (permit_id, content_sha256, metadata_row)."""
    pending = list_pending(comp, session_token)
    row = next(r for r in pending if r["approval_id"] == approval_id)
    status, content_payload = read_content(comp, session_token, approval_id)
    assert status == 200, content_payload
    assert content_payload is not None
    assert content_payload["content_sha256"] == str(row["content_sha256"])
    status, payload = approve(
        comp,
        session_token,
        approval_id,
        intent_hash=str(row["intent_hash"]),
        content_sha256=str(row["content_sha256"]),
    )
    assert status == 200, payload
    assert payload is not None
    return str(payload["permit_id"]), str(row["content_sha256"]), row


def run_same_session_write_approve_rewrite(
    comp: CrossPlaneComposition, session_token: str, path: str, content: str
):
    """The documented production workflow, exactly as a real client performs it:
    ONE MCP client session issues the first write (approval required), the
    operator decides over the separate control plane while the session is open,
    and the SAME client session repeats the identical call. Approval binding
    correctly includes the exact session — a repeat from any other session is
    not redemption, by design (invariant 3).
    """

    async def scenario(session):
        first = await session.call_tool("write_file", {"path": path, "content": content})
        first_payload = structured(first)
        assert first.is_error is True
        assert first_payload["error"]["code"] == "approval_required"
        approval_id = str(first_payload["error"]["approval_id"])
        # The operator acts over real HTTP while this very session stays open;
        # to_thread keeps the genuine sync control client byte-for-byte.
        permit_id, content_sha256, row = await asyncio.to_thread(
            control_approval_flow, comp, session_token, approval_id
        )
        repeat = await session.call_tool("write_file", {"path": path, "content": content})
        return first, approval_id, permit_id, row, repeat

    return comp.run_mcp_client(scenario)


# --- the capstone --------------------------------------------------------------


def test_capstone_http_approval_redeems_through_mcp_gateway(tmp_path, monkeypatch):
    """The central M4.7.2 proof: HTTP-granted approval → genuine MCP redemption.

    Every step is real: real production composition, real control HTTP requests,
    real MCP client sessions, real store, real audit chain. The redemption can
    only succeed because both planes share the identical SecretRegistry — the
    permit secret exists nowhere else in the universe.
    """
    comp = boot(tmp_path, monkeypatch)
    with comp:
        session_token = comp.login(APPROVER_CREDENTIAL)

        # Steps 1-6 run as the genuine documented workflow: ONE MCP client
        # session writes, the operator decides over real control HTTP while the
        # session is open, and the SAME session repeats the identical call.
        # Approval binding correctly includes the exact session (invariant 3).
        first, approval_id, permit_id, row, repeat = run_same_session_write_approve_rewrite(
            comp, session_token, "drafts/capstone.txt", CONTENT
        )
        assert uuid.UUID(permit_id)  # a real permit id, not a placeholder

        # Metadata inspection properties, re-verified from the approval row the
        # operator actually saw: both echoes present, never the content itself.
        assert row["state"] == "PENDING_APPROVAL"
        assert row["resource_path"] == "drafts/capstone.txt"
        assert CONTENT not in str(row)
        intent_hash = str(row["intent_hash"])
        content_sha256 = str(row["content_sha256"])
        assert intent_hash.startswith("sha256:")
        assert content_sha256.startswith("sha256:")
        # Independent digest verification of the bytes under review: the
        # documented public construction SHA-256("miku-content/1" || 0x00 ||
        # exact bytes) — domain-separated, no normalization of any kind.
        expected = "sha256:" + hashlib.sha256(b"miku-content/1\x00" + CONTENT.encode()).hexdigest()
        assert content_sha256 == expected

        # Redemption through the genuine gateway execution path succeeded.
        payload = structured(repeat)
        assert repeat.is_error is False, payload
        assert payload["status"] == "ok"
        assert payload["result"] == {"bytes_written": len(CONTENT.encode())}
        assert (
            comp.tmp_path / "workspace" / "drafts" / "capstone.txt"
        ).read_bytes() == CONTENT.encode()

        # 7. The permit reaches the documented terminal state COMMITTED.
        status, permits_payload = comp.control_request(
            "GET", "/control/v1/permits?state=COMMITTED", token=session_token
        )
        assert status == 200, permits_payload
        assert permits_payload is not None
        committed = [p for p in permits_payload["permits"] if p["permit_id"] == permit_id]
        assert len(committed) == 1
        assert committed[0]["state"] == "COMMITTED"

        # 8. Chain health through the genuine operator surface.
        status, control_status = comp.control_request(
            "GET", "/control/v1/status", token=session_token
        )
        assert status == 200
        assert control_status is not None
        assert control_status["store_health"] == "ok"
        assert control_status["audit_head_hash"] is not None

    # 9. Full offline chain verification after shutdown — every event linked.
    from miku.audit.chain import verify_chain
    from miku.storage.database import open_store

    store = open_store(comp.tmp_path / "state")
    try:
        with store.read_tx() as conn:
            verification = verify_chain(conn)
            assert verification.head_hash is not None
            rows = conn.execute(
                "SELECT event_type, payload_mj1 FROM audit_events ORDER BY seq"
            ).fetchall()
    finally:
        store.close()
    event_types = [row[0] for row in rows]
    # The lifecycle produced the documented sequence vocabulary — no invented types.
    assert "approval_requested" in event_types
    assert "approval_granted" in event_types
    assert "permit_issued" in event_types
    assert "permit_reserved" in event_types
    assert "execution_committed" in event_types
    assert "operator_login_succeeded" in event_types
    # Secrets and raw pending contents never appear in any audit payload.
    payloads = chr(10).join(str(row[1]) for row in rows)
    assert CONTENT not in payloads
    assert APPROVER_CREDENTIAL not in payloads
    assert comp.token not in payloads
    assert session_token not in payloads


# --- cross-plane credential isolation -------------------------------------------


def test_mcp_bearer_token_is_not_a_control_credential(tmp_path, monkeypatch):
    """The disjoint credential grammars (D7): the MCP bearer token can never
    authenticate an operator session, and an operator session can never
    authenticate MCP traffic."""
    comp = boot(tmp_path, monkeypatch)
    with comp:
        # MCP bearer presented to the control login: unauthenticated.
        status, payload = comp.control_request(
            "POST", "/control/v1/session", body={"credential": comp.token}
        )
        assert status == 401
        assert payload == {"error": "unauthenticated"}

        # An invalid credential of the right shape: unauthenticated.
        status, _payload = comp.control_request(
            "POST", "/control/v1/session", body={"credential": "op1_" + "X" * 43}
        )
        assert status == 401

        # Operator session presented to the MCP plane: refused transport.
        session_token = comp.login(APPROVER_CREDENTIAL)
        import httpx2

        with httpx2.Client(timeout=5.0, trust_env=False) as client:
            response = client.post(
                comp.mcp_url,
                headers={
                    "Authorization": f"Bearer {session_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "adversary", "version": "0"},
                    },
                },
            )
        assert response.status_code in (401, 403), response.status_code

        # No operator session exists for unauthenticated control requests.
        status, _ = comp.control_request("GET", "/control/v1/approvals")
        assert status == 401


def test_transport_binding_enforced_on_control_plane(tmp_path, monkeypatch):
    """Wrong Host and wrong Origin are refused before routing (spec 10.5)."""
    comp = boot(tmp_path, monkeypatch)
    with comp:
        session_token = comp.login(APPROVER_CREDENTIAL)
        import httpx2

        # Wrong Host header: 421 before anything routes.
        with httpx2.Client(timeout=5.0, trust_env=False) as client:
            response = client.get(
                "http://127.0.0.1:8766/control/v1/status",
                headers={
                    "Authorization": f"Bearer {session_token}",
                    "Host": "evil.example.com",
                },
            )
        assert response.status_code == 421
        assert response.json() == {"error": "invalid_host"}

        # Wrong Origin: 403 before anything routes.
        with httpx2.Client(timeout=5.0, trust_env=False) as client:
            response = client.get(
                "http://127.0.0.1:8766/control/v1/status",
                headers={
                    "Authorization": f"Bearer {session_token}",
                    "Origin": "http://evil.example.com",
                },
            )
        assert response.status_code == 403
        assert response.json() == {"error": "invalid_origin"}


# --- role enforcement ------------------------------------------------------------


def test_viewer_cannot_read_content_or_decide(tmp_path, monkeypatch):
    comp = boot(tmp_path, monkeypatch, operators=("approver", "viewer"))
    with comp:
        viewer_token = comp.login(VIEWER_CREDENTIAL)
        approval_id = first_write_requires_approval(comp, "drafts/roles.txt", CONTENT)

        # Viewer can list metadata (viewer-level surface)...
        pending = list_pending(comp, viewer_token)
        assert any(row["approval_id"] == approval_id for row in pending)

        # ...but never the content under review...
        status, payload = read_content(comp, viewer_token, approval_id)
        assert status == 403
        assert payload == {"error": "forbidden"}

        # ...and never decide.
        status, payload = approve(
            comp,
            viewer_token,
            approval_id,
            intent_hash="sha256:" + "0" * 64,
            content_sha256="sha256:" + "0" * 64,
        )
        assert status == 403
        assert payload == {"error": "forbidden"}

        # Nothing was written; the approval remains genuinely pending.
        assert not (comp.tmp_path / "workspace" / "drafts" / "roles.txt").exists()
        approver_token = comp.login(APPROVER_CREDENTIAL)
        pending = list_pending(comp, approver_token)
        assert any(row["approval_id"] == approval_id for row in pending)


# --- echo and binding enforcement -------------------------------------------------


def test_echo_mismatch_changes_nothing(tmp_path, monkeypatch):
    """A wrong echo is a 409 that changes nothing: no permit, no decision, no write."""
    comp = boot(tmp_path, monkeypatch)
    with comp:
        session_token = comp.login(APPROVER_CREDENTIAL)
        approval_id = first_write_requires_approval(comp, "drafts/echo.txt", CONTENT)
        pending = list_pending(comp, session_token)
        row = next(r for r in pending if r["approval_id"] == approval_id)
        real_intent = str(row["intent_hash"])
        real_content = str(row["content_sha256"])

        wrong = "sha256:" + "f" * 64
        # Wrong intent echo.
        status, payload = approve(
            comp,
            session_token,
            approval_id,
            intent_hash=wrong,
            content_sha256=real_content,
        )
        assert status == 409
        assert payload == {"error": "echo_mismatch"}
        # Wrong content echo.
        status, payload = approve(
            comp,
            session_token,
            approval_id,
            intent_hash=real_intent,
            content_sha256=wrong,
        )
        assert status == 409
        assert payload == {"error": "echo_mismatch"}

        # Nothing changed: still pending, no permit exists, no file written.
        pending_after = list_pending(comp, session_token)
        assert any(r["approval_id"] == approval_id for r in pending_after)
        status, permits = comp.control_request("GET", "/control/v1/permits", token=session_token)
        assert status == 200
        assert permits is not None
        assert permits["permits"] == []
        assert not (comp.tmp_path / "workspace" / "drafts" / "echo.txt").exists()


def test_modified_request_cannot_redeem_approval(tmp_path, monkeypatch):
    """Spec invariant 6: a modified argument or different path never redeems.

    Everything runs in ONE genuine MCP session — the only shape in which a
    repeat can ever be redemption at all.
    """
    comp = boot(tmp_path, monkeypatch)
    with comp:
        session_token = comp.login(APPROVER_CREDENTIAL)

        async def scenario(session):
            first = await session.call_tool(
                "write_file", {"path": "drafts/binding.txt", "content": CONTENT}
            )
            approval_id = str(structured(first)["error"]["approval_id"])
            await asyncio.to_thread(control_approval_flow, comp, session_token, approval_id)
            # Modified content: not redemption — a NEW approval requirement.
            modified = await session.call_tool(
                "write_file", {"path": "drafts/binding.txt", "content": CONTENT + "tampered"}
            )
            # Modified path: same closed behavior.
            modified_path = await session.call_tool(
                "write_file", {"path": "drafts/binding-other.txt", "content": CONTENT}
            )
            # The EXACT original request still redeems — proof the permit was
            # never consumed or damaged by the modified attempts.
            exact = await session.call_tool(
                "write_file", {"path": "drafts/binding.txt", "content": CONTENT}
            )
            return modified, modified_path, exact

        modified, modified_path, exact = comp.run_mcp_client(scenario)
        payload = structured(modified)
        assert modified.is_error is True
        assert payload["error"]["code"] == "approval_required"
        payload = structured(modified_path)
        assert modified_path.is_error is True
        assert payload["error"]["code"] == "approval_required"

        assert exact.is_error is False
        assert (
            comp.tmp_path / "workspace" / "drafts" / "binding.txt"
        ).read_bytes() == CONTENT.encode()
        assert not (comp.tmp_path / "workspace" / "drafts" / "binding-other.txt").exists()


def test_replay_after_commit_is_new_approval_without_reexecution(tmp_path, monkeypatch):
    """Documented semantics (EXECUTION_PERMITS.md 73-80): after a terminal permit,
    an identical repeat creates a NEW approval a human must decide — never a
    re-execution and never a silent success."""
    comp = boot(tmp_path, monkeypatch)
    with comp:
        session_token = comp.login(APPROVER_CREDENTIAL)

        async def scenario(session):
            first = await session.call_tool(
                "write_file", {"path": "drafts/replay.txt", "content": CONTENT}
            )
            approval_id = str(structured(first)["error"]["approval_id"])
            await asyncio.to_thread(control_approval_flow, comp, session_token, approval_id)
            redeem = await session.call_tool(
                "write_file", {"path": "drafts/replay.txt", "content": CONTENT}
            )
            replay = await session.call_tool(
                "write_file", {"path": "drafts/replay.txt", "content": CONTENT}
            )
            return approval_id, redeem, replay

        approval_id, redeem, replay = comp.run_mcp_client(scenario)
        assert redeem.is_error is False
        written = (comp.tmp_path / "workspace" / "drafts" / "replay.txt").read_bytes()
        assert written == CONTENT.encode()

        # The replay: approval_required again — the permit is terminal.
        payload = structured(replay)
        assert replay.is_error is True
        assert payload["error"]["code"] == "approval_required"
        replay_approval = str(payload["error"]["approval_id"])
        assert replay_approval != approval_id  # a genuinely new approval row

        # No re-execution happened: content and bytes exactly as committed.
        assert (comp.tmp_path / "workspace" / "drafts" / "replay.txt").read_bytes() == written


def test_rejected_write_never_redeems(tmp_path, monkeypatch):
    """The negative decision path over real HTTP: reject with echoes + reason."""
    comp = boot(tmp_path, monkeypatch)
    with comp:
        session_token = comp.login(APPROVER_CREDENTIAL)
        approval_id = first_write_requires_approval(comp, "drafts/rejected.txt", CONTENT)
        pending = list_pending(comp, session_token)
        row = next(r for r in pending if r["approval_id"] == approval_id)
        status, payload = comp.control_request(
            "POST",
            f"/control/v1/approvals/{approval_id}/reject",
            token=session_token,
            body={
                "intent_hash": str(row["intent_hash"]),
                "content_sha256": str(row["content_sha256"]),
                "reason_code": "content_unsafe",
            },
        )
        assert status == 200, payload

        # The repeat never redeems: rejected approvals issue no permits.
        repeat = mcp_write(comp, "drafts/rejected.txt", CONTENT)
        payload = structured(repeat)
        assert repeat.is_error is True
        assert payload["error"]["code"] == "approval_required"
        assert not (comp.tmp_path / "workspace" / "drafts" / "rejected.txt").exists()


def test_expired_approval_cannot_be_approved(tmp_path, monkeypatch):
    """Past the 240 s approval TTL, the genuine HTTP transition refuses closed.

    Uses the production open_store clock seam — internal, fail-closed, and
    unavailable through any production configuration or network interface.
    """
    from tests.storage.support import Clock

    clock = Clock()
    comp = boot(tmp_path, monkeypatch, clock=clock)
    with comp:
        session_token = comp.login(APPROVER_CREDENTIAL)
        approval_id = first_write_requires_approval(comp, "drafts/stale.txt", CONTENT)
        clock.advance(241_000)  # past the 240 s approval TTL
        pending = list_pending(comp, session_token)
        row = next((r for r in pending if r["approval_id"] == approval_id), None)
        # Whether or not the row still lists as pending, the decision itself
        # must refuse: the TTL is enforced inside the genuine transition.
        status, payload = comp.control_request(
            "POST",
            f"/control/v1/approvals/{approval_id}/approve",
            token=session_token,
            body={
                "intent_hash": str(row["intent_hash"]) if row else "sha256:" + "0" * 64,
                "content_sha256": str(row["content_sha256"]) if row else "sha256:" + "0" * 64,
            },
        )
        # The genuine transition lazily expires the row before any echo check —
        # the exact closed outcome is approval_expired, nothing else.
        assert status == 409, payload
        assert payload == {"error": "approval_expired"}
        # No permit, no write — ever.
        assert not (comp.tmp_path / "workspace" / "drafts" / "stale.txt").exists()
        repeat = mcp_write(comp, "drafts/stale.txt", CONTENT)
        assert structured(repeat)["error"]["code"] == "approval_required"


# --- shared-registry regression proof ---------------------------------------------


def test_exactly_one_registry_exists_and_redemption_proves_sharing(tmp_path, monkeypatch):
    """The behavioral registry proof: if production accidentally constructed a
    second registry for either plane, the HTTP approval's permit secret would
    be invisible to the gateway redemption path and this test's redemption
    would fail closed. Construction is counted: exactly one registry per boot.
    """
    constructions: list[SecretRegistry] = []
    real_init = SecretRegistry.__init__

    def counting_init(self):
        constructions.append(self)
        real_init(self)

    monkeypatch.setattr(SecretRegistry, "__init__", counting_init)
    comp = boot(tmp_path, monkeypatch)
    with comp:
        session_token = comp.login(APPROVER_CREDENTIAL)

        async def scenario(session):
            first = await session.call_tool(
                "write_file", {"path": "drafts/registry.txt", "content": CONTENT}
            )
            approval_id = str(structured(first)["error"]["approval_id"])
            await asyncio.to_thread(control_approval_flow, comp, session_token, approval_id)
            # The redemption itself is the behavioral proof: the gateway read the
            # secret the control plane's approval transition wrote — one registry.
            redeem = await session.call_tool(
                "write_file", {"path": "drafts/registry.txt", "content": CONTENT}
            )
            replay = await session.call_tool(
                "write_file", {"path": "drafts/registry.txt", "content": CONTENT}
            )
            return redeem, replay

        redeem, replay = comp.run_mcp_client(scenario)
        assert redeem.is_error is False
        assert (comp.tmp_path / "workspace" / "drafts" / "registry.txt").exists()

        # Double redemption impossible: the repeat creates a new approval, and
        # exactly one registry was ever constructed for this composition.
        assert structured(replay)["error"]["code"] == "approval_required"
    assert len(constructions) == 1, f"registries constructed: {len(constructions)}"
