"""F4 regression: chunked bodies are size-capped while streaming, not after.

An instrumented ASGI receive channel proves the application stops consuming
the moment the accumulated bytes cross 64 KiB — the pre-remediation code read
``await request.body()`` in full first, so a chunked stream could buffer
unboundedly. No sleeps, no real listener needed: the ASGI contract is exact.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from miku.control_api.app import MAX_BODY_BYTES, create_control_app, validate_loopback_binding
from tests.control.support import composition


@pytest.fixture()
def app(tmp_path):
    case, boot, registry, service, credentials = composition(tmp_path)
    application = create_control_app(case.store, boot, registry, port=18766)
    yield application
    case.close()


def _run_asgi(app, *, chunks: list[bytes], headers: list[tuple[bytes, bytes]], path: str):
    """Drive the app over a scripted receive channel. Returns (status, consumed)
    where consumed counts how many body messages the app pulled before responding."""
    consumed = {"count": 0}
    messages = [{"type": "http.request", "body": chunk, "more_body": True} for chunk in chunks]
    if messages:
        messages[-1]["more_body"] = False
    else:
        messages.append({"type": "http.request", "body": b"", "more_body": False})
    index = {"i": 0}
    status: dict[str, int] = {}

    async def receive():
        if index["i"] < len(messages):
            message = messages[index["i"]]
            index["i"] += 1
            consumed["count"] = index["i"]
            return message
        return {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            status["code"] = message["status"]

    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": headers,
        "app": app,
    }
    # starlette handlers reach for request.app.state.ctx
    asyncio.run(app(scope, receive, send))
    return status.get("code"), consumed["count"], len(messages)


def _json_headers(**extra: bytes) -> list[tuple[bytes, bytes]]:
    base = [(b"content-type", b"application/json")]
    base.extend((k.encode(), v) for k, v in extra.items())
    return base


def test_body_below_limit_accepted(app):
    payload = json.dumps({"credential": "x"}).encode()
    code, consumed, total = _run_asgi(
        app, chunks=[payload], headers=_json_headers(), path="/control/v1/session"
    )
    assert code in (400, 401)  # parsed far enough to reject the credential itself
    assert consumed == total == 1


def test_body_exactly_at_limit_processed(app):
    overhead = len(json.dumps({"credential": ""}).encode())
    filler = "a" * (MAX_BODY_BYTES - overhead)
    payload = json.dumps({"credential": filler}).encode()
    assert len(payload) == MAX_BODY_BYTES
    code, consumed, total = _run_asgi(
        app, chunks=[payload], headers=_json_headers(), path="/control/v1/session"
    )
    assert code in (400, 401)  # accepted as a body, rejected as a credential
    assert consumed == total


def test_oversize_content_length_rejected_before_any_read(app):
    headers = _json_headers(**{b"content-length".decode(): str(MAX_BODY_BYTES + 1).encode()})
    code, consumed, total = _run_asgi(
        app, chunks=[b"x" * (MAX_BODY_BYTES + 1)], headers=headers, path="/control/v1/session"
    )
    assert code == 413
    assert consumed == 0, "content-length pre-check must fire before consuming any chunk"


def test_chunked_oversize_aborts_mid_stream(app):
    """The decisive regression test: ten 16 KiB chunks = 160 KiB total. The app
    must stop consuming right after the chunk that crosses 64 KiB (chunk 5),
    never buffering the rest."""
    chunk = b"x" * 16384
    chunks = [chunk] * 10
    code, consumed, total = _run_asgi(
        app, chunks=chunks, headers=_json_headers(), path="/control/v1/session"
    )
    assert code == 413
    assert total == 10
    assert consumed == 5, f"expected abort after 5 chunks (64+16 KiB), consumed {consumed}"
    assert consumed < total, "the full body must never be consumed"


def test_chunked_crossing_in_later_chunk(app):
    small = b"x" * 1024
    chunks = [small] * 64 + [b"y" * 100]  # exactly 64 KiB then 100 more bytes
    code, consumed, total = _run_asgi(
        app, chunks=chunks, headers=_json_headers(), path="/control/v1/session"
    )
    assert code == 413
    assert consumed == 65  # all 64 small chunks plus the crossing one, no more


def test_malformed_json_rejected(app):
    code, consumed, total = _run_asgi(
        app, chunks=[b"{not json"], headers=_json_headers(), path="/control/v1/session"
    )
    assert code == 400


def test_non_json_content_type_rejected_without_consumption(app):
    headers = [(b"content-type", b"text/plain")]
    code, consumed, total = _run_asgi(
        app, chunks=[b"x" * 100], headers=headers, path="/control/v1/session"
    )
    assert code == 415
    assert consumed == 0


def test_disconnect_mid_stream_is_closed_error(app):
    messages_sent = {"count": 0}

    async def receive():
        messages_sent["count"] += 1
        if messages_sent["count"] == 1:
            return {"type": "http.request", "body": b'{"credential": "par', "more_body": True}
        return {"type": "http.disconnect"}

    status: dict[str, int] = {}

    async def send(message):
        if message["type"] == "http.response.start":
            status["code"] = message["status"]

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/control/v1/session",
        "headers": [(b"content-type", b"application/json")],
        "app": app,
    }
    asyncio.run(app(scope, receive, send))
    assert status.get("code") == 400


def test_validate_loopback_binding_still_strict():
    assert validate_loopback_binding("127.0.0.1") == "127.0.0.1"
    with pytest.raises(ValueError):
        validate_loopback_binding("0.0.0.0")
