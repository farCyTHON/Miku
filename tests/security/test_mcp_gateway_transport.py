import asyncio
import json

import httpx2

from tests.conftest import GatewayCase, gateway_case

INITIALIZE_BODY = json.dumps(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "transport-test", "version": "0"},
        },
    },
    separators=(",", ":"),
).encode()


def raw_post(
    case: GatewayCase,
    body: bytes = INITIALIZE_BODY,
    *,
    headers: dict[str, str] | None = None,
) -> httpx2.Response:
    async def runner() -> httpx2.Response:
        base_headers = {
            "Authorization": f"Bearer {case.token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if headers:
            base_headers.update(headers)
        async with httpx2.AsyncClient(timeout=5.0, trust_env=False) as client:
            return await client.post(case.running.url, content=body, headers=base_headers)

    return asyncio.run(runner())


def test_valid_loopback_initialize_and_valid_origin_are_accepted(tmp_path):
    with gateway_case(tmp_path) as case:
        response = raw_post(case)
        assert response.status_code == 200
        assert b"miku-gateway" in response.content

        origin = f"http://127.0.0.1:{case.settings.port}"
        response = raw_post(case, headers={"Origin": origin})
        assert response.status_code == 200


def test_missing_and_invalid_bearer_tokens_receive_401(tmp_path):
    with gateway_case(tmp_path) as case:
        response = raw_post(case, headers={"Authorization": ""})
        assert response.status_code == 401
        response = raw_post(case, headers={"Authorization": "Bearer wrong-token"})
        assert response.status_code == 401
        assert case.token not in response.text


def test_invalid_origin_is_rejected_with_403(tmp_path):
    with gateway_case(tmp_path) as case:
        response = raw_post(case, headers={"Origin": "http://evil.example"})
        assert response.status_code == 403
        assert response.text == "Invalid Origin header"


def test_invalid_host_is_rejected(tmp_path):
    with gateway_case(tmp_path) as case:
        for host in ("evil.example", "127.0.0.1", "localhost"):
            response = raw_post(case, headers={"Host": host})
            assert response.status_code == 421
            assert response.text == "Invalid Host header"


def test_oversized_request_body_is_rejected_before_dispatch(tmp_path):
    with gateway_case(tmp_path, max_request_bytes=2048) as case:
        response = raw_post(case, body=b" " * 2049)
        assert response.status_code == 413
        assert response.text == "Request body too large"


def test_malformed_json_transport_error_is_closed(tmp_path):
    with gateway_case(tmp_path) as case:
        response = raw_post(case, body=b'{"jsonrpc":"2.0",')
        assert response.status_code == 400
        assert case.token not in response.text
        assert "Traceback" not in response.text


def test_non_json_post_content_type_is_rejected(tmp_path):
    with gateway_case(tmp_path) as case:
        response = raw_post(case, headers={"Content-Type": "text/plain"})
        assert response.status_code == 400
        assert response.text == "Invalid Content-Type header"


def test_fabricated_session_id_is_rejected_before_tool_dispatch(tmp_path):
    with gateway_case(tmp_path, permitting_policy=True) as case:
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"path": "."}},
            },
            separators=(",", ":"),
        ).encode()
        response = raw_post(case, body, headers={"Mcp-Session-Id": "0" * 32})
        assert response.status_code == 404
        assert case.policy is not None
        assert case.policy.calls == []


def raw_socket_status(case: GatewayCase, authorization: bytes | None) -> tuple[bytes, bytes]:
    """Send bytes httpx2 refuses to encode (non-ASCII headers) over a raw socket."""
    import socket

    port = case.settings.port
    lines = [
        b"POST /mcp HTTP/1.1",
        b"Host: 127.0.0.1:" + str(port).encode(),
        b"Content-Type: application/json",
        b"Accept: application/json, text/event-stream",
        b"Content-Length: " + str(len(INITIALIZE_BODY)).encode(),
        b"Connection: close",
    ]
    if authorization is not None:
        lines.append(b"Authorization: " + authorization)
    request = b"\r\n".join(lines) + b"\r\n\r\n" + INITIALIZE_BODY
    data = b""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(request)
        while chunk := connection.recv(4096):
            data += chunk
    status_line, _, rest = data.partition(b"\r\n")
    return status_line, rest


def test_non_ascii_bearer_tokens_receive_401_not_500(tmp_path):
    with gateway_case(tmp_path) as case:
        for token in (
            ("\u00e9" * 43).encode("latin-1"),
            ("\u00e9" * 43).encode("utf-8"),
            case.token.encode() + "\u00e9".encode("latin-1"),
            case.token[:20].encode() + "\u2603".encode("utf-8") + case.token[20:].encode(),
        ):
            status_line, rest = raw_socket_status(case, b"Bearer " + token)
            assert status_line.startswith(b"HTTP/1.1 401"), status_line
            assert case.token.encode() not in rest
            assert b"Traceback" not in rest and b"TypeError" not in rest


def test_raw_socket_valid_and_missing_tokens(tmp_path):
    with gateway_case(tmp_path) as case:
        status_line, _ = raw_socket_status(case, b"Bearer " + case.token.encode())
        assert status_line.startswith(b"HTTP/1.1 200")
        status_line, _ = raw_socket_status(case, None)
        assert status_line.startswith(b"HTTP/1.1 401")


def test_whitespace_and_unsupported_bearer_characters_receive_401(tmp_path):
    # Trailing whitespace is optional whitespace that HTTP strips from field values,
    # so it is covered by the verifier unit tests rather than over the wire.
    with gateway_case(tmp_path) as case:
        for value in (
            f"Bearer  {case.token}",
            f"Bearer {case.token}=",
            f"Bearer {case.token}+",
            f"Bearer {case.token}\t{case.token}",
            f"Bearer {case.token[:10]}.{case.token[10:]}",
            f"Bearer {case.token[:10]} {case.token[10:]}",
            "Bearer " + "x" * 600,
            "Bearer",
            f"Basic {case.token}",
        ):
            status_line, rest = raw_socket_status(case, value.encode("ascii"))
            assert status_line.startswith(b"HTTP/1.1 401"), value
            assert case.token.encode() not in rest
        assert raw_post(case).status_code == 200
