"""Upstream dependency probes. The Miku Cedar adapter is tested in tests/unit and tests/security."""

import asyncio
import inspect
from importlib.metadata import version

import pytest


def test_official_mcp_v2_imports_and_transport_signature():
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    from mcp.server import MCPServer
    from mcp.server.mcpserver import Context

    assert version("mcp") == "2.3.0"
    assert Client is not None
    assert Context is not None
    assert "http_client" in inspect.signature(streamable_http_client).parameters
    assert "host" not in inspect.signature(MCPServer).parameters
    assert "transport_security" in inspect.signature(MCPServer.streamable_http_app).parameters


def test_textual_headless_lifecycle():
    from textual.app import App

    async def probe():
        app = App()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            assert app.size.width == 80
            assert app.size.height == 24

    assert version("textual") == "8.2.8"
    asyncio.run(probe())


@pytest.fixture
def cedar_request():
    return {
        "principal": 'User::"alice"',
        "action": 'Action::"read"',
        "resource": 'Document::"notes"',
        "context": {},
    }


@pytest.fixture
def cedar_schema():
    return {
        "": {
            "entityTypes": {"User": {}, "Document": {}},
            "actions": {
                "read": {
                    "appliesTo": {
                        "principalTypes": ["User"],
                        "resourceTypes": ["Document"],
                        "context": {"type": "Record", "attributes": {}},
                    }
                }
            },
        }
    }


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        ("permit(principal, action, resource);", "Allow"),
        ("", "Deny"),
        (
            "permit(principal, action, resource); forbid(principal, action, resource);",
            "Deny",
        ),
    ],
)
def test_cedar_native_evaluation(cedar_request, policy, expected):
    from cedarpy import Decision, is_authorized

    assert version("cedarpy") == "4.12.2"
    result = is_authorized(cedar_request, policy, [])
    assert result.decision == getattr(Decision, expected)
    assert not result.diagnostics.errors


def test_cedar_schema_validation(cedar_request, cedar_schema):
    from cedarpy import Decision, is_authorized, validate_policies

    policy = "permit(principal, action, resource);"
    assert validate_policies(policy, cedar_schema).validation_passed
    result = is_authorized(cedar_request, policy, [], schema=cedar_schema)
    assert result.decision == Decision.Allow
    assert not result.diagnostics.errors


@pytest.mark.parametrize("failure", ["policy", "schema"])
def test_cedar_invalid_input_does_not_authorize(cedar_request, failure):
    from cedarpy import Decision, is_authorized

    policy = "invalid cedar" if failure == "policy" else "permit(principal, action, resource);"
    schema = "invalid schema" if failure == "schema" else None
    result = is_authorized(cedar_request, policy, [], schema=schema)
    assert result.decision != Decision.Allow
    assert result.diagnostics.errors


def test_cedar_missing_context_reports_evaluation_error(cedar_request):
    from cedarpy import Decision, is_authorized

    result = is_authorized(
        cedar_request,
        "permit(principal, action, resource) when { context.missing };",
        [],
    )
    assert result.decision != Decision.Allow
    assert result.diagnostics.errors


def test_cedar_can_return_allow_alongside_diagnostics(cedar_request):
    """The future adapter must deny on errors even when another policy permits."""
    from cedarpy import Decision, is_authorized

    result = is_authorized(
        cedar_request,
        "permit(principal, action, resource);"
        "permit(principal, action, resource) when { context.missing };",
        [],
    )
    assert result.decision == Decision.Allow
    assert result.diagnostics.errors
