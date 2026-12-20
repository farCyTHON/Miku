"""Milestone 3.3: the local bearer-token grammar and verifier never raise on bad input."""

import asyncio
import hmac
from secrets import token_urlsafe

import pytest
from pydantic import SecretStr, ValidationError

from miku.config import ConfigurationError, Settings, is_bearer_token_syntax, load_settings
from miku.gateway.server import LocalBearerTokenVerifier
from tests.windows_acl_support import write_private_config

VALID = "Abcdefghijklmnop_qrstuvwxyz-0123456789"  # 38 URL-safe chars, many distinct

INVALID_TOKENS = [
    "\u00e9" * 40,  # non-ASCII (Latin-1)
    VALID + "\u00e9",  # non-ASCII suffix
    VALID + "\u2603",  # non-ASCII (BMP symbol)
    VALID[:20] + "\uff21" + VALID[20:],  # fullwidth "A"
    VALID + " ",  # trailing space
    " " + VALID,  # leading space
    VALID[:10] + " " + VALID[10:],  # inner space
    VALID + "\t",
    VALID + "\n",
    VALID + "\x00",
    VALID + "=",  # Base64 padding is not produced by token_urlsafe
    VALID + "+",
    VALID + "/",
    VALID + ".",
    VALID + "~",
    VALID + '"',
    "a1b2c3d4e5f6g7h8i9j0" * 1 + "k" * 11,  # 31 chars: too short
    "aB3_-" * 103,  # 515 chars: too long
    "",
]


def settings(tmp_path, token):
    return Settings(
        workspace_root=tmp_path / "workspace", state_dir=tmp_path / "state", mcp_bearer_token=token
    )


def verify(verifier: LocalBearerTokenVerifier, token: object):
    return asyncio.run(verifier.verify_token(token))  # type: ignore[arg-type]


def make_verifier(token: str = VALID) -> LocalBearerTokenVerifier:
    return LocalBearerTokenVerifier(
        SecretStr(token), agent_id="test-agent", resource="http://127.0.0.1:8765/mcp"
    )


@pytest.mark.parametrize("size", [24, 32, 64, 256])
def test_generated_tokens_are_accepted(tmp_path, size):
    token = token_urlsafe(size)
    assert is_bearer_token_syntax(token)
    assert settings(tmp_path, token).mcp_bearer_token is not None


def test_documented_example_token_is_accepted(tmp_path):
    settings(tmp_path, "replace-with-at-least-32-nonrepetitive-characters")


@pytest.mark.parametrize("token", INVALID_TOKENS)
def test_configured_tokens_outside_the_grammar_are_rejected(tmp_path, token):
    assert not is_bearer_token_syntax(token)
    with pytest.raises(ValidationError) as error:
        settings(tmp_path, token)
    if token:
        assert token not in str(error.value)


def test_non_ascii_configured_token_fails_startup_without_echo(tmp_path):
    token = "\u00e9" * 20 + VALID
    config = tmp_path / "miku.toml"
    write_private_config(
        config,
        f'workspace_root = "w"\nstate_dir = "s"\nmcp_bearer_token = "{token}"\n',
    )
    with pytest.raises(ConfigurationError) as error:
        load_settings(config)
    assert token not in str(error.value)
    assert str(error.value) == "Configuration is unavailable or invalid"


def test_grammar_valid_but_repetitive_token_is_still_rejected(tmp_path):
    with pytest.raises(ValidationError, match="non-repetitive"):
        settings(tmp_path, "ab" * 20)


@pytest.mark.parametrize("value", [None, 123, b"x" * 40, ["x"]])
def test_non_string_values_are_not_tokens(value):
    assert not is_bearer_token_syntax(value)


def test_verifier_accepts_only_the_exact_valid_token():
    verifier = make_verifier()
    token = verify(verifier, VALID)
    assert token is not None
    assert token.client_id == "test-agent"
    assert token.subject == "test-agent"
    assert verify(verifier, VALID[:-1] + ("a" if VALID[-1] != "a" else "b")) is None
    assert verify(verifier, token_urlsafe(32)) is None


@pytest.mark.parametrize("candidate", [*INVALID_TOKENS, None, 7, b"bytes"])
def test_malformed_candidates_are_rejected_without_comparison(monkeypatch, candidate):
    def forbidden(*args, **kwargs):
        pytest.fail("malformed bearer input reached hmac.compare_digest")

    monkeypatch.setattr(hmac, "compare_digest", forbidden)
    assert verify(make_verifier(), candidate) is None


def test_valid_candidates_use_constant_time_byte_comparison(monkeypatch):
    seen: list[tuple[object, object]] = []
    real = hmac.compare_digest

    def record(a, b):
        seen.append((a, b))
        return real(a, b)

    monkeypatch.setattr(hmac, "compare_digest", record)
    assert verify(make_verifier(), VALID) is not None
    assert verify(make_verifier(), token_urlsafe(32)) is None
    assert len(seen) == 2
    assert all(isinstance(a, bytes) and isinstance(b, bytes) for a, b in seen)


def test_verifier_refuses_a_malformed_configured_token():
    with pytest.raises(ConfigurationError):
        make_verifier("\u00e9" * 40)
