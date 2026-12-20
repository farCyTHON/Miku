"""Explicit TOML configuration with sanitized failures and no filesystem writes."""

import re
import tomllib
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator

from miku.domain.models import Identifier, StrictModel

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

BEARER_TOKEN_MIN_LENGTH = 32
BEARER_TOKEN_MAX_LENGTH = 512
BEARER_TOKEN_MIN_DISTINCT = 16
_BEARER_TOKEN = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)


def is_bearer_token_syntax(value: object) -> bool:
    """Return True only for a string in Miku's local bearer-token grammar.

    Security-sensitive (M3.3). The grammar is the URL-safe Base64 alphabet
    ``[A-Za-z0-9_-]`` with length ``BEARER_TOKEN_MIN_LENGTH`` to
    ``BEARER_TOKEN_MAX_LENGTH``: exactly what ``secrets.token_urlsafe(n)``
    produces (``token_urlsafe(32)`` yields 43 characters). It is a subset of the
    RFC 6750 ``b64token`` syntax, so it is safe in an ``Authorization`` header,
    and it is ASCII-only, so ``hmac.compare_digest`` can always compare two
    accepted values. This checks syntax only; it says nothing about secrecy.
    """
    return (
        isinstance(value, str)
        and BEARER_TOKEN_MIN_LENGTH <= len(value) <= BEARER_TOKEN_MAX_LENGTH
        and _BEARER_TOKEN.fullmatch(value) is not None
    )


class ConfigurationError(ValueError):
    """The configuration is unavailable or invalid; contains no raw input."""


class Settings(StrictModel):
    """Validated settings; filesystem confinement is a separate future boundary."""

    host: Literal["127.0.0.1"] = "127.0.0.1"
    port: Annotated[int, Field(ge=1024, le=65535)] = 8765
    log_level: LogLevel = "INFO"
    gateway_id: Identifier = "miku-local"
    workspace_id: Identifier = "demo-workspace"
    agent_id: Identifier = "demo-agent"
    workspace_root: Path = Field(default_factory=lambda: Path.cwd() / ".miku-data" / "workspace")
    state_dir: Path = Field(default_factory=lambda: Path.cwd() / ".miku-data" / "state")
    mcp_bearer_token: SecretStr | None = Field(default=None, repr=False)
    mcp_max_request_bytes: Annotated[int, Field(ge=1024, le=1_500_000)] = 1_200_000
    mcp_execution_timeout_seconds: Annotated[int, Field(ge=1, le=30)] = 5
    policy_policies_path: Path | None = None
    policy_schema_path: Path | None = None

    @field_validator("mcp_bearer_token")
    @classmethod
    def validate_bearer_token(cls, value: SecretStr | None) -> SecretStr | None:
        """Require a well-formed, non-repetitive local bearer token when MCP is configured.

        The token must satisfy ``is_bearer_token_syntax`` and contain at least
        ``BEARER_TOKEN_MIN_DISTINCT`` distinct characters. These are format
        checks, not proof of entropy; generate it with ``secrets.token_urlsafe(32)``.
        The error message never includes the token.
        """
        if value is not None:
            secret = value.get_secret_value()
            if not is_bearer_token_syntax(secret):
                raise ValueError(
                    "MCP bearer tokens must be 32-512 URL-safe characters [A-Za-z0-9_-]"
                )
            if len(set(secret)) < BEARER_TOKEN_MIN_DISTINCT:
                raise ValueError("MCP bearer tokens must be long and non-repetitive")
        return value

    @model_validator(mode="after")
    def validate_locations(self) -> Self:
        """Require absolute, disjoint data locations without creating them."""
        if not self.workspace_root.is_absolute() or not self.state_dir.is_absolute():
            raise ValueError("Configured data locations must be absolute")
        workspace = self.workspace_root.resolve()
        state = self.state_dir.resolve()
        if workspace.parent == workspace or state.parent == state:
            raise ValueError("A filesystem root cannot be a data location")
        if workspace.is_relative_to(state) or state.is_relative_to(workspace):
            raise ValueError("Workspace and state locations must not overlap")
        return self

    @model_validator(mode="after")
    def validate_policy_configuration(self) -> Self:
        """Require complete, consistent, absolute policy paths when configured.

        M4.6.1: these fields are inert configuration data only. Nothing in this
        milestone loads them into an engine or changes the deny-all composition.
        A schema path without a policies path is meaningless — the packaged
        schema is the default precisely so that only the policies file decides
        enablement — so partial configuration is rejected rather than guessed.
        """
        policies = self.policy_policies_path
        schema = self.policy_schema_path
        if schema is not None and policies is None:
            raise ValueError("A policy schema path requires a policies path")
        for candidate in (policies, schema):
            if candidate is not None and not candidate.is_absolute():
                raise ValueError("Configured policy locations must be absolute")
        if policies is not None and schema is not None and policies == schema:
            raise ValueError("Policy schema and policies must be distinct files")
        if policies is not None:
            workspace = self.workspace_root.resolve()
            state = self.state_dir.resolve()
            for candidate in (policies, schema):
                if candidate is None:
                    continue
                resolved = candidate.resolve()
                if resolved.is_relative_to(workspace) or resolved.is_relative_to(state):
                    raise ValueError("Policy files must not lie inside data locations")
        return self


def load_settings(path: Path | None = None) -> Settings:
    """Load explicit TOML, resolving relative locations against its parent.

    No environment variables or implicit config files are loaded. Any parse,
    validation, or filesystem error prevents startup without echoing raw input.
    """
    try:
        if path is None:
            return Settings()
        config_path = path.resolve()
        with config_path.open("rb") as source:
            values = tomllib.load(source)
        for field in ("workspace_root", "state_dir", "policy_policies_path", "policy_schema_path"):
            if field in values:
                value = values[field]
                if not isinstance(value, str) or not value:
                    raise ValueError("Data locations must be non-empty strings")
                location = Path(value)
                if not location.is_absolute():
                    location = config_path.parent / location
                # Preserve links/components for the native workspace opener to reject.
                # Resolving here would silently turn a junction into its outside target.
                values[field] = location
        return Settings.model_validate(values)
    except (OSError, ValueError, RuntimeError, ValidationError):
        raise ConfigurationError("Configuration is unavailable or invalid") from None
