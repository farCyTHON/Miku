"""Explicit TOML configuration with sanitized failures and no filesystem writes."""

import os
import re
import stat
import tomllib
from pathlib import Path
from typing import Annotated, Any, Final, Literal, Self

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


MAX_CONFIG_FILE_BYTES: Final = 64 * 1024

ConfigFileFailure = Literal[
    "config_file_missing",
    "config_file_type",
    "config_file_reparse",
    "config_file_permissions",
    "config_file_size",
    "config_file_substituted",
    "config_file_unreadable",
]


class ConfigurationError(ValueError):
    """The configuration is unavailable or invalid; contains no raw input.

    ``code`` is set only for a configuration *file* that failed its security
    validation. It is a closed diagnostic for the operator's log; like the
    message, it never carries the path, the token or any file content.
    """

    def __init__(self, message: str, *, code: ConfigFileFailure | None = None) -> None:
        self.code = code
        super().__init__(message)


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


def _settings_from_values(values: dict[str, Any], base: Path) -> Settings:
    """Validate parsed TOML, resolving relative locations against ``base``."""
    for field in ("workspace_root", "state_dir", "policy_policies_path", "policy_schema_path"):
        if field in values:
            value = values[field]
            if not isinstance(value, str) or not value:
                raise ValueError("Data locations must be non-empty strings")
            location = Path(value)
            if not location.is_absolute():
                location = base / location
            # Preserve links/components for the native workspace opener to reject.
            # Resolving here would silently turn a junction into its outside target.
            values[field] = location
    return Settings.model_validate(values)


def load_settings(path: Path | None = None) -> Settings:
    """Load explicit TOML, resolving relative locations against its parent.

    No environment variables or implicit config files are loaded. Any parse,
    validation, or filesystem error prevents startup without echoing raw input.

    This loader does not check who else can read the file. ``miku-server``
    must use ``load_private_settings`` instead (ADR-058, AUD-06).
    """
    try:
        if path is None:
            return Settings()
        config_path = path.resolve()
        with config_path.open("rb") as source:
            values = tomllib.load(source)
        return _settings_from_values(values, config_path.parent)
    except (OSError, ValueError, RuntimeError, ValidationError):
        raise ConfigurationError("Configuration is unavailable or invalid") from None


def _config_failure(code: ConfigFileFailure) -> ConfigurationError:
    return ConfigurationError("Configuration is unavailable or invalid", code=code)


def _lstat(path: Path) -> os.stat_result:
    return os.lstat(path)


def _is_reparse(info: os.stat_result) -> bool:
    """Any reparse point — symlink, junction or other; unprovable fails closed."""
    attributes = getattr(info, "st_file_attributes", None)
    if attributes is None:
        return True
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _is_private(path: Path) -> bool:
    """Owner and every DACL entry are the user, SYSTEM or Administrators."""
    try:
        from miku.storage._win32 import acl_is_owner_only
    except Exception:
        return False
    return acl_is_owner_only(path)


def read_private_config_bytes(path: Path) -> bytes:
    """Read a configuration file only if nobody else can, exactly once.

    Security-sensitive (AUD-06). The file holds the MCP bearer token, so it is
    held to the rule already applied to policy files and the state directory.
    The sequence mirrors ``miku.policy.bundle_files``:

    1. the path itself — never a resolved target — must name a regular file
       that is not a reparse point;
    2. its owner and every DACL entry must be the current user, SYSTEM or
       Administrators;
    3. one open, one bounded read;
    4. while the handle is still open, the opened object must be the object
       validated in steps 1–2, the path must still name it, and it must still
       pass the permission check.

    Nothing from the file is parsed or trusted before step 4 passes. Residual,
    shared with policy files: the permission check is by path, so it describes
    the object at check time; the identity comparison closes substitution
    inside this sequence, not tampering by a same-user process before it.
    """
    if not isinstance(path, Path) or not path.is_absolute():
        raise _config_failure("config_file_unreadable")
    try:
        before = _lstat(path)
    except FileNotFoundError:
        raise _config_failure("config_file_missing") from None
    except OSError:
        raise _config_failure("config_file_unreadable") from None
    if _is_reparse(before):
        raise _config_failure("config_file_reparse")
    if not stat.S_ISREG(before.st_mode):
        raise _config_failure("config_file_type")
    if not _is_private(path):
        raise _config_failure("config_file_permissions")
    try:
        source = path.open("rb")
    except OSError:
        raise _config_failure("config_file_unreadable") from None
    with source:
        try:
            data = source.read(MAX_CONFIG_FILE_BYTES + 1)
            opened = os.fstat(source.fileno())
        except OSError:
            raise _config_failure("config_file_unreadable") from None
        if len(data) > MAX_CONFIG_FILE_BYTES:
            raise _config_failure("config_file_size")
        if opened.st_dev != before.st_dev or opened.st_ino != before.st_ino:
            raise _config_failure("config_file_substituted")
        try:
            after = _lstat(path)
        except OSError:
            raise _config_failure("config_file_substituted") from None
        if (
            not stat.S_ISREG(after.st_mode)
            or _is_reparse(after)
            or after.st_dev != opened.st_dev
            or after.st_ino != opened.st_ino
        ):
            raise _config_failure("config_file_substituted")
        if not _is_private(path):
            raise _config_failure("config_file_permissions")
    return data


def load_private_settings(path: Path) -> Settings:
    """Load the server configuration from a file only its owner can access.

    The production entry point for ``miku-server``. There is no flag,
    environment variable or fallback that skips the validation. Relative data
    locations resolve against the directory of the path as given; the path is
    made absolute but never link-resolved, so a symlinked configuration file is
    refused rather than followed.
    """
    config_path = Path(os.path.abspath(path))
    data = read_private_config_bytes(config_path)
    try:
        values = tomllib.loads(data.decode("utf-8", errors="strict"))
        return _settings_from_values(values, config_path.parent)
    except (OSError, ValueError, RuntimeError, ValidationError):
        raise ConfigurationError("Configuration is unavailable or invalid") from None
