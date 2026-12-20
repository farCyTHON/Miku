"""A foundation status command, not an MCP server or filesystem tool runner."""

import argparse
import json
import logging
from pathlib import Path

from miku.config import ConfigurationError, load_settings
from miku.logging import LogEvent, configure_logging, log_event
from miku.policy.bundle_files import PolicyFileError, read_validated_policy_files
from miku.policy.cedar import (
    CedarPolicyBundle,
    CedarPolicyEngine,
    PolicyLoadError,
    default_schema_text,
)


def main() -> int:
    """Validate configuration and report the actual policy posture (M4.6.2).

    Deny-all output is byte-identical to the pre-M4.6 contract. A configured
    valid bundle reports Cedar mode with the exact revision the server boot row
    would record; an invalid one reports a closed error posture with no paths,
    no policy content and no native error text.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="Explicit TOML configuration file")
    args = parser.parse_args()
    configure_logging()
    try:
        settings = load_settings(args.config)
    except ConfigurationError:
        log_event(LogEvent.CONFIGURATION_REJECTED, level=logging.ERROR)
        return 2
    configure_logging(settings.log_level)
    policies_path = settings.policy_policies_path
    if policies_path is not None:
        try:
            validated = read_validated_policy_files(policies_path, settings.policy_schema_path)
            schema_text = (
                validated.schema_text
                if validated.schema_text is not None
                else default_schema_text()
            )
            bundle = CedarPolicyBundle(
                schema_text=schema_text, policies_text=validated.policies_text
            )
            engine = CedarPolicyEngine(bundle, workspace_ids={settings.workspace_id})
        except (PolicyFileError, PolicyLoadError, OSError, ValueError):
            log_event(LogEvent.CONFIGURATION_REJECTED, level=logging.ERROR)
            print(
                json.dumps(
                    {
                        "status": "error",
                        "policy": "policy_invalid",
                        "execution_enabled": False,
                    }
                )
            )
            return 2
        log_event(LogEvent.APPLICATION_STARTED)
        print(
            json.dumps(
                {
                    "status": "policy_active",
                    "policy": "cedar",
                    "policy_revision": engine.revision,
                    "execution_enabled": True,
                    "control_plane": "loopback_only",
                }
            )
        )
        return 0
    log_event(LogEvent.APPLICATION_STARTED)
    print(
        json.dumps(
            {
                "status": "foundation_only",
                "policy": "deny_all",
                "execution_enabled": False,
            }
        )
    )
    return 0
