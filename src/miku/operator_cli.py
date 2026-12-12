"""``miku-operator``: local operator provisioning CLI (M4.3, spec 10.5).

Security-sensitive. Provisioning runs only while the gateway is stopped: the
existing state-directory single-instance lock is the mutual-exclusion boundary,
and this command exits closed when the gateway holds it. The credential is
generated with 256 bits of randomness, printed exactly once on the terminal,
and never written to any file, log, audit payload or database field — only its
domain-separated digest is stored. Handoff is manual secure paste (ADR-042).
"""

import argparse
import sys
import uuid
from pathlib import Path

from miku.config import load_settings
from miku.domain.operators import (
    ROLE_ADMIN,
    ROLE_APPROVER,
    ROLE_AUDITOR,
    ROLE_VIEWER,
    credential_digest,
    generate_credential,
)
from miku.logging import configure_logging
from miku.storage.database import open_store
from miku.storage.errors import StoreError, StoreFailure
from miku.storage.repositories import add_operator, disable_operator, get_operator

_ROLE_BITS = {
    "viewer": ROLE_VIEWER,
    "approver": ROLE_APPROVER,
    "auditor": ROLE_AUDITOR,
    "admin": ROLE_ADMIN,
}


def _parse_roles(text: str) -> int:
    roles = 0
    for name in text.split(","):
        bit = _ROLE_BITS.get(name.strip())
        if bit is None:
            raise argparse.ArgumentTypeError("roles must be viewer,approver,auditor,admin")
        roles |= bit
    return roles


def main() -> int:
    """Run the operator provisioning CLI; never leak credential material."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="TOML configuration file")
    sub = parser.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add", help="Provision a new operator")
    add.add_argument("--name", required=True, help="Display name (1-128 chars)")
    add.add_argument("--roles", required=True, help="Comma list: viewer,approver,auditor,admin")
    disable = sub.add_parser("disable", help="Disable an operator and revoke its sessions")
    disable.add_argument("--id", required=True, help="Operator UUID")
    args = parser.parse_args()
    configure_logging()
    try:
        settings = load_settings(args.config)
    except Exception:
        print("error: configuration unavailable or invalid", file=sys.stderr)
        return 2
    try:
        store = open_store(settings.state_dir)
    except StoreError as error:
        if error.code is StoreFailure.STORE_LOCKED:
            print("error: the gateway is running; stop it before provisioning", file=sys.stderr)
            return 2
        print("error: state store unavailable", file=sys.stderr)
        return 2
    try:
        if args.command == "add":
            try:
                roles = _parse_roles(args.roles)
            except argparse.ArgumentTypeError:
                print(
                    "error: roles must be a comma list of viewer,approver,auditor,admin",
                    file=sys.stderr,
                )
                return 2
            operator_id = str(uuid.uuid4())
            credential = generate_credential()
            try:
                add_operator(
                    store,
                    operator_id=operator_id,
                    display_name=args.name,
                    roles=roles,
                    credential_hash=credential_digest(credential),
                )
            except StoreError:
                print("error: operator could not be provisioned", file=sys.stderr)
                return 2
            # Printed exactly once; no copy is ever persisted anywhere.
            print(f"operator_id: {operator_id}")
            print(f"credential: {credential}")
            print("store this credential securely; it is shown exactly once", file=sys.stderr)
            return 0
        operator_id = args.id
        if get_operator(store, operator_id=operator_id) is None:
            print("error: operator not found", file=sys.stderr)
            return 2
        try:
            revoked = disable_operator(store, operator_id=operator_id)
        except StoreError:
            print("error: operator could not be disabled", file=sys.stderr)
            return 2
        print(f"operator disabled; {revoked} session(s) revoked")
        return 0
    finally:
        store.close()


if __name__ == "__main__":
    sys.exit(main())
