from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

# Import database first so .env (excluding USE_STAGING_DATABASE override) loads cleanly.
from app.database import get_database_target_summary
from app.core.password_security import PasswordPolicyError, UserValidationError
from app.services.auth_service import (
    BootstrapAdminExistsError,
    DuplicateUserError,
    create_bootstrap_admin,
)


def _read_password_securely(*, use_stdin: bool) -> str:
    env_pw = os.getenv("BOOTSTRAP_ADMIN_PASSWORD")
    if use_stdin:
        pw = sys.stdin.readline().rstrip("\r\n")
        if not pw:
            raise ValueError("No password supplied via standard input.")
        return pw
    if env_pw is not None and env_pw != "":
        return env_pw

    pw1 = getpass.getpass("Initial admin password: ")
    pw2 = getpass.getpass("Confirm admin password: ")
    if pw1 != pw2:
        raise ValueError("Passwords did not match.")
    return pw1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Secure one-time CLI bootstrap for the initial DataPilot AI administrator."
    )
    parser.add_argument("--username", required=True, help="Admin username (3-64 chars)")
    parser.add_argument("--email", required=True, help="Admin email address")
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password securely from stdin (otherwise uses BOOTSTRAP_ADMIN_PASSWORD or getpass prompt)",
    )
    args = parser.parse_args(argv)

    target = get_database_target_summary()
    try:
        password = _read_password_securely(use_stdin=args.password_stdin)
        created = create_bootstrap_admin(
            username=args.username,
            email=args.email,
            password=password,
        )
        print(
            json.dumps(
                {
                    "status": "created",
                    "database_target": target,
                    "user": created,
                },
                indent=2,
            )
        )
        return 0
    except (
        BootstrapAdminExistsError,
        DuplicateUserError,
        PasswordPolicyError,
        UserValidationError,
        ValueError,
    ) as exc:
        print(
            json.dumps(
                {
                    "status": "error",
                    "database_target": target,
                    "error": str(exc),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1
    except Exception as exc:
        print(
            json.dumps(
                {
                    "status": "error",
                    "database_target": target,
                    "error": f"Bootstrap failed ({type(exc).__name__}).",
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
