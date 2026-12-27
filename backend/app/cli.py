"""First-run administrative CLI for Open E-Sign (never prints or logs passwords)."""

from __future__ import annotations

import argparse
import getpass
import sys

from .audit import AuditLedger
from .config import Settings
from .database import Database
from .seed import ensure_production_admin


def create_owner_command(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    db = Database(settings.database_url)
    db.run_migrations()
    audit = AuditLedger(db)

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Enter owner password (min 12 chars): ")
        confirm = getpass.getpass("Confirm owner password: ")
        if password != confirm:
            print("Error: passwords do not match.", file=sys.stderr)
            return 1

    if len(password) < 12:
        print("Error: owner password must be at least 12 characters.", file=sys.stderr)
        return 1

    res = ensure_production_admin(
        db,
        audit,
        org_name=args.org_name or settings.org_name,
        admin_email=args.email,
        admin_password=password,
        admin_name=args.full_name,
    )
    if res["bootstrapped"]:
        print(f"Owner account created for {args.email} (org_id={res['org_id']}, user_id={res['user_id']}).")
    else:
        print(f"Owner account already exists for {args.email} (user_id={res['user_id']}).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="Open E-Sign administrative CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    co = sub.add_parser("create-owner", help="Create the initial organization owner account securely")
    co.add_argument("--email", required=True, help="Owner email address")
    co.add_argument("--full-name", required=True, help="Owner display name")
    co.add_argument("--org-name", default=None, help="Organization name (defaults to ESIGN_ORG_NAME)")
    co.add_argument("--password-stdin", action="store_true", help="Read password from stdin (for automation)")
    co.set_defaults(func=create_owner_command)

    parsed = parser.parse_args(argv)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
