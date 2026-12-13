"""Manage VulnMind API users.

Usage:
    python manage_users.py create alice     # prints the new key ONCE
    python manage_users.py list             # names and status, never keys
    python manage_users.py rotate alice     # new key; the old one stops working at once
    python manage_users.py revoke alice     # disables the key; the name stays reserved

The API reads the database on every request, so there is no need to restart
the server after creating, rotating or revoking a user.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app.core.storage import DEFAULT_DB_PATH, AnalysisStore, StorageError


def main(argv: list[str] | None = None) -> int:
    """Run one user-management command and return a process exit code."""
    parser = argparse.ArgumentParser(description="Manage VulnMind API users")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="path to the database file")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("create", help="create a user and print their key once").add_argument("name")
    commands.add_parser("list", help="list users (keys are never shown)")
    commands.add_parser("rotate", help="give a user a new key; the old key stops working").add_argument("name")
    commands.add_parser("revoke", help="disable a user's key").add_argument("name")
    args = parser.parse_args(argv)

    try:
        store = AnalysisStore(args.db)
        try:
            if args.command == "create":
                key = store.create_user(args.name)
                print(f"Created user '{args.name}'. Save this key now; it will not be shown again:")
                print(key)
            elif args.command == "list":
                users = store.list_users()
                if not users:
                    print("No users yet.")
                for user in users:
                    status = "active" if user["active"] else "revoked"
                    print(f"{user['name']:<32} {status:<8} created {user['created_at']}")
            elif args.command == "rotate":
                new_key = store.rotate_user(args.name)
                if new_key is None:
                    print(f"ERROR: no active user named '{args.name}'.", file=sys.stderr)
                    return 1
                print(f"New key for '{args.name}'. Save it now; the old key no longer works:")
                print(new_key)
            elif args.command == "revoke":
                if not store.revoke_user(args.name):
                    print(f"ERROR: no active user named '{args.name}'.", file=sys.stderr)
                    return 1
                print(f"Revoked '{args.name}'. Their key no longer works.")
        finally:
            store.close()
    except (ValueError, StorageError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
    