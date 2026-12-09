#!/usr/bin/env python3
"""Development-only helper to seed demo accounts in SQLite (users.db).

WARNING: These accounts use well-known passwords and are intended ONLY for
local development and simulation testing. Never use them in production or on
untrusted networks.
"""

import sys

from auth import DuplicateUserError, USERS_DB_PATH, create_user, init_db

DEMO_USERS = (
    ("demo_admin", "Admin@123", "admin"),
    ("demo_source", "Source@123", "source"),
    ("demo_receiver", "Receiver@123", "receiver"),
)


def create_demo_users(db_path=USERS_DB_PATH):
    """Create missing demo users without modifying existing accounts."""
    init_db(db_path)
    results = []
    for username, password, role in DEMO_USERS:
        try:
            user = create_user(username, password, role, db_path=db_path)
            results.append({
                "id": user["id"],
                "username": username,
                "role": role,
                "status": "created",
            })
        except DuplicateUserError:
            results.append({
                "username": username,
                "role": role,
                "status": "skipped",
            })
    return results


def main(db_path=USERS_DB_PATH):
    print("WARNING: These demo accounts are for local development only. Do NOT use these credentials in production.")
    print(f"Database: {db_path}")
    results = create_demo_users(db_path=db_path)
    for item in results:
        if item["status"] == "created":
            print(f"  [CREATED] {item['username']} ({item['role']})")
        else:
            print(f"  [SKIPPED] {item['username']} ({item['role']}) — already exists, left unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
