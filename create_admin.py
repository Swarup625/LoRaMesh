#!/usr/bin/env python3
"""Interactive setup script to create the initial (or additional) admin account.

Prompts for username and a masked password (never hardcoded), hashes the
password using Werkzeug, and stores the account in SQLite (users.db).
"""

import getpass
import sys

from auth import USERS_DB_PATH, create_user, has_admin, init_db


def main():
    init_db(USERS_DB_PATH)
    print("=== LoRaMesh Admin Account Setup ===")
    print(f"Database: {USERS_DB_PATH}")

    if has_admin(USERS_DB_PATH):
        print("Notice: An active admin account already exists in users.db.")
        confirm = input("Create another admin account anyway? [y/N]: ").strip().lower()
        if confirm not in ("y", "yes"):
            print("Cancelled. Existing admin account left unchanged.")
            return 0

    while True:
        username = input("Enter admin username (min 3 chars): ").strip()
        if len(username) >= 3:
            break
        print("Error: Username must be at least 3 characters.")

    while True:
        password = getpass.getpass("Enter admin password (min 8 chars): ")
        if len(password) < 8:
            print("Error: Password must be at least 8 characters.")
            continue
        password_confirm = getpass.getpass("Confirm admin password: ")
        if password != password_confirm:
            print("Error: Passwords do not match. Try again.")
            continue
        break

    try:
        user = create_user(username, password, "admin", db_path=USERS_DB_PATH)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 1

    print(f"Success: Admin user '{user['username']}' created (id={user['id']}).")
    print("Start the Flask server with: python app.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
