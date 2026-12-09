"""Tests for development-only demo user setup script (create_demo_users.py).

Uses a temporary SQLite database; never modifies the project's users.db.
"""

import contextlib
import io
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import auth  # noqa: E402
import create_demo_users as demo_mod  # noqa: E402


class DemoUsersSetupTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "demo_test.db")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_creates_all_three_demo_accounts_with_hashed_passwords_and_roles(self):
        results = demo_mod.create_demo_users(db_path=self.db)
        self.assertEqual(len(results), 3)
        self.assertTrue(all(r["status"] == "created" for r in results))

        users = auth.list_users(db_path=self.db)
        self.assertEqual(
            [(u["username"], u["role"], u["is_active"]) for u in users],
            [
                ("demo_admin", "admin", True),
                ("demo_source", "source", True),
                ("demo_receiver", "receiver", True),
            ],
        )

        # Verify passwords are hashed (never plaintext) and authenticate cleanly
        con = sqlite3.connect(self.db)
        try:
            hashes = dict(con.execute("SELECT username, password_hash FROM users").fetchall())
        finally:
            con.close()

        for username, password, expected_role in demo_mod.DEMO_USERS:
            self.assertNotEqual(hashes[username], password)
            self.assertTrue(hashes[username].startswith(("scrypt:", "pbkdf2:")))
            authed = auth.authenticate_user(username, password, db_path=self.db)
            self.assertIsNotNone(authed)
            self.assertEqual(authed["role"], expected_role)

    def test_repeated_execution_is_idempotent_and_preserves_existing_users(self):
        # Pre-create demo_source with a custom password and different role
        auth.create_user("demo_source", "CustomExistingPass99", "receiver", db_path=self.db)

        first = demo_mod.create_demo_users(db_path=self.db)
        status_map_1 = {r["username"]: r["status"] for r in first}
        self.assertEqual(
            status_map_1,
            {"demo_admin": "created", "demo_source": "skipped", "demo_receiver": "created"},
        )

        # Second full run skips all three and creates no duplicates
        second = demo_mod.create_demo_users(db_path=self.db)
        self.assertTrue(all(r["status"] == "skipped" for r in second))
        self.assertEqual(len(auth.list_users(db_path=self.db)), 3)

        # Existing demo_source kept its original password and role
        self.assertIsNone(auth.authenticate_user("demo_source", "Source@123", db_path=self.db))
        authed = auth.authenticate_user("demo_source", "CustomExistingPass99", db_path=self.db)
        self.assertIsNotNone(authed)
        self.assertEqual(authed["role"], "receiver")

    def test_cli_prints_dev_warning_and_statuses(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = demo_mod.main(db_path=self.db)
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("WARNING:", out)
        self.assertIn("local development", out.lower())
        self.assertIn("[CREATED] demo_admin (admin)", out)
        self.assertIn("[CREATED] demo_source (source)", out)
        self.assertIn("[CREATED] demo_receiver (receiver)", out)

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = demo_mod.main(db_path=self.db)
        out2 = buf2.getvalue()
        self.assertEqual(rc2, 0)
        self.assertIn("[SKIPPED] demo_admin (admin)", out2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
