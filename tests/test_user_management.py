"""Stage 2 tests: Admin User Account Management APIs, constraints, CSRF, and RBAC.

Uses a temporary SQLite database and Flask's test client. Never touches users.db.
"""

import os
import re
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
import auth  # noqa: E402


def _extract_token(client, path="/login"):
    page = client.get(path).get_data(as_text=True)
    m = re.search(r"name=.csrf_token. value=.([^'\"]+)", page) or re.search(
        r"name=.csrf-token. content=.([^'\"]+)", page
    )
    return m.group(1) if m else None


class UserManagementTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "stage2_users.db")
        self.flask_app = app_module.app
        self.old_db = self.flask_app.config["AUTH_DB_PATH"]
        self.flask_app.config["AUTH_DB_PATH"] = self.db
        self.flask_app.config["TESTING"] = True

        self.admin = auth.create_user("admin_main", "AdminSecret123", "admin", self.db)
        self.source = auth.create_user("source_one", "SourceSecret123", "source", self.db)
        self.receiver = auth.create_user("receiver_one", "ReceiverSecret123", "receiver", self.db)

    def tearDown(self):
        self.flask_app.config["AUTH_DB_PATH"] = self.old_db
        self.tmpdir.cleanup()

    def client(self):
        return self.flask_app.test_client()

    def login_client(self, username, password):
        c = self.client()
        tok = _extract_token(c, "/login")
        r = c.post("/login", data={"username": username, "password": password, "csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        return c

    def admin_client_and_token(self, username="admin_main", password="AdminSecret123"):
        c = self.login_client(username, password)
        tok = _extract_token(c, "/admin")
        self.assertTrue(tok)
        return c, tok

    # 1. Admin can list users & never receives password hashes
    def test_admin_can_list_users_without_hashes(self):
        c, _ = self.admin_client_and_token()
        r = c.get("/api/admin/users")
        self.assertEqual(r.status_code, 200)
        data = r.json
        self.assertEqual(data["current_user_id"], self.admin["id"])
        users = data["users"]
        self.assertEqual(len(users), 3)
        self.assertEqual([u["username"] for u in users], ["admin_main", "source_one", "receiver_one"])
        for u in users:
            self.assertEqual(set(u.keys()), {"id", "username", "role", "is_active", "created_at"})
            self.assertNotIn("password_hash", u)
            self.assertNotIn("password", u)
            self.assertNotIn("scrypt:", str(u))
            self.assertNotIn("pbkdf2:", str(u))

    def test_admin_dashboard_renders_user_management_section(self):
        c, _ = self.admin_client_and_token()
        html = c.get("/admin").get_data(as_text=True)
        self.assertIn('id="userMgmtSection"', html)
        self.assertIn('id="createUserForm"', html)
        self.assertIn("/api/admin/users", html)

    # 2 & 3. Admin can create Source and Receiver accounts (hashed in DB, immediately usable)
    def test_admin_creates_source_and_receiver_accounts(self):
        c, tok = self.admin_client_and_token()
        for uname, role, portal in (("src_new", "source", "/source"), ("rx_new", "receiver", "/receiver")):
            r = c.post(
                "/api/admin/users",
                json={
                    "username": uname,
                    "role": role,
                    "password": "ValidPassword99",
                    "password_confirm": "ValidPassword99",
                },
                headers={"X-CSRFToken": tok},
            )
            self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
            user_obj = r.json["user"]
            self.assertEqual(user_obj["username"], uname)
            self.assertEqual(user_obj["role"], role)
            self.assertTrue(user_obj["is_active"])
            self.assertNotIn("password_hash", user_obj)
            self.assertNotIn("ValidPassword99", str(r.json))

            # Verify stored hash in SQLite is not plaintext
            con = sqlite3.connect(self.db)
            try:
                pw_hash = con.execute(
                    "SELECT password_hash FROM users WHERE username = ?", (uname,)
                ).fetchone()[0]
            finally:
                con.close()
            self.assertNotEqual(pw_hash, "ValidPassword99")
            self.assertTrue(pw_hash.startswith(("scrypt:", "pbkdf2:")))

            # Newly created account can log in and lands on its portal
            user_client = self.login_client(uname, "ValidPassword99")
            self.assertEqual(user_client.get(portal).status_code, 200)
            self.assertEqual(user_client.get("/admin").status_code, 403)

    # 4. Duplicate usernames rejected on create and rename
    def test_duplicate_username_rejected(self):
        c, tok = self.admin_client_and_token()
        r = c.post(
            "/api/admin/users",
            json={
                "username": "source_one",
                "role": "source",
                "password": "ValidPassword99",
                "password_confirm": "ValidPassword99",
            },
            headers={"X-CSRFToken": tok},
        )
        self.assertEqual(r.status_code, 409)

        # Rename receiver_one -> source_one also fails with 409
        r2 = c.put(
            f"/api/admin/users/{self.receiver['id']}",
            json={"username": "source_one"},
            headers={"X-CSRFToken": tok},
        )
        self.assertEqual(r2.status_code, 409)

    # 5. Invalid usernames, invalid passwords, mismatched confirmation, and admin role creation rejected
    def test_validation_and_no_admin_creation_or_promotion(self):
        c, tok = self.admin_client_and_token()
        invalid_payloads = [
            {"username": "ab", "role": "source", "password": "ValidPassword99", "password_confirm": "ValidPassword99"},
            {"username": "x" * 65, "role": "source", "password": "ValidPassword99", "password_confirm": "ValidPassword99"},
            {"username": "bad\nname", "role": "source", "password": "ValidPassword99", "password_confirm": "ValidPassword99"},
            {"username": "good_user", "role": "source", "password": "short", "password_confirm": "short"},
            {"username": "good_user", "role": "source", "password": "ValidPassword99", "password_confirm": "Mismatch99"},
            {"username": "good_user", "role": "source", "password": "ValidPassword99", "password_confirm": ""},
            {"username": "sneaky_admin", "role": "admin", "password": "ValidPassword99", "password_confirm": "ValidPassword99"},
            {"username": "bad_role", "role": "superuser", "password": "ValidPassword99", "password_confirm": "ValidPassword99"},
        ]
        for payload in invalid_payloads:
            r = c.post("/api/admin/users", json=payload, headers={"X-CSRFToken": tok})
            self.assertEqual(r.status_code, 400, payload)

        # Cannot promote existing source user to admin
        r_promo = c.put(
            f"/api/admin/users/{self.source['id']}",
            json={"role": "admin"},
            headers={"X-CSRFToken": tok},
        )
        self.assertEqual(r_promo.status_code, 400)

        # Invalid password reset payloads rejected
        for bad_pw in (
            {"password": ""},
            {"password": "1234567"},
            {"password": "ValidPassword99", "password_confirm": "WrongConfirm99"},
        ):
            r_pw = c.put(
                f"/api/admin/users/{self.source['id']}",
                json=bad_pw,
                headers={"X-CSRFToken": tok},
            )
            self.assertEqual(r_pw.status_code, 400, bad_pw)

    # 6. Source, Receiver, and Anonymous cannot access user-management APIs
    def test_non_admins_blocked_from_user_management_apis(self):
        anon = self.client()
        anon_tok = anon.get("/api/csrf-token").json["csrf_token"]
        self.assertEqual(anon.get("/api/admin/users").status_code, 401)
        self.assertEqual(
            anon.post("/api/admin/users", json={}, headers={"X-CSRFToken": anon_tok}).status_code, 401
        )
        self.assertEqual(
            anon.put(f"/api/admin/users/{self.source['id']}", json={"is_active": False}, headers={"X-CSRFToken": anon_tok}).status_code,
            401,
        )

        for uname, pw, portal in (
            ("source_one", "SourceSecret123", "/source"),
            ("receiver_one", "ReceiverSecret123", "/receiver"),
        ):
            c = self.login_client(uname, pw)
            tok = _extract_token(c, portal)
            self.assertEqual(c.get("/api/admin/users").status_code, 403)
            self.assertEqual(
                c.post(
                    "/api/admin/users",
                    json={"username": "hacker1", "role": "source", "password": "ValidPassword99"},
                    headers={"X-CSRFToken": tok},
                ).status_code,
                403,
            )
            self.assertEqual(
                c.put(
                    f"/api/admin/users/{self.source['id']}",
                    json={"role": "admin"},
                    headers={"X-CSRFToken": tok},
                ).status_code,
                403,
            )
            self.assertEqual(
                c.patch(
                    f"/api/admin/users/{self.receiver['id']}",
                    json={"is_active": False},
                    headers={"X-CSRFToken": tok},
                ).status_code,
                403,
            )

    # 8 & 9. Admin can disable/reactivate accounts, reset passwords, rename, and switch Source <-> Receiver;
    #        disabled users lose access immediately
    def test_disable_reactivate_password_reset_and_role_switch(self):
        admin_c, tok = self.admin_client_and_token()
        src_c = self.login_client("source_one", "SourceSecret123")
        self.assertEqual(src_c.get("/source").status_code, 200)

        # Disable source_one -> loses access immediately on existing session and cannot log in
        r = admin_c.put(
            f"/api/admin/users/{self.source['id']}",
            json={"is_active": False},
            headers={"X-CSRFToken": tok},
        )
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json["user"]["is_active"])
        self.assertNotIn("password_hash", r.json["user"])

        self.assertEqual(src_c.get("/api/me").status_code, 401)
        self.assertEqual(src_c.get("/source").status_code, 302)

        fresh = self.client()
        ftok = _extract_token(fresh, "/login")
        self.assertEqual(
            fresh.post("/login", data={"username": "source_one", "password": "SourceSecret123", "csrf_token": ftok}).status_code,
            401,
        )

        # Reactivate, rename, switch role source -> receiver, and reset password
        r_re = admin_c.put(
            f"/api/admin/users/{self.source['id']}",
            json={
                "is_active": True,
                "username": "converted_rx",
                "role": "receiver",
                "password": "NewReceiverPassword1",
                "password_confirm": "NewReceiverPassword1",
            },
            headers={"X-CSRFToken": tok},
        )
        self.assertEqual(r_re.status_code, 200)
        self.assertEqual(r_re.json["user"]["username"], "converted_rx")
        self.assertEqual(r_re.json["user"]["role"], "receiver")
        self.assertTrue(r_re.json["user"]["is_active"])

        # Old password fails; new password logs into /receiver and blocks /source
        c2 = self.client()
        t2 = _extract_token(c2, "/login")
        self.assertEqual(
            c2.post("/login", data={"username": "converted_rx", "password": "SourceSecret123", "csrf_token": t2}).status_code,
            401,
        )
        rx_c = self.login_client("converted_rx", "NewReceiverPassword1")
        self.assertEqual(rx_c.get("/receiver").status_code, 200)
        self.assertEqual(rx_c.get("/source").status_code, 403)

    # 10 & 11. Self-protection and Last-Active-Admin protection
    def test_self_and_last_admin_protections(self):
        admin1_c, tok1 = self.admin_client_and_token("admin_main", "AdminSecret123")

        # Sole admin cannot disable or demote themselves
        self.assertEqual(
            admin1_c.put(
                f"/api/admin/users/{self.admin['id']}",
                json={"is_active": False},
                headers={"X-CSRFToken": tok1},
            ).status_code,
            400,
        )
        self.assertEqual(
            admin1_c.put(
                f"/api/admin/users/{self.admin['id']}",
                json={"role": "source"},
                headers={"X-CSRFToken": tok1},
            ).status_code,
            400,
        )

        # Direct helper call with actor_id=None still refuses to disable/demote last active admin
        with self.assertRaises(auth.AccountConstraintError):
            auth.update_managed_user(self.admin["id"], actor_id=None, is_active=False, db_path=self.db)
        with self.assertRaises(auth.AccountConstraintError):
            auth.update_managed_user(self.admin["id"], actor_id=None, role="receiver", db_path=self.db)

        # Add a second admin (as create_admin.py does)
        admin2 = auth.create_user("admin_backup", "BackupSecret123", "admin", self.db)

        # Even with 2 active admins, admin1 STILL cannot disable or demote themselves
        self.assertEqual(
            admin1_c.put(
                f"/api/admin/users/{self.admin['id']}",
                json={"is_active": False},
                headers={"X-CSRFToken": tok1},
            ).status_code,
            400,
        )
        self.assertEqual(
            admin1_c.put(
                f"/api/admin/users/{self.admin['id']}",
                json={"role": "source"},
                headers={"X-CSRFToken": tok1},
            ).status_code,
            400,
        )

        # admin1 CAN disable admin2 because admin1 remains active
        r_dis2 = admin1_c.put(
            f"/api/admin/users/{admin2['id']}",
            json={"is_active": False},
            headers={"X-CSRFToken": tok1},
        )
        self.assertEqual(r_dis2.status_code, 200)

        # Now admin1 is once again the LAST active admin, so even actor_id=admin2["id"] cannot disable/demote admin1
        with self.assertRaises(auth.AccountConstraintError):
            auth.update_managed_user(self.admin["id"], actor_id=admin2["id"], is_active=False, db_path=self.db)
        with self.assertRaises(auth.AccountConstraintError):
            auth.update_managed_user(self.admin["id"], actor_id=admin2["id"], role="source", db_path=self.db)

    # 12. CSRF validation on every state-changing user-management endpoint
    def test_csrf_enforced_on_user_management_endpoints(self):
        c, _ = self.admin_client_and_token()
        other_c, other_tok = self.admin_client_and_token()
        _ = other_c

        create_body = {
            "username": "csrf_test_user",
            "role": "source",
            "password": "ValidPassword99",
            "password_confirm": "ValidPassword99",
        }
        # Missing token
        self.assertEqual(c.post("/api/admin/users", json=create_body).status_code, 400)
        self.assertEqual(c.put(f"/api/admin/users/{self.source['id']}", json={"is_active": False}).status_code, 400)
        self.assertEqual(c.patch(f"/api/admin/users/{self.source['id']}", json={"is_active": False}).status_code, 400)

        # Bad token & cross-session token
        for bad in ("invalid-token", other_tok):
            self.assertEqual(
                c.post("/api/admin/users", json=create_body, headers={"X-CSRFToken": bad}).status_code, 400
            )
            self.assertEqual(
                c.put(
                    f"/api/admin/users/{self.source['id']}",
                    json={"is_active": False},
                    headers={"X-CSRFToken": bad},
                ).status_code,
                400,
            )

    def test_unknown_user_returns_404_and_sql_injection_is_inert(self):
        c, tok = self.admin_client_and_token()
        self.assertEqual(
            c.put("/api/admin/users/99999", json={"is_active": False}, headers={"X-CSRFToken": tok}).status_code,
            404,
        )
        sqli_name = "user'; DROP TABLE users;--"
        r = c.post(
            "/api/admin/users",
            json={
                "username": sqli_name,
                "role": "source",
                "password": "ValidPassword99",
                "password_confirm": "ValidPassword99",
            },
            headers={"X-CSRFToken": tok},
        )
        self.assertEqual(r.status_code, 201)
        self.assertEqual(len(c.get("/api/admin/users").json["users"]), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
