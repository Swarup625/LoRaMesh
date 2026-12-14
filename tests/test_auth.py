"""Stage 1 tests: authentication, sessions, CSRF and role-based access control.

Run (no extra dependencies):  python -m unittest discover -s tests -v
Also discoverable by pytest if you install it.

Uses Flask's test client and a *temporary* SQLite database. It never touches
users.db, creates real accounts, starts the simulator or uses LoRa hardware:
every protected route is only probed as anonymous/source/receiver, and those
requests are rejected before any view code runs.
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

PUBLIC_ENDPOINTS = {
    "static",
    "index",
    "login",
    "logout",
    "demo_login",
    "demo_exit",
    "api_csrf_token",
    "guest_portal",
    "guest_admin_portal",
    "guest_source_portal",
    "guest_receiver_portal",
}
PASSWORDS = {"adm": "AdminPass123", "src": "SourcePass123", "rcv": "ReceiverPass123"}


def _token(client, path="/login"):
    page = client.get(path).get_data(as_text=True)
    m = re.search(r"name=.csrf_token. value=.([^'\"]+)", page) or re.search(
        r"name=.csrf-token. content=.([^'\"]+)", page)
    return m.group(1) if m else None


class AuthTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.db = os.path.join(cls.tmpdir.name, "test_users.db")
        cls.flask_app = app_module.app
        cls.old_db = cls.flask_app.config["AUTH_DB_PATH"]
        cls.flask_app.config["AUTH_DB_PATH"] = cls.db
        cls.flask_app.config["TESTING"] = True
        auth.create_user("adminuser", PASSWORDS["adm"], "admin", cls.db)
        auth.create_user("srcuser", PASSWORDS["src"], "source", cls.db)
        auth.create_user("rcvuser", PASSWORDS["rcv"], "receiver", cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.flask_app.config["AUTH_DB_PATH"] = cls.old_db
        cls.tmpdir.cleanup()

    def client(self):
        return self.flask_app.test_client()

    def login(self, c, user, pw, **extra):
        data = {"username": user, "password": pw, "csrf_token": _token(c)}
        data.update(extra)
        return c.post("/login", data=data)

    def logged_in(self, user, pw):
        c = self.client()
        r = self.login(c, user, pw)
        self.assertEqual(r.status_code, 302)
        return c


class TestDatabaseAndHashing(AuthTestBase):
    def test_table_initialised(self):
        con = sqlite3.connect(self.db)
        try:
            names = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
        finally:
            con.close()
        self.assertIn("users", names)

    def test_passwords_are_hashed(self):
        con = sqlite3.connect(self.db)
        try:
            rows = con.execute("select password_hash from users").fetchall()
        finally:
            con.close()
        self.assertEqual(len(rows), 3)
        for (h,) in rows:
            self.assertNotIn(h, PASSWORDS.values())
            self.assertTrue(h.startswith(("scrypt:", "pbkdf2:")), h[:10])

    def test_same_password_gets_different_salt(self):
        a = auth.create_user("saltuser1", "SamePassword1", "source", self.db)
        b = auth.create_user("saltuser2", "SamePassword1", "source", self.db)
        con = sqlite3.connect(self.db)
        try:
            ha, hb = [con.execute("select password_hash from users where id=?", (u["id"],)).fetchone()[0]
                      for u in (a, b)]
        finally:
            con.close()
        self.assertNotEqual(ha, hb)

    def test_validation(self):
        with self.assertRaises(ValueError):
            auth.create_user("ab", "LongEnough1", "admin", self.db)
        with self.assertRaises(ValueError):
            auth.create_user("validname", "short", "admin", self.db)
        with self.assertRaises(ValueError):
            auth.create_user("validname", "LongEnough1", "superuser", self.db)
        with self.assertRaises(ValueError):
            auth.create_user("adminuser", "LongEnough1", "admin", self.db)  # duplicate

    def test_db_rejects_invalid_role_directly(self):
        con = sqlite3.connect(self.db)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("insert into users(username,password_hash,role,created_at) values('x','h','root','t')")
        finally:
            con.close()

    def test_authenticate_user(self):
        self.assertIsNotNone(auth.authenticate_user("adminuser", PASSWORDS["adm"], self.db))
        self.assertIsNone(auth.authenticate_user("adminuser", "wrong", self.db))
        self.assertIsNone(auth.authenticate_user("nobody", "whatever1", self.db))
        self.assertIsNone(auth.authenticate_user("", "", self.db))


class TestLoginLogout(AuthTestBase):
    def test_login_page_has_csrf_token(self):
        self.assertTrue(_token(self.client()))

    def test_invalid_login_is_401_and_generic(self):
        c = self.client()
        r = self.login(c, "adminuser", "bad-password")
        self.assertEqual(r.status_code, 401)
        r2 = self.login(c, "no_such_user", "bad-password")
        self.assertEqual(r2.status_code, 401)
        self.assertIn("Invalid username or password", r.get_data(as_text=True))
        self.assertIn("Invalid username or password", r2.get_data(as_text=True))
        self.assertEqual(c.get("/api/me").status_code, 401)

    def test_role_specific_redirects(self):
        for user, pw, dest in (("adminuser", PASSWORDS["adm"], "/admin"),
                               ("srcuser", PASSWORDS["src"], "/source"),
                               ("rcvuser", PASSWORDS["rcv"], "/receiver")):
            c = self.client()
            r = self.login(c, user, pw)
            self.assertEqual(r.status_code, 302)
            self.assertTrue(r.headers["Location"].endswith(dest), r.headers["Location"])
            r = c.get("/")
            self.assertTrue(r.headers["Location"].endswith(dest))
            self.assertEqual(c.get(dest).status_code, 200)
            r = c.get("/login")  # already signed in -> sent to own portal
            self.assertTrue(r.headers["Location"].endswith(dest))

    # Hostile / unusual `next` values. None may change the destination: every user
    # must land on exactly their own portal, never an external site, nested path,
    # traversal result or another role's portal.
    HOSTILE_NEXT = [
        "https://evil.example/", "http://evil.example", "http:/admin", "//evil.example",
        "///evil.example", "/\\evil.example", "\\\\evil.example", "javascript:alert(1)",
        "/admin/../source", "/admin/../receiver", "/source/../admin", "/receiver/../admin",
        "/admin/%2e%2e/source", "/admin/%2E%2E/source", "/admin/..%2fsource",
        "/admin/%252e%252e/source", "/source/%2e%2e/admin", "/receiver/%2e%2e/admin",
        "/admin\\..\\source", "/admin%5c..%5csource", "/source\\..\\admin", "/source%5c..%5cadmin",
        "/admin/", "/admin/anything", "/admin?next=/source", "/admin#frag", "/admin;x", "/admin%00",
        "/admin\r\nSet-Cookie: pwn=1", "/admin%0d%0aSet-Cookie:%20pwn=1", " /admin", "/admin ",
        "/source", "/receiver", "/admin", "/api/nodes", "/logout", "/login", "/", "", "admin",
    ]
    ROLE_CASES = (("adminuser", "adm", "/admin"), ("srcuser", "src", "/source"),
                  ("rcvuser", "rcv", "/receiver"))

    def test_next_parameter_is_safe(self):
        for user, key, home in self.ROLE_CASES:
            for nxt in self.HOSTILE_NEXT:
                c = self.client()
                r = self.login(c, user, PASSWORDS[key], next=nxt)
                self.assertEqual(r.status_code, 302, (user, nxt))
                loc = r.headers["Location"]
                # The redirect must be exactly the user's own portal (path only).
                self.assertEqual(loc, home, (user, nxt, loc))
                self.assertNotIn("evil", loc)
                self.assertNotIn("..", loc)
                self.assertNotIn("\\", loc)
                self.assertNotIn("%", loc)
                self.assertNotIn("\n", loc)
                self.assertNotIn("Set-Cookie", "".join(f"{k}:{v}" for k, v in r.headers if k != "Set-Cookie"))
                self.assertFalse(loc.startswith("//"))

    def test_source_and_receiver_never_redirected_into_admin(self):
        for user, key, home in self.ROLE_CASES[1:]:
            for nxt in ("/admin", "/admin/", "/admin/../admin", "/admin/%2e%2e/admin",
                        "/source/../admin", "/receiver/../admin", "/source%5c..%5cadmin",
                        "/api/nodes", "/api/sim/start"):
                c = self.client()
                loc = self.login(c, user, PASSWORDS[key], next=nxt).headers["Location"]
                self.assertEqual(loc, home, (user, nxt))
                self.assertNotIn("admin", loc)

    def test_next_exact_own_portal_is_accepted(self):
        for user, key, home in self.ROLE_CASES:
            c = self.client()
            r = self.login(c, user, PASSWORDS[key], next=home)
            self.assertEqual(r.headers["Location"], home)
            self.assertEqual(c.get(home).status_code, 200)

    def test_safe_redirect_target_function_directly(self):
        f = app_module._safe_redirect_target
        for role, home in ("admin", "/admin"), ("source", "/source"), ("receiver", "/receiver"):
            self.assertEqual(f(home, role), home)
            for nxt in self.HOSTILE_NEXT + [None, 123, [], {}]:
                self.assertEqual(f(nxt, role), home, (role, nxt))
        for role, bad_home in (("source", "/admin"), ("receiver", "/admin"),
                               ("receiver", "/source"), ("source", "/receiver")):
            self.assertNotEqual(f(bad_home, role), bad_home)

    def test_signed_in_login_page_ignores_next(self):
        for user, key, home in self.ROLE_CASES:
            c = self.logged_in(user, PASSWORDS[key])
            for nxt in ("/admin", "/admin/../source", "https://evil.example", "/admin/%2e%2e/source"):
                r = c.get("/login", query_string={"next": nxt})
                self.assertEqual(r.status_code, 302)
                self.assertEqual(r.headers["Location"], home)

    def test_failed_login_does_not_reflect_next_unescaped(self):
        c = self.client()
        payload = '"><script>alert(1)</script>'
        r = self.login(c, "adminuser", "wrong-pass", next=payload)
        self.assertEqual(r.status_code, 401)
        body = r.get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", body)

    def test_unauthenticated_portal_redirect_carries_safe_next_only(self):
        # Visiting a portal while signed out sends you to /login?next=<portal>;
        # using that exact link and then logging in as the *wrong* role must not
        # cross portals.
        c = self.client()
        r = c.get("/admin")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login?next=", r.headers["Location"])
        r = self.login(c, "srcuser", PASSWORDS["src"], next="/admin")
        self.assertEqual(r.headers["Location"], "/source")
        self.assertEqual(c.get("/admin").status_code, 403)

    def test_logout_requires_post_and_csrf(self):
        c = self.logged_in("adminuser", PASSWORDS["adm"])
        self.assertEqual(c.get("/logout").status_code, 405)
        self.assertEqual(c.post("/logout").status_code, 400)
        self.assertEqual(c.get("/api/me").status_code, 200)
        tok = _token(c, "/admin")
        r = c.post("/logout", data={"csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])
        self.assertEqual(c.get("/api/me").status_code, 401)
        self.assertEqual(c.get("/admin").status_code, 302)

    def test_disabled_user_session_is_revoked(self):
        u = auth.create_user("tempuser1", "TempPass1234", "source", self.db)
        c = self.logged_in("tempuser1", "TempPass1234")
        self.assertEqual(c.get("/source").status_code, 200)
        con = sqlite3.connect(self.db)
        try:
            con.execute("update users set is_active=0 where id=?", (u["id"],))
            con.commit()
        finally:
            con.close()
        self.assertEqual(c.get("/api/me").status_code, 401)
        self.assertEqual(c.get("/source").status_code, 302)

    def test_role_change_in_db_takes_effect_immediately(self):
        u = auth.create_user("tempuser2", "TempPass1234", "source", self.db)
        c = self.logged_in("tempuser2", "TempPass1234")
        con = sqlite3.connect(self.db)
        try:
            con.execute("update users set role='receiver' where id=?", (u["id"],))
            con.commit()
        finally:
            con.close()
        self.assertEqual(c.get("/source").status_code, 403)
        self.assertEqual(c.get("/receiver").status_code, 200)

    def test_forged_session_role_is_ignored(self):
        c = self.logged_in("srcuser", PASSWORDS["src"])
        with c.session_transaction() as s:
            s["role"] = "admin"
        self.assertEqual(c.get("/admin").status_code, 403)
        self.assertEqual(c.get("/api/nodes").status_code, 403)

    def test_json_login(self):
        c = self.client()
        tok = c.get("/api/csrf-token").json["csrf_token"]
        r = c.post("/login", json={"username": "adminuser", "password": PASSWORDS["adm"]},
                   headers={"X-CSRFToken": tok})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json["redirect"], "/admin")
        self.assertNotIn("password", str(r.json).lower().replace("password_hash", ""))
        r = self.client().post("/login", json={"username": "adminuser", "password": PASSWORDS["adm"]})
        self.assertEqual(r.status_code, 400)  # no CSRF header


class TestCSRF(AuthTestBase):
    def test_login_post_needs_valid_token(self):
        c = self.client()
        data = {"username": "adminuser", "password": PASSWORDS["adm"]}
        self.assertEqual(c.post("/login", data=data).status_code, 400)
        self.assertEqual(c.post("/login", data={**data, "csrf_token": "bogus"}).status_code, 400)
        self.assertEqual(c.get("/api/me").status_code, 401)

    def test_admin_state_changing_endpoints_require_token(self):
        c = self.logged_in("adminuser", PASSWORDS["adm"])
        tok = _token(c, "/admin")
        calls = [("post", "/api/preview", {"json": {"duty_cycle": 10}}),
                 ("post", "/api/nodes", {"json": {"driver": "sim"}}),
                 ("put", "/api/nodes", {"json": {"driver": "sim"}}),
                 ("post", "/api/stop", {}),
                 ("post", "/api/sim/start", {}),
                 ("post", "/api/sim/stop", {}),
                 ("post", "/api/broadcast", {})]
        for method, path, kw in calls:
            r = getattr(c, method)(path, **kw)
            self.assertEqual(r.status_code, 400, (method, path))
            self.assertTrue(r.is_json)
            r = getattr(c, method)(path, headers={"X-CSRFToken": "wrong"}, **kw)
            self.assertEqual(r.status_code, 400, (method, path, "bad token"))
        # Safe, side-effect-free endpoint proves a valid header is accepted.
        r = c.post("/api/preview", json={"duty_cycle": 10}, headers={"X-CSRFToken": tok})
        self.assertEqual(r.status_code, 200)

    def test_every_post_put_patch_delete_route_is_csrf_checked(self):
        """Any unsafe-method route must reject a tokenless request with 400, even for admin."""
        c = self.logged_in("adminuser", PASSWORDS["adm"])
        checked = 0
        for rule in self.flask_app.url_map.iter_rules():
            for method in rule.methods & {"POST", "PUT", "PATCH", "DELETE"}:
                if "<" in rule.rule:
                    continue
                r = c.open(rule.rule, method=method)
                self.assertEqual(r.status_code, 400, (method, rule.rule))
                checked += 1
        self.assertGreater(checked, 5)

    def test_token_from_other_session_rejected(self):
        a = self.logged_in("adminuser", PASSWORDS["adm"])
        b = self.logged_in("adminuser", PASSWORDS["adm"])
        tok_b = _token(b, "/admin")
        r = a.post("/api/preview", json={}, headers={"X-CSRFToken": tok_b})
        self.assertEqual(r.status_code, 400)

    def test_csrf_failure_page_for_browser_form(self):
        r = self.client().post("/login", data={"username": "x", "password": "y"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("security token", r.get_data(as_text=True))

    def test_dashboard_js_sends_csrf_header(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "templates", "lora_d2d_dashboard.html")
        with open(path, encoding="utf-8") as f:
            html = f.read()
        self.assertIn('name="csrf-token"', html)
        self.assertIn("X-CSRFToken", html)
        self.assertIn("['GET', 'HEAD', 'OPTIONS', 'TRACE']", html)  # all other methods get a token
        c = self.logged_in("adminuser", PASSWORDS["adm"])
        page = c.get("/admin").get_data(as_text=True)
        self.assertRegex(page, r'name="csrf-token" content="[^"]{20,}"')
        self.assertRegex(page, r"action=\"/logout\"")


class TestRBAC(AuthTestBase):
    def protected_rules(self):
        rules = []
        for rule in self.flask_app.url_map.iter_rules():
            if rule.endpoint in PUBLIC_ENDPOINTS or "<" in rule.rule:
                continue
            rules.append(rule)
        return rules

    def test_anonymous_cannot_reach_any_protected_route(self):
        c = self.client()
        tok = c.get("/api/csrf-token").json["csrf_token"]  # valid token so CSRF isn't what blocks
        n = 0
        for rule in self.protected_rules():
            for method in rule.methods - {"HEAD", "OPTIONS"}:
                r = c.open(rule.rule, method=method, headers={"X-CSRFToken": tok})
                if rule.rule.startswith("/api/"):
                    self.assertEqual(r.status_code, 401, (method, rule.rule))
                else:
                    self.assertEqual(r.status_code, 302, (method, rule.rule))
                    self.assertIn("/login", r.headers["Location"])
                n += 1
        self.assertGreater(n, 10)

    def test_source_and_receiver_blocked_from_admin_pages_and_apis(self):
        for user, pw, own in (("srcuser", PASSWORDS["src"], "/source"),
                              ("rcvuser", PASSWORDS["rcv"], "/receiver")):
            c = self.logged_in(user, pw)
            tok = _token(c, own)
            self.assertTrue(tok)
            admin_only = [
                r for r in self.protected_rules()
                if r.endpoint not in (
                    "source_portal",
                    "receiver_portal",
                    "api_me",
                    "api_profile",
                    "api_profile_change_password",
                )
                and not r.rule.startswith("/api/source/")
                and not r.rule.startswith("/api/receiver/")
            ]
            self.assertGreater(len(admin_only), 8)
            for rule in admin_only:
                for method in rule.methods - {"HEAD", "OPTIONS"}:
                    r = c.open(rule.rule, method=method, headers={"X-CSRFToken": tok})
                    self.assertEqual(r.status_code, 403, (user, method, rule.rule))
                    if rule.rule.startswith("/api/"):
                        self.assertTrue(r.is_json)

    def test_cross_portal_pages(self):
        s = self.logged_in("srcuser", PASSWORDS["src"])
        self.assertEqual(s.get("/source").status_code, 200)
        self.assertEqual(s.get("/receiver").status_code, 403)
        self.assertEqual(s.get("/admin").status_code, 403)
        r = self.logged_in("rcvuser", PASSWORDS["rcv"])
        self.assertEqual(r.get("/receiver").status_code, 200)
        self.assertEqual(r.get("/source").status_code, 403)
        self.assertEqual(r.get("/admin").status_code, 403)
        a = self.logged_in("adminuser", PASSWORDS["adm"])
        self.assertEqual(a.get("/admin").status_code, 200)

    def test_admin_get_apis_work(self):
        c = self.logged_in("adminuser", PASSWORDS["adm"])
        self.assertEqual(c.get("/api/me").json["role"], "admin")
        self.assertEqual(c.get("/api/logs").status_code, 200)
        self.assertEqual(c.get("/api/nodes").status_code, 200)

    def test_403_page_escapes_username(self):
        u = auth.create_user("<b>xss</b>name", "TempPass1234", "source", self.db)
        c = self.logged_in("<b>xss</b>name", "TempPass1234")
        body = c.get("/admin").get_data(as_text=True)
        self.assertNotIn("<b>xss</b>", body)
        self.assertIn("&lt;b&gt;xss", body)


class TestSessionCookieAndHeaders(AuthTestBase):
    def test_cookie_flags_and_config(self):
        cfg = self.flask_app.config
        self.assertTrue(cfg["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(cfg["SESSION_COOKIE_SAMESITE"], "Lax")
        self.assertEqual(cfg["PERMANENT_SESSION_LIFETIME"].total_seconds(), 8 * 3600)
        self.assertFalse(cfg["SESSION_COOKIE_SECURE"])  # opt-in via LORA_COOKIE_SECURE for HTTPS
        self.assertTrue(self.flask_app.secret_key and len(self.flask_app.secret_key) >= 32)
        c = self.client()
        r = self.login(c, "adminuser", PASSWORDS["adm"])
        cookie = r.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertRegex(cookie, r"(Max-Age=28800|Expires=)")
        self.assertNotIn("adminuser", cookie)  # session is signed, not plain-text readable ids

    def test_no_store_and_security_headers(self):
        c = self.logged_in("adminuser", PASSWORDS["adm"])
        anon = self.client()
        checks = [(c, "/admin", 200), (c, "/api/nodes", 200), (c, "/api/me", 200), (c, "/login", 302),
                  (c, "/source", 403),                      # 403 page
                  (anon, "/login", 200), (anon, "/admin", 302), (anon, "/api/nodes", 401),
                  (anon, "/api/csrf-token", 200), (anon, "/nonexistent", 404)]
        for client, path, status in checks:
            r = client.get(path)
            self.assertEqual(r.status_code, status, path)
            self.assertEqual(r.headers.get("Cache-Control"), "no-store", path)
            self.assertEqual(r.headers.get("Pragma"), "no-cache", path)
            self.assertEqual(r.headers.get("X-Frame-Options"), "DENY", path)
            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff", path)

    def test_headers_on_post_and_csrf_error_responses(self):
        anon = self.client()
        r = anon.post("/api/stop")                      # CSRF rejection (JSON)
        self.assertEqual(r.status_code, 400)
        r2 = anon.post("/login", data={"username": "a", "password": "b"})  # CSRF page
        self.assertEqual(r2.status_code, 400)
        r3 = anon.get("/logout")                        # 405
        self.assertEqual(r3.status_code, 405)
        for resp in (r, r2, r3):
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")

    def test_headers_do_not_alter_response_bodies_or_cookies(self):
        c = self.client()
        r = self.login(c, "adminuser", PASSWORDS["adm"])
        self.assertIn("Set-Cookie", r.headers)         # session cookie still issued
        self.assertEqual(c.get("/api/me").json["role"], "admin")
        self.assertEqual(c.get("/api/csrf-token").content_type, "application/json")
        self.assertIn("text/html", c.get("/admin").content_type)


if __name__ == "__main__":
    unittest.main(verbosity=2)
