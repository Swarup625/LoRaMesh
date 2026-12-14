"""Tests for shared Profile section, self-service password change, session invalidation, and Demo isolation."""

from collections import Counter
from html.parser import HTMLParser
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
import auth  # noqa: E402
from database.models import User  # noqa: E402


def _extract_token(client, path="/login"):
    page = client.get(path).get_data(as_text=True)
    m = re.search(r"name=.csrf_token. value=.([^'\"]+)", page) or re.search(
        r"name=.csrf-token. content=.([^'\"]+)", page
    )
    return m.group(1) if m else None


class PortalProfileTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "profile_users.db")
        self.flask_app = app_module.app
        self.old_db = self.flask_app.config["AUTH_DB_PATH"]
        self.flask_app.config["AUTH_DB_PATH"] = self.db
        self.flask_app.config["TESTING"] = True

        self.users = {
            "admin": auth.create_user("prof_admin", "AdminOldPass123", "admin", self.db),
            "source": auth.create_user("prof_source", "SourceOldPass123", "source", self.db),
            "receiver": auth.create_user("prof_rx", "ReceiverOldPass123", "receiver", self.db),
        }
        self.passwords = {
            "admin": "AdminOldPass123",
            "source": "SourceOldPass123",
            "receiver": "ReceiverOldPass123",
        }

    def tearDown(self):
        self.flask_app.config["AUTH_DB_PATH"] = self.old_db
        self.tmpdir.cleanup()

    def _login(self, username, password, portal):
        c = self.flask_app.test_client()
        tok = _extract_token(c, "/login")
        r = c.post("/login", data={"username": username, "password": password, "csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], portal)
        return c, _extract_token(c, portal)

    def _db_user_row(self, user_id):
        eng = create_engine(f"sqlite:///{os.path.abspath(self.db)}", poolclass=NullPool)
        try:
            with Session(eng) as sess:
                return sess.execute(select(User).where(User.id == user_id)).scalar_one()
        finally:
            eng.dispose()

    def test_all_three_portals_render_profile_ui_unique_ids_and_valid_js(self):
        void_tags = {
            "area", "base", "br", "col", "embed", "hr", "img",
            "input", "link", "meta", "param", "source", "track", "wbr",
        }
        node_bin = shutil.which("node")

        for role, portal in (("admin", "/admin"), ("source", "/source"), ("receiver", "/receiver")):
            c, _ = self._login(self.users[role]["username"], self.passwords[role], portal)
            html = c.get(portal).get_data(as_text=True)

            for needle in (
                'data-section="profile"',
                'id="panel-profile"',
                'id="profileInfoSection"',
                'id="profilePasswordSection"',
                'id="profilePasswordForm"',
                'id="profileUsername"',
                'id="profileRole"',
                'id="profileStatus"',
                'id="profileCreatedAt"',
                'id="profileCurrentPw"',
                'id="profileNewPw"',
                'id="profileConfirmPw"',
                'id="profilePwBtn"',
                "fetchProfile()",
                "submitProfilePasswordChange(event)",
            ):
                self.assertIn(needle, html, f"Missing {needle} in {portal}")

            class IntegrityParser(HTMLParser):
                def __init__(self):
                    super().__init__()
                    self.ids = []
                    self.stack = []
                    self.errors = []

                def handle_startendtag(self, tag, attrs):
                    ln = self.getpos()[0]
                    for k, v in attrs:
                        if k == "id":
                            self.ids.append((v, ln))

                def handle_starttag(self, tag, attrs):
                    ln = self.getpos()[0]
                    for k, v in attrs:
                        if k == "id":
                            self.ids.append((v, ln))
                    if tag not in void_tags:
                        self.stack.append((tag, ln))

                def handle_endtag(self, tag):
                    if tag in void_tags:
                        return
                    ln = self.getpos()[0]
                    if not self.stack:
                        self.errors.append(f"Unexpected </{tag}> at {ln}")
                        return
                    top, top_ln = self.stack[-1]
                    if top == tag:
                        self.stack.pop()
                    else:
                        self.errors.append(f"Mismatched </{tag}> at {ln}, expected </{top}> at {top_ln}")

            parser = IntegrityParser()
            parser.feed(html)
            self.assertEqual(parser.errors, [], f"HTML errors in {portal}: {parser.errors}")
            self.assertEqual(parser.stack, [], f"Unclosed tags in {portal}: {parser.stack}")
            dupes = [k for k, cnt in Counter(x[0] for x in parser.ids).items() if cnt > 1]
            self.assertEqual(dupes, [], f"Duplicate HTML IDs in {portal}: {dupes}")

            dom_ids = {x[0] for x in parser.ids}
            js_ids = set(re.findall(r"""getElementById\(['"]([^'"]+)['"]\)""", html))
            self.assertEqual(js_ids - dom_ids, set(), f"Missing JS targets in {portal}")

            if node_bin:
                scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.DOTALL | re.IGNORECASE)
                for idx, src in enumerate(scripts):
                    if not src.strip():
                        continue
                    js_file = os.path.join(self.tmpdir.name, f"{role}_{idx}.js")
                    with open(js_file, "w", encoding="utf-8") as fh:
                        fh.write(src)
                    res = subprocess.run([node_bin, "--check", js_file], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, f"JS syntax error in {portal}: {res.stderr}")

    def test_profile_retrieval_and_password_change_invalidates_sessions_for_all_roles(self):
        for role, portal in (("admin", "/admin"), ("source", "/source"), ("receiver", "/receiver")):
            uname = self.users[role]["username"]
            old_pw = self.passwords[role]
            new_pw = f"New{role.title()}Pass999!"
            uid = self.users[role]["id"]

            # Login with two independent sessions (Browser A + Browser B)
            c1, tok1 = self._login(uname, old_pw, portal)
            c2, _tok2 = self._login(uname, old_pw, portal)

            r_prof = c1.get("/api/profile")
            self.assertEqual(r_prof.status_code, 200)
            prof = r_prof.json["profile"]
            self.assertEqual(prof["username"], uname)
            self.assertEqual(prof["role"], role)
            self.assertTrue(prof["is_active"])
            self.assertIsNotNone(prof["created_at"])
            self.assertNotIn("password_hash", r_prof.get_data(as_text=True))
            self.assertNotIn("pw_ver", r_prof.get_data(as_text=True))

            before_row = self._db_user_row(uid)

            # Change password via PUT (receiver) / POST (admin, source)
            method = "put" if role == "receiver" else "post"
            r_chg = getattr(c1, method)(
                "/api/profile/password",
                json={
                    "current_password": old_pw,
                    "new_password": new_pw,
                    "confirm_password": new_pw,
                },
                headers={"X-CSRFToken": tok1},
            )
            self.assertEqual(r_chg.status_code, 200, r_chg.get_json())
            self.assertTrue(r_chg.json["reauth_required"])
            self.assertNotIn(old_pw, r_chg.get_data(as_text=True))
            self.assertNotIn(new_pw, r_chg.get_data(as_text=True))

            after_row = self._db_user_row(uid)
            self.assertNotEqual(after_row.password_hash, before_row.password_hash)
            self.assertIsNotNone(after_row.updated_at)

            # Both current session (c1) AND pre-existing session (c2) are invalidated
            self.assertEqual(c1.get("/api/profile").status_code, 401)
            self.assertEqual(c1.get("/api/me").status_code, 401)
            self.assertEqual(c2.get("/api/profile").status_code, 401)
            self.assertEqual(c2.get(portal).status_code, 302)

            # Old password is rejected on login; new password succeeds
            c_old = self.flask_app.test_client()
            t_old = _extract_token(c_old, "/login")
            r_old = c_old.post("/login", data={"username": uname, "password": old_pw, "csrf_token": t_old})
            self.assertEqual(r_old.status_code, 401)

            c_new, _ = self._login(uname, new_pw, portal)
            self.assertEqual(c_new.get("/api/profile").status_code, 200)

    def test_password_change_validation_csrf_anonymous_and_cross_account_isolation(self):
        anon = self.flask_app.test_client()
        self.assertEqual(anon.get("/api/profile").status_code, 401)
        tok_anon = anon.get("/api/csrf-token").json["csrf_token"]
        self.assertEqual(
            anon.post(
                "/api/profile/password",
                json={"current_password": "x", "new_password": "Password123", "confirm_password": "Password123"},
                headers={"X-CSRFToken": tok_anon},
            ).status_code,
            401,
        )

        c_src, tok_src = self._login("prof_source", "SourceOldPass123", "/source")

        # Missing CSRF -> 400
        self.assertEqual(
            c_src.post(
                "/api/profile/password",
                json={"current_password": "SourceOldPass123", "new_password": "NewValidPass123", "confirm_password": "NewValidPass123"},
            ).status_code,
            400,
        )

        bad_cases = [
            {"current_password": "WrongCurrent123", "new_password": "NewValidPass123", "confirm_password": "NewValidPass123"},
            {"current_password": "", "new_password": "NewValidPass123", "confirm_password": "NewValidPass123"},
            {"current_password": "SourceOldPass123", "new_password": "NewValidPass123", "confirm_password": "MismatchPass123"},
            {"current_password": "SourceOldPass123", "new_password": "short", "confirm_password": "short"},
            {"current_password": "SourceOldPass123", "new_password": "SourceOldPass123", "confirm_password": "SourceOldPass123"},
            {"current_password": "SourceOldPass123", "new_password": "NewValidPass123"},  # missing confirm
        ]
        for body in bad_cases:
            r = c_src.post("/api/profile/password", json=body, headers={"X-CSRFToken": tok_src})
            self.assertEqual(r.status_code, 400, body)

        # User cannot tamper with user_id / id / role / username / is_active to affect another user (admin)
        admin_before = self._db_user_row(self.users["admin"]["id"])
        r_tamper = c_src.post(
            "/api/profile/password",
            json={
                "user_id": self.users["admin"]["id"],
                "id": self.users["admin"]["id"],
                "role": "admin",
                "username": "hijacked_admin",
                "is_active": False,
                "current_password": "SourceOldPass123",
                "new_password": "SourceNewPass777",
                "confirm_password": "SourceNewPass777",
            },
            headers={"X-CSRFToken": tok_src},
        )
        self.assertEqual(r_tamper.status_code, 200)

        admin_after = self._db_user_row(self.users["admin"]["id"])
        src_after = self._db_user_row(self.users["source"]["id"])
        self.assertEqual(admin_after.password_hash, admin_before.password_hash)
        self.assertEqual(admin_after.username, "prof_admin")
        self.assertEqual(src_after.username, "prof_source")
        self.assertEqual(src_after.role, "source")
        self.assertTrue(src_after.is_active)

    def test_demo_profile_mode_isolated_and_does_not_store_passwords_or_touch_db(self):
        real_admin_before = self._db_user_row(self.users["admin"]["id"]).password_hash

        # Real users cannot access /api/demo/profile*
        c_real, tok_real = self._login("prof_admin", "AdminOldPass123", "/admin")
        self.assertEqual(c_real.get("/api/demo/profile").status_code, 403)
        self.assertEqual(
            c_real.post(
                "/api/demo/profile/password",
                json={"current_password": "a", "new_password": "NewDemoPass123", "confirm_password": "NewDemoPass123"},
                headers={"X-CSRFToken": tok_real},
            ).status_code,
            403,
        )

        for role, portal in (("admin", "/admin"), ("source", "/source"), ("receiver", "/receiver")):
            c_demo = self.flask_app.test_client()
            t_home = _extract_token(c_demo, "/")
            self.assertEqual(c_demo.post(f"/demo/login/{role}", data={"csrf_token": t_home}).status_code, 302)
            tok_demo = _extract_token(c_demo, portal)

            # Demo session strictly blocked from real /api/profile*
            self.assertEqual(c_demo.get("/api/profile").status_code, 403)
            self.assertEqual(
                c_demo.post(
                    "/api/profile/password",
                    json={"current_password": "x", "new_password": "NewDemoPass123", "confirm_password": "NewDemoPass123"},
                    headers={"X-CSRFToken": tok_demo},
                ).status_code,
                403,
            )

            r_dp = c_demo.get("/api/demo/profile")
            self.assertEqual(r_dp.status_code, 200)
            self.assertTrue(r_dp.json["demo_mode"])
            self.assertEqual(r_dp.json["profile"]["username"], f"demo_{role}")
            self.assertEqual(r_dp.json["profile"]["role"], role)

            secret_pw = "DemoSecretPass999!"
            r_dchg = c_demo.post(
                "/api/demo/profile/password",
                json={"current_password": "DemoCurrent1", "new_password": secret_pw, "confirm_password": secret_pw},
                headers={"X-CSRFToken": tok_demo},
            )
            self.assertEqual(r_dchg.status_code, 200)
            self.assertTrue(r_dchg.json["simulated"])
            self.assertTrue(r_dchg.json["demo_mode"])
            self.assertFalse(r_dchg.json["reauth_required"])
            self.assertIn("simulated", r_dchg.json["message"].lower())
            self.assertNotIn(secret_pw, r_dchg.get_data(as_text=True))

            # Demo session stays active and simulated count increments without storing passwords
            demo_sid = c_demo.get("/api/me").json["demo_sid"]
            st = app_module.DEMO_SANDBOX._get(demo_sid)
            self.assertNotIn(secret_pw, str(st.users))
            self.assertNotIn(secret_pw, "\n".join(st.logs))
            self.assertEqual(c_demo.get("/api/demo/profile").json["profile"]["password_reset_count"], 1)

        self.assertEqual(self._db_user_row(self.users["admin"]["id"]).password_hash, real_admin_before)

    def test_max_password_length_256_enforced_in_real_and_demo_modes(self):
        too_long = "P" * (auth.MAX_PASSWORD_LENGTH + 1)
        exact_max = "M" * auth.MAX_PASSWORD_LENGTH

        # 1. Real account: 257 chars rejected cleanly; 256 chars accepted
        c_src, tok_src = self._login("prof_source", "SourceOldPass123", "/source")
        r_over_new = c_src.post(
            "/api/profile/password",
            json={"current_password": "SourceOldPass123", "new_password": too_long, "confirm_password": too_long},
            headers={"X-CSRFToken": tok_src},
        )
        self.assertEqual(r_over_new.status_code, 400)
        self.assertIn("256", r_over_new.json["error"])

        r_over_cur = c_src.post(
            "/api/profile/password",
            json={"current_password": too_long, "new_password": "ValidNewPass123", "confirm_password": "ValidNewPass123"},
            headers={"X-CSRFToken": tok_src},
        )
        self.assertEqual(r_over_cur.status_code, 400)
        self.assertIn("256", r_over_cur.json["error"])

        r_exact = c_src.post(
            "/api/profile/password",
            json={"current_password": "SourceOldPass123", "new_password": exact_max, "confirm_password": exact_max},
            headers={"X-CSRFToken": tok_src},
        )
        self.assertEqual(r_exact.status_code, 200)
        self._login("prof_source", exact_max, "/source")

        # 2. Demo mode: 257 chars rejected cleanly; 256 chars accepted in memory
        c_demo = self.flask_app.test_client()
        t_home = _extract_token(c_demo, "/")
        self.assertEqual(c_demo.post("/demo/login/source", data={"csrf_token": t_home}).status_code, 302)
        tok_demo = _extract_token(c_demo, "/source")

        r_demo_over = c_demo.post(
            "/api/demo/profile/password",
            json={"current_password": "DemoCurrent1", "new_password": too_long, "confirm_password": too_long},
            headers={"X-CSRFToken": tok_demo},
        )
        self.assertEqual(r_demo_over.status_code, 400)
        self.assertIn("256", r_demo_over.json["error"])

        r_demo_over_cur = c_demo.post(
            "/api/demo/profile/password",
            json={"current_password": too_long, "new_password": "ValidNewPass123", "confirm_password": "ValidNewPass123"},
            headers={"X-CSRFToken": tok_demo},
        )
        self.assertEqual(r_demo_over_cur.status_code, 400)
        self.assertIn("256", r_demo_over_cur.json["error"])

        r_demo_exact = c_demo.post(
            "/api/demo/profile/password",
            json={"current_password": "DemoCurrent1", "new_password": exact_max, "confirm_password": exact_max},
            headers={"X-CSRFToken": tok_demo},
        )
        self.assertEqual(r_demo_exact.status_code, 200)
        self.assertTrue(r_demo_exact.json["simulated"])

    def test_admin_password_reset_invalidates_all_existing_user_sessions(self):
        # Target user logs in across two separate browser sessions, while unrelated receiver also stays logged in
        c_src_1, _ = self._login("prof_source", "SourceOldPass123", "/source")
        c_src_2, _ = self._login("prof_source", "SourceOldPass123", "/source")
        c_rx_other, _ = self._login("prof_rx", "ReceiverOldPass123", "/receiver")

        c_adm, tok_adm = self._login("prof_admin", "AdminOldPass123", "/admin")
        src_uid = self.users["source"]["id"]
        new_pw = "AdminResetPass987!"

        r_reset = c_adm.put(
            f"/api/admin/users/{src_uid}",
            json={"password": new_pw, "password_confirm": new_pw},
            headers={"X-CSRFToken": tok_adm},
        )
        self.assertEqual(r_reset.status_code, 200)

        # All previously authenticated sessions for prof_source immediately become invalid
        for stale_client in (c_src_1, c_src_2):
            self.assertEqual(stale_client.get("/api/profile").status_code, 401)
            self.assertEqual(stale_client.get("/api/me").status_code, 401)
            r_page = stale_client.get("/source")
            self.assertEqual(r_page.status_code, 302)
            self.assertIn("/login", r_page.headers["Location"])

        # Other users' sessions remain completely unaffected
        self.assertEqual(c_adm.get("/api/profile").status_code, 200)
        self.assertEqual(c_rx_other.get("/api/profile").status_code, 200)

        # Old password rejected; new admin-set password succeeds
        c_old = self.flask_app.test_client()
        t_old = _extract_token(c_old, "/login")
        self.assertEqual(
            c_old.post("/login", data={"username": "prof_source", "password": "SourceOldPass123", "csrf_token": t_old}).status_code,
            401,
        )
        c_new, _ = self._login("prof_source", new_pw, "/source")
        self.assertEqual(c_new.get("/api/profile").status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
