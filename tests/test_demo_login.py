"""Stage 7.1 tests: One-Click Demo Login, isolated DemoSandbox, and backend RBAC enforcement."""

import io
import os
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
import auth  # noqa: E402


def _extract_csrf(client, path="/"):
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html) or re.search(
        r'name="csrf-token" content="([^"]+)"', html
    )
    return m.group(1) if m else None


class OneClickDemoLoginTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "demo_login_test.db")
        self.flask_app = app_module.app
        self.old_db = self.flask_app.config["AUTH_DB_PATH"]
        self.flask_app.config["AUTH_DB_PATH"] = self.db
        self.flask_app.config["TESTING"] = True
        auth.init_db(self.db)

    def tearDown(self):
        self.flask_app.config["AUTH_DB_PATH"] = self.old_db
        self.tmpdir.cleanup()

    def _start_demo(self, role):
        c = self.flask_app.test_client()
        tok = _extract_csrf(c, "/")
        self.assertTrue(tok)
        r = c.post(f"/demo/login/{role}", data={"csrf_token": tok})
        return c, r

    def test_portal_selection_omits_demo_login_buttons_and_renders_login_and_guest(self):
        c = self.flask_app.test_client()
        r = c.get("/")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        for removed in (
            'action="/demo/login/admin"',
            "Admin Demo Login",
            'action="/demo/login/source"',
            "Source Demo Login",
            'action="/demo/login/receiver"',
            "Receiver Demo Login",
        ):
            self.assertNotIn(removed, html)
        for needle in (
            'href="/login?next=/admin"',
            'href="/guest/admin"',
            'href="/login?next=/source"',
            'href="/guest/source"',
            'href="/login?next=/receiver"',
            'href="/guest/receiver"',
        ):
            self.assertIn(needle, html)

    def test_demo_login_requires_csrf_and_valid_role(self):
        c = self.flask_app.test_client()
        self.assertEqual(c.post("/demo/login/admin").status_code, 400)
        self.assertEqual(c.post("/demo/exit").status_code, 400)
        tok = _extract_csrf(c, "/")
        self.assertEqual(c.post("/demo/login/superuser", data={"csrf_token": tok}).status_code, 404)

    def test_one_click_demo_login_redirects_to_real_portals_with_banner_and_exit_demo(self):
        for role, portal_path in (("admin", "/admin"), ("source", "/source"), ("receiver", "/receiver")):
            c, r = self._start_demo(role)
            self.assertEqual(r.status_code, 302)
            self.assertEqual(r.headers["Location"], portal_path)

            me = c.get("/api/me")
            self.assertEqual(me.status_code, 200)
            self.assertEqual(me.json["role"], role)
            self.assertTrue(me.json["is_demo"])

            page = c.get(portal_path)
            self.assertEqual(page.status_code, 200)
            body = page.get_data(as_text=True)
            self.assertIn("DEMO MODE &mdash; SIMULATED DATA", body)
            self.assertIn('action="/demo/exit"', body)
            self.assertIn("Exit Demo", body)
            self.assertIn("/api/demo/", body)

            exit_tok = _extract_csrf(c, portal_path)
            r_exit = c.post("/demo/exit", data={"csrf_token": exit_tok})
            self.assertEqual(r_exit.status_code, 302)
            self.assertEqual(r_exit.headers["Location"], "/")
            self.assertEqual(c.get("/api/me").status_code, 401)
            self.assertEqual(c.get(portal_path).status_code, 302)

    def test_demo_sessions_strictly_blocked_from_all_real_operational_apis(self):
        for role in ("admin", "source", "receiver"):
            real_api_calls = [
                ("get", "/api/admin/users", {}),
                ("post", "/api/admin/users", {"json": {"username": "hack", "password": "Password123", "role": "source"}}),
                ("put", "/api/admin/users/1", {"json": {"is_active": False}}),
                ("get", "/api/nodes", {}),
                ("post", "/api/nodes", {"json": {"driver": "e22"}}),
                ("post", "/api/sim/start", {}),
                ("post", "/api/sim/stop", {}),
                ("post", "/api/preview", {"json": {"duty_cycle": 10}}),
                ("get", "/api/config", {}),
                ("post", "/api/config", {"json": {"duty_cycle": 10}}),
                ("put", "/api/config", {"json": {"duty_cycle": 10}}),
                ("post", "/api/broadcast", {"data": {"file": (io.BytesIO(b"x"), "a.bin")}}),
                ("post", "/api/stop", {}),
                ("get", "/api/logs", {}),
                ("get", "/api/download", {}),
                ("get", "/api/source/config", {}),
                ("post", "/api/source/config", {"json": {"duty_cycle": 5}}),
                ("post", "/api/source/config/preview", {"json": {"duty_cycle": 5}}),
                ("get", "/api/source/receivers", {}),
                ("post", "/api/source/broadcast", {"data": {"file": (io.BytesIO(b"x"), "a.bin"), "receiver_id": "2"}}),
                ("get", "/api/source/status", {}),
                ("post", "/api/source/stop", {}),
                ("get", "/api/receiver/status", {}),
                ("get", "/api/receiver/files", {}),
                ("get", "/api/receiver/download", {}),
            ]
            c, _ = self._start_demo(role)
            tok = c.get("/api/csrf-token").json["csrf_token"]
            for method, path, kw in real_api_calls:
                r = getattr(c, method)(path, headers={"X-CSRFToken": tok}, **kw)
                self.assertEqual(r.status_code, 403, (role, method, path))

    def test_demo_role_isolation_across_portals_and_demo_apis(self):
        c_adm, _ = self._start_demo("admin")
        self.assertEqual(c_adm.get("/source").status_code, 403)
        self.assertEqual(c_adm.get("/receiver").status_code, 403)
        self.assertEqual(c_adm.get("/api/demo/source/status").status_code, 403)
        self.assertEqual(c_adm.get("/api/demo/source/config").status_code, 403)
        self.assertEqual(c_adm.get("/api/demo/receiver/status").status_code, 403)

        c_src, _ = self._start_demo("source")
        self.assertEqual(c_src.get("/admin").status_code, 403)
        self.assertEqual(c_src.get("/receiver").status_code, 403)
        self.assertEqual(c_src.get("/api/demo/admin/users").status_code, 403)
        self.assertEqual(c_src.get("/api/demo/receiver/status").status_code, 403)

        c_rx, _ = self._start_demo("receiver")
        self.assertEqual(c_rx.get("/admin").status_code, 403)
        self.assertEqual(c_rx.get("/source").status_code, 403)
        self.assertEqual(c_rx.get("/api/demo/admin/users").status_code, 403)
        self.assertEqual(c_rx.get("/api/demo/source/status").status_code, 403)

    def test_real_users_and_anonymous_cannot_use_demo_apis_and_real_portal_has_no_demo_banner(self):
        auth.create_user("real_admin", "AdminPass123", "admin", self.db)
        c_anon = self.flask_app.test_client()
        self.assertEqual(c_anon.get("/api/demo/admin/users").status_code, 401)
        self.assertEqual(c_anon.get("/api/demo/source/status").status_code, 401)
        self.assertEqual(c_anon.get("/api/demo/receiver/status").status_code, 401)

        c_real = self.flask_app.test_client()
        tok = _extract_csrf(c_real, "/login")
        r = c_real.post("/login", data={"username": "real_admin", "password": "AdminPass123", "csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(c_real.get("/api/demo/admin/users").status_code, 403)
        admin_html = c_real.get("/admin").get_data(as_text=True)
        self.assertNotIn("demoSessionBanner", admin_html)

    @patch("app.save_nodes_config")
    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    @patch("app.requests.get")
    def test_demo_sandbox_operations_are_interactive_and_never_touch_real_resources(
        self, mock_get, mock_post, mock_popen, mock_save_nodes
    ):
        # 1. Admin Demo operations
        c_adm, _ = self._start_demo("admin")
        tok_adm = c_adm.get("/api/csrf-token").json["csrf_token"]
        headers_adm = {"X-CSRFToken": tok_adm}

        r_create = c_adm.post(
            "/api/demo/admin/users",
            json={"username": "sandbox_src", "password": "Password123", "password_confirm": "Password123", "role": "source"},
            headers=headers_adm,
        )
        self.assertEqual(r_create.status_code, 201)
        new_uid = r_create.json["user"]["id"]
        self.assertEqual(auth.list_users(self.db), [])

        r_upd = c_adm.put(f"/api/demo/admin/users/{new_uid}", json={"is_active": False}, headers=headers_adm)
        self.assertEqual(r_upd.status_code, 200)
        self.assertFalse(r_upd.json["user"]["is_active"])

        self.assertEqual(c_adm.get("/api/demo/nodes").status_code, 200)
        self.assertEqual(c_adm.post("/api/demo/nodes", json={"driver": "sim"}, headers=headers_adm).status_code, 200)
        self.assertEqual(c_adm.post("/api/demo/sim/stop", headers=headers_adm).status_code, 200)
        self.assertEqual(c_adm.post("/api/demo/sim/start", headers=headers_adm).status_code, 200)
        self.assertEqual(c_adm.post("/api/demo/preview", json={"duty_cycle": 10}, headers=headers_adm).status_code, 200)
        r_bc = c_adm.post(
            "/api/demo/broadcast",
            data={"file": (io.BytesIO(b"DEMO_ADMIN_FILE"), "admin_demo.bin")},
            headers=headers_adm,
        )
        self.assertEqual(r_bc.status_code, 200)
        self.assertEqual(c_adm.get("/api/demo/logs").json["filename"], "admin_demo.bin")
        r_dl = c_adm.get("/api/demo/download")
        self.assertEqual(r_dl.status_code, 200)
        self.assertIn(b"LORAMESH_DEMO_SAMPLE_SIMULATED_FILE", r_dl.data)
        self.assertEqual(r_dl.headers.get("X-LoRaMesh-Demo-Simulated"), "true")
        self.assertIn('filename="demo_sample_admin_demo.bin"', r_dl.headers.get("Content-Disposition", ""))
        self.assertEqual(c_adm.post("/api/demo/stop", headers=headers_adm).status_code, 200)

        # 2. Source Demo operations (including simulated LoRa config get/preview/save)
        c_src, _ = self._start_demo("source")
        tok_src = c_src.get("/api/csrf-token").json["csrf_token"]
        headers_src = {"X-CSRFToken": tok_src}
        self.assertEqual(c_src.get("/api/demo/source/config").status_code, 200)
        self.assertEqual(
            c_src.post("/api/demo/source/config/preview", json={"freq_band": "EU868", "duty_cycle": 2.0}, headers=headers_src).status_code,
            200,
        )
        r_scfg = c_src.post(
            "/api/demo/source/config",
            json={"freq_band": "EU868", "tx_power": 17, "air_rate": "9.6", "duty_cycle": 2.0, "chunk_size": 64},
            headers=headers_src,
        )
        self.assertEqual(r_scfg.status_code, 200)
        self.assertEqual(r_scfg.json["config"]["freq_band"], "EU868")

        r_rxlist = c_src.get("/api/demo/source/receivers")
        self.assertEqual(r_rxlist.status_code, 200)
        self.assertGreaterEqual(len(r_rxlist.json["receivers"]), 1)
        rx_id = str(r_rxlist.json["receivers"][0]["id"])
        r_sbc = c_src.post(
            "/api/demo/source/broadcast",
            data={"file": (io.BytesIO(b"DEMO_SOURCE_FILE"), "src_demo.bin"), "receiver_id": rx_id},
            headers=headers_src,
        )
        self.assertEqual(r_sbc.status_code, 200)
        self.assertEqual(c_src.get("/api/demo/source/status").json["filename"], "src_demo.bin")
        self.assertEqual(c_src.post("/api/demo/source/stop", headers=headers_src).status_code, 200)

        # 3. Receiver Demo operations
        c_rx, _ = self._start_demo("receiver")
        r_rst = c_rx.get("/api/demo/receiver/status")
        self.assertEqual(r_rst.status_code, 200)
        self.assertTrue(r_rst.json["demo_mode"])
        r_rfiles = c_rx.get("/api/demo/receiver/files")
        self.assertEqual(r_rfiles.status_code, 200)
        self.assertEqual(len(r_rfiles.json["files"]), 1)
        r_rdl = c_rx.get("/api/demo/receiver/download")
        self.assertEqual(r_rdl.status_code, 200)
        self.assertIn(b"LORAMESH_DEMO_SAMPLE_SIMULATED_FILE", r_rdl.data)
        self.assertEqual(r_rdl.headers.get("X-LoRaMesh-Demo-Simulated"), "true")
        self.assertIn('filename="demo_sample_', r_rdl.headers.get("Content-Disposition", ""))

        mock_get.assert_not_called()
        mock_post.assert_not_called()
        mock_popen.assert_not_called()
        mock_save_nodes.assert_not_called()

    def test_demo_exit_does_not_log_out_normal_authenticated_users(self):
        auth.create_user("normal_admin", "AdminPass123", "admin", self.db)
        c = self.flask_app.test_client()
        tok = _extract_csrf(c, "/login")
        self.assertEqual(
            c.post("/login", data={"username": "normal_admin", "password": "AdminPass123", "csrf_token": tok}).status_code,
            302,
        )
        api_tok = c.get("/api/csrf-token").json["csrf_token"]
        r_html = c.post("/demo/exit", data={"csrf_token": api_tok})
        self.assertEqual(r_html.status_code, 302)
        self.assertEqual(r_html.headers["Location"], "/admin")
        self.assertEqual(c.get("/api/me").status_code, 200)
        self.assertEqual(c.get("/api/me").json["username"], "normal_admin")

        r_json = c.post("/demo/exit", json={}, headers={"X-CSRFToken": api_tok})
        self.assertEqual(r_json.status_code, 403)
        self.assertEqual(c.get("/api/me").status_code, 200)

    def test_simulated_receiver_lifecycle_consistency_after_stop_and_restart(self):
        c_adm, _ = self._start_demo("admin")
        tok = c_adm.get("/api/csrf-token").json["csrf_token"]
        sid = c_adm.get("/api/me").json["demo_sid"]

        self.assertEqual(c_adm.post("/api/demo/stop", headers={"X-CSRFToken": tok}).status_code, 200)
        self.assertEqual(c_adm.get("/api/demo/download").status_code, 404)

        rx_st = app_module.DEMO_SANDBOX.get_receiver_status(sid)
        self.assertEqual(rx_st["status"], "idle")
        self.assertFalse(rx_st["file_ready"])
        self.assertEqual(rx_st["progress_pct"], 0)
        self.assertIsNone(rx_st["sha_ok"])
        self.assertEqual(app_module.DEMO_SANDBOX.get_receiver_files(sid)["files"], [])
        self.assertEqual(app_module.DEMO_SANDBOX.get_demo_download(sid), (None, None))

        c_rx, _ = self._start_demo("receiver")
        rx_sid = c_rx.get("/api/me").json["demo_sid"]
        app_module.DEMO_SANDBOX.stop_broadcast(rx_sid)
        self.assertEqual(c_rx.get("/api/demo/receiver/status").json["status"], "idle")
        self.assertFalse(c_rx.get("/api/demo/receiver/status").json["file_ready"])
        self.assertEqual(c_rx.get("/api/demo/receiver/files").json["files"], [])
        self.assertEqual(c_rx.get("/api/demo/receiver/download").status_code, 404)

        app_module.DEMO_SANDBOX.start_broadcast(rx_sid, "ota_demo.bin", 128)
        self.assertEqual(c_rx.get("/api/demo/receiver/status").json["status"], "complete")
        r_dl = c_rx.get("/api/demo/receiver/download")
        self.assertEqual(r_dl.status_code, 200)
        self.assertEqual(r_dl.headers.get("X-LoRaMesh-Demo-Simulated"), "true")
        self.assertIn('filename="demo_sample_ota_demo.bin"', r_dl.headers.get("Content-Disposition", ""))

    def test_simulated_password_reset_updates_sandbox_state_without_storing_plaintext(self):
        c_adm, _ = self._start_demo("admin")
        tok = c_adm.get("/api/csrf-token").json["csrf_token"]
        secret_pw = "SuperSecretDemoPw99!"
        r = c_adm.put(
            "/api/demo/admin/users/2",
            json={"password": secret_pw, "password_confirm": secret_pw},
            headers={"X-CSRFToken": tok},
        )
        self.assertEqual(r.status_code, 200)
        user_obj = r.json["user"]
        self.assertEqual(user_obj["password_reset_count"], 1)
        self.assertIsNotNone(user_obj["password_updated_at"])
        self.assertNotIn(secret_pw, str(r.json))

        logs = c_adm.get("/api/demo/logs").json["logs"]
        joined = "\n".join(logs)
        self.assertIn("Password reset simulated", joined)
        self.assertNotIn(secret_pw, joined)

    def test_demo_upload_size_limit_rejects_oversized_files(self):
        oversized = b"A" * (app_module.DEMO_MAX_UPLOAD_BYTES + 1)

        c_adm, _ = self._start_demo("admin")
        tok_adm = c_adm.get("/api/csrf-token").json["csrf_token"]
        r_adm = c_adm.post(
            "/api/demo/broadcast",
            data={"file": (io.BytesIO(oversized), "huge.bin")},
            headers={"X-CSRFToken": tok_adm},
        )
        self.assertEqual(r_adm.status_code, 413)
        self.assertIn("limit", r_adm.json["error"].lower())

        c_src, _ = self._start_demo("source")
        tok_src = c_src.get("/api/csrf-token").json["csrf_token"]
        r_src = c_src.post(
            "/api/demo/source/broadcast",
            data={"file": (io.BytesIO(oversized), "huge.bin"), "receiver_id": "3"},
            headers={"X-CSRFToken": tok_src},
        )
        self.assertEqual(r_src.status_code, 413)
        self.assertIn("limit", r_src.json["error"].lower())

    def test_separate_demo_sessions_are_isolated_from_each_other(self):
        c1, _ = self._start_demo("admin")
        c2, _ = self._start_demo("admin")
        tok1 = c1.get("/api/csrf-token").json["csrf_token"]

        r_create = c1.post(
            "/api/demo/admin/users",
            json={"username": "only_in_sess1", "password": "Password123", "password_confirm": "Password123", "role": "source"},
            headers={"X-CSRFToken": tok1},
        )
        self.assertEqual(r_create.status_code, 201)
        self.assertEqual(c1.post("/api/demo/stop", headers={"X-CSRFToken": tok1}).status_code, 200)

        u1 = [u["username"] for u in c1.get("/api/demo/admin/users").json["users"]]
        u2 = [u["username"] for u in c2.get("/api/demo/admin/users").json["users"]]
        self.assertIn("only_in_sess1", u1)
        self.assertNotIn("only_in_sess1", u2)
        self.assertEqual(c1.get("/api/demo/logs").json["status"], "idle")
        self.assertEqual(c2.get("/api/demo/logs").json["status"], "complete")

    def test_demo_admin_config_isolated_from_real_db_and_rbaced(self):
        from database import load_radio_config_from_db

        db_uri = f"sqlite:///{self.db}"
        self.assertIsNone(load_radio_config_from_db(db_uri=db_uri))

        c_adm, _ = self._start_demo("admin")
        tok_adm = c_adm.get("/api/csrf-token").json["csrf_token"]
        headers_adm = {"X-CSRFToken": tok_adm}

        # 1. GET & POST/PUT /api/demo/config use in-memory DemoSandbox only
        r_get = c_adm.get("/api/demo/config")
        self.assertEqual(r_get.status_code, 200)
        self.assertTrue(r_get.json["demo_mode"])
        self.assertEqual(r_get.json["config"]["freq_band"], "IN865")

        r_save = c_adm.post(
            "/api/demo/config",
            json={"freq_band": "EU868", "tx_power": 17, "air_rate": "9.6", "duty_cycle": 5.0, "chunk_size": 128},
            headers=headers_adm,
        )
        self.assertEqual(r_save.status_code, 200)
        self.assertEqual(r_save.json["status"], "saved")
        self.assertTrue(r_save.json["demo_mode"])
        self.assertEqual(r_save.json["config"]["freq_band"], "EU868")
        self.assertEqual(c_adm.get("/api/demo/config").json["config"]["chunk_size"], 128)

        # Real DB remains completely untouched
        self.assertIsNone(load_radio_config_from_db(db_uri=db_uri))

        # 2. Invalid values return 400; active demo broadcast returns 409
        self.assertEqual(c_adm.post("/api/demo/config", json={"duty_cycle": True}, headers=headers_adm).status_code, 400)
        demo_sid = c_adm.get("/api/me").json["demo_sid"]
        st = app_module.DEMO_SANDBOX._get(demo_sid)
        old_status = st.status
        st.status = "running"
        try:
            self.assertEqual(c_adm.put("/api/demo/config", json={"duty_cycle": 6.0}, headers=headers_adm).status_code, 409)
        finally:
            st.status = old_status

        # 3. Demo Source and Demo Receiver blocked from /api/demo/config
        for other_role in ("source", "receiver"):
            c_other, _ = self._start_demo(other_role)
            tok_other = c_other.get("/api/csrf-token").json["csrf_token"]
            self.assertEqual(c_other.get("/api/demo/config").status_code, 403)
            self.assertEqual(
                c_other.post("/api/demo/config", json={"duty_cycle": 5.0}, headers={"X-CSRFToken": tok_other}).status_code,
                403,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
