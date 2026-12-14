"""Stage 4.1 tests: Source Portal Backend APIs, ownership, parameter lock, CSRF, and RBAC.

Uses a temporary SQLite database, temporary uploads/config paths, Flask's test client,
and mocked HTTP node agents + subprocesses. Never runs real LoRa hardware or processes.
"""

from collections import Counter
import copy
from html.parser import HTMLParser
import io
import json
import os
import re
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
import auth  # noqa: E402
from lora_config import build_runtime_config  # noqa: E402


def _extract_token(client, path="/login"):
    page = client.get(path).get_data(as_text=True)
    m = re.search(r"name=.csrf_token. value=.([^'\"]+)", page) or re.search(
        r"name=.csrf-token. content=.([^'\"]+)", page
    )
    return m.group(1) if m else None


class _FakeResponse:
    def __init__(self, status_code=200, payload=None, text="OK"):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.text = text

    def json(self):
        return self._payload


import threading


class _BlockingStdout:
    def __init__(self, done_event):
        self._done = done_event

    def readline(self):
        self._done.wait(timeout=5.0)
        return ""


class _FakeProc:
    def __init__(self, running=True):
        self._running = running
        self._done = threading.Event()
        if not running:
            self._done.set()
        self.stdout = _BlockingStdout(self._done)
        self.terminated = False

    def poll(self):
        return None if self._running else 0

    def terminate(self):
        self.terminated = True
        self._running = False
        self._done.set()

    def kill(self):
        self._running = False
        self._done.set()

    def wait(self, timeout=None):
        self._done.wait(timeout=timeout if timeout is not None else 5.0)
        self._running = False
        return 0


class SourcePortalBackendTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "stage4_users.db")
        self.uploads_dir = os.path.join(self.tmpdir.name, "uploads")
        os.makedirs(self.uploads_dir, exist_ok=True)
        self.runtime_cfg_path = os.path.join(self.tmpdir.name, "runtime_config.json")

        self.flask_app = app_module.app
        self.old_db = self.flask_app.config["AUTH_DB_PATH"]
        self.old_uploads = app_module.UPLOADS_DIR
        self.old_runtime_cfg = app_module.RUNTIME_CONFIG_PATH
        self.old_nodes_cfg = copy.deepcopy(app_module.ORCH.nodes_cfg)

        self.flask_app.config["AUTH_DB_PATH"] = self.db
        self.flask_app.config["TESTING"] = True
        app_module.UPLOADS_DIR = self.uploads_dir
        app_module.RUNTIME_CONFIG_PATH = self.runtime_cfg_path

        # Reset orchestrator state cleanly for each test
        self._reset_orch()
        app_module.ORCH.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "Relay 1", "host": "10.0.0.10", "port": 5001, "enabled": True},
                {"id": 1, "role": "relay", "label": "Relay 2", "host": "10.0.0.11", "port": 5002, "enabled": False},
                {"id": 2, "role": "receiver", "label": "Receiver Alpha", "host": "10.0.0.20", "port": 5003, "enabled": True},
                {"id": 3, "role": "receiver", "label": "Receiver Disabled", "host": "10.0.0.21", "port": 5004, "enabled": False},
                {"id": 4, "role": "receiver", "label": "Receiver Beta", "host": "10.0.0.22", "port": 5005, "enabled": True},
            ],
        }

        # Write a known Admin-configured runtime_config.json
        self.admin_cfg = build_runtime_config({
            "duty_cycle": 5.0,
            "freq_band": "EU868",
            "tx_power": 17,
            "air_rate": 4.8,
            "chunk_size": 50,
            "mode": "d2d",
            "driver": "sim",
            "sf_d2d": 10,
            "initial_sf": 7,
        })
        with open(self.runtime_cfg_path, "w", encoding="utf-8") as f:
            json.dump(self.admin_cfg, f, indent=2)

        self.admin = auth.create_user("admin_s4", "AdminSecret123", "admin", self.db)
        self.src1 = auth.create_user("source_one", "SourceSecret123", "source", self.db)
        self.src2 = auth.create_user("source_two", "SourceSecret456", "source", self.db)
        self.rx = auth.create_user("receiver_one", "ReceiverSecret123", "receiver", self.db)

    def tearDown(self):
        self._reset_orch()
        app_module.ORCH.nodes_cfg = self.old_nodes_cfg
        app_module.UPLOADS_DIR = self.old_uploads
        app_module.RUNTIME_CONFIG_PATH = self.old_runtime_cfg
        self.flask_app.config["AUTH_DB_PATH"] = self.old_db
        self.tmpdir.cleanup()

    def _reset_orch(self):
        with app_module.ORCH.lock:
            if app_module.ORCH.tx_process is not None:
                try:
                    app_module.ORCH.tx_process.terminate()
                except Exception:
                    pass
            app_module.ORCH.tx_process = None
            app_module.ORCH.status = "idle"
            app_module.ORCH.phase = "IDLE"
            app_module.ORCH.progress = 0
            app_module.ORCH.logs.clear()
            app_module.ORCH.filename = None
            app_module.ORCH.file_bytes = 0
            app_module.ORCH.session_id = None
            app_module.ORCH.total_chunks = 0
            app_module.ORCH.acks = 0
            app_module.ORCH.total_acks = 0
            app_module.ORCH.active_participants = []
            app_module.ORCH.rx_node = None
            app_module.ORCH.initiated_by = None
            app_module.ORCH.target_receiver = None
            app_module.ORCH.started_at = None
            app_module.ORCH.completed_at = None
            app_module.ORCH.error_message = None

    def _login(self, username, password, token_path):
        c = self.flask_app.test_client()
        tok = _extract_token(c, "/login")
        r = c.post("/login", data={"username": username, "password": password, "csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        api_tok = _extract_token(c, token_path)
        self.assertTrue(api_tok)
        return c, api_tok

    # 1. GET /api/source/receivers
    @patch("app.requests.get")
    def test_source_lists_enabled_receivers_without_internal_addresses(self, mock_get):
        mock_get.return_value = _FakeResponse(200, {"online": True, "lora_ready": True, "busy": False})
        c, _ = self._login("source_one", "SourceSecret123", "/source")

        r = c.get("/api/source/receivers")
        self.assertEqual(r.status_code, 200)
        data = r.json
        self.assertEqual(data["driver"], "sim")
        self.assertTrue(data["tx_ready"])
        self.assertEqual(data["active_relays_count"], 1)

        # Only enabled receivers (IDs 2 and 4); disabled receiver 3 and relays excluded
        ids = [rx["id"] for rx in data["receivers"]]
        self.assertEqual(ids, [2, 4])
        for rx in data["receivers"]:
            self.assertNotIn("host", rx)
            self.assertNotIn("port", rx)
            self.assertTrue(rx["online"])
            self.assertTrue(rx["lora_ready"])

        # Radio profile reflects Admin's runtime_config.json
        prof = data["radio_profile"]
        self.assertEqual(prof["freq_band"], "EU868")
        self.assertEqual(prof["tx_power_dbm"], 17)
        self.assertEqual(prof["duty_cycle_percent"], 5.0)
        self.assertEqual(prof["fragment_bytes_b"], 50)
        self.assertEqual(prof["max_file_bytes"], 8192 * 50)

    # 2. POST /api/source/broadcast + parameter tampering ignored
    @patch("app.time.sleep", return_value=None)
    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    def test_source_broadcast_inherits_admin_config_and_ignores_tampering(self, mock_post, mock_popen, _mock_sleep):
        mock_post.return_value = _FakeResponse(200, {"status": "configured"})
        mock_popen.return_value = _FakeProc(running=True)

        c, tok = self._login("source_one", "SourceSecret123", "/source")
        r = c.post(
            "/api/source/broadcast",
            data={
                "file": (io.BytesIO(b"A" * 2048), "firmware_v2.bin"),
                "receiver_id": "4",  # Receiver Beta
                # Hostile tampering attempts (all must be ignored)
                "duty_cycle": "99",
                "freq_band": "US915",
                "tx_power": "10",
                "air_rate": "0.3",
                "chunk_size": "240",
                "mode": "ack",
                "driver": "e22",
                "drop_dl": "0.9",
                "drop_d2d": "0.9",
                "nodes": "[1, 99]",
            },
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 202, r.get_data(as_text=True))
        body = r.json
        self.assertEqual(body["status"], "started")
        self.assertEqual(body["filename"], "firmware_v2.bin")
        self.assertEqual(body["file_bytes"], 2048)
        self.assertEqual(body["target_receiver"], {"id": 4, "label": "Receiver Beta"})
        self.assertEqual(body["driver"], "sim")
        self.assertEqual(body["mode"], "d2d")
        self.assertEqual(body["n_ed"], 2)  # enabled Relay 0 + selected Receiver 4

        # Verify synced config sent to nodes preserved Admin's EU868 / 17 dBm / 5% DC / 50 B and zero drop knobs
        self.assertEqual(mock_post.call_count, 2)
        sent_urls = [call.args[0] for call in mock_post.call_args_list]
        self.assertEqual(sent_urls, ["http://10.0.0.10:5001/config", "http://10.0.0.22:5005/config"])
        rx_payload = mock_post.call_args_list[1].kwargs["json"]
        self.assertEqual(rx_payload["ed_index"], 1)
        self.assertEqual(rx_payload["drop_dl"], 0.0)
        self.assertEqual(rx_payload["drop_d2d"], 0.0)
        self.assertEqual(rx_payload["config"]["radio"]["channel"], 18)  # EU868
        self.assertEqual(rx_payload["config"]["radio"]["tx_power_dbm"], 17)
        self.assertEqual(rx_payload["config"]["protocol"]["duty_cycle_percent"], 5.0)
        self.assertEqual(rx_payload["config"]["protocol"]["fragment_bytes_b"], 50)
        self.assertEqual(rx_payload["config"]["protocol"]["N_ED"], 2)

        # Verify ownership & receiver recorded on orchestrator
        self.assertEqual(app_module.ORCH.initiated_by["id"], self.src1["id"])
        self.assertEqual(app_module.ORCH.target_receiver, {"id": 4, "label": "Receiver Beta"})

    # 3. Receiver validation
    def test_source_broadcast_validates_receiver_selection(self):
        c, tok = self._login("source_one", "SourceSecret123", "/source")
        for bad_rx in (None, "", "abc", "999", "0", "3"):  # missing, non-int, unknown, relay, disabled receiver
            form = {"file": (io.BytesIO(b"hello world"), "ok.bin")}
            if bad_rx is not None:
                form["receiver_id"] = bad_rx
            r = c.post(
                "/api/source/broadcast",
                data=form,
                headers={"X-CSRFToken": tok},
                content_type="multipart/form-data",
            )
            self.assertEqual(r.status_code, 400, f"receiver_id={bad_rx!r} should fail")

    # 4. File validation & RFC 5053 limit enforcement using actual config
    def test_file_validation_and_rfc5053_limits(self):
        c, tok = self._login("source_one", "SourceSecret123", "/source")

        # Missing file
        r = c.post("/api/source/broadcast", data={"receiver_id": "2"}, headers={"X-CSRFToken": tok})
        self.assertEqual(r.status_code, 400)

        # Empty (0-byte) file
        r = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b""), "empty.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 400)
        self.assertEqual(os.listdir(self.uploads_dir), [])

        # Exceeds RFC 5053 limit for b=50, nu=1 -> max 409,600 bytes
        oversized = b"X" * (8192 * 50 + 1)
        r = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(oversized), "too_big.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 400)
        self.assertIn("RFC 5053", r.json["error"])
        self.assertEqual(os.listdir(self.uploads_dir), [])

    # 5. 409 Conflict when broadcast already running + status/stop ownership isolation
    @patch("app.time.sleep", return_value=None)
    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    def test_ownership_status_stop_and_409_conflict(self, mock_post, mock_popen, _mock_sleep):
        mock_post.return_value = _FakeResponse(200, {"status": "configured"})
        fake_proc = _FakeProc(running=True)
        mock_popen.return_value = fake_proc

        c1, tok1 = self._login("source_one", "SourceSecret123", "/source")
        c2, tok2 = self._login("source_two", "SourceSecret456", "/source")

        # source_one starts a broadcast
        r = c1.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"payload-data"), "patch.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok1},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 202)

        # Second broadcast while running returns 409
        r_dup = c2.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"other"), "other.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok2},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_dup.status_code, 409)

        # Owner sees full status and can_stop=True
        st1 = c1.get("/api/source/status").json
        self.assertTrue(st1["is_own_broadcast"])
        self.assertTrue(st1["can_stop"])
        self.assertEqual(st1["filename"], "patch.bin")
        self.assertEqual(st1["target_receiver"]["id"], 2)

        # Other Source user sees busy_by_other without private details
        st2 = c2.get("/api/source/status").json
        self.assertTrue(st2["busy_by_other"])
        self.assertFalse(st2["can_stop"])
        self.assertNotIn("filename", st2)

        # Other Source user CANNOT stop source_one's broadcast
        r_forbid = c2.post("/api/source/stop", headers={"X-CSRFToken": tok2})
        self.assertEqual(r_forbid.status_code, 403)
        self.assertTrue(app_module.ORCH.is_running())

        # Owner CAN stop their own broadcast
        r_stop = c1.post("/api/source/stop", headers={"X-CSRFToken": tok1})
        self.assertEqual(r_stop.status_code, 200)
        self.assertEqual(r_stop.json["status"], "stopped")
        self.assertTrue(fake_proc.terminated)
        self.assertFalse(app_module.ORCH.is_running())

    # 6. Source cannot stop an Admin-started broadcast; Admin /api/broadcast preserved
    @patch("app.time.sleep", return_value=None)
    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    def test_admin_broadcast_preserved_and_source_cannot_stop_it(self, mock_post, mock_popen, _mock_sleep):
        mock_post.return_value = _FakeResponse(200, {"status": "configured"})
        mock_popen.return_value = _FakeProc(running=True)

        admin_c, admin_tok = self._login("admin_s4", "AdminSecret123", "/admin")
        src_c, src_tok = self._login("source_one", "SourceSecret123", "/source")

        r = admin_c.post(
            "/api/broadcast",
            data={
                "file": (io.BytesIO(b"admin-firmware"), "admin.bin"),
                "duty_cycle": "10",
                "freq_band": "IN865",
                "tx_power": "22",
                "air_rate": "4.8",
                "chunk_size": "50",
                "mode": "d2d",
                "driver": "sim",
                "nodes": "[0]",
            },
            headers={"X-CSRFToken": admin_tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 202)
        self.assertEqual(app_module.ORCH.initiated_by["role"], "admin")

        # Source cannot stop Admin's broadcast
        self.assertEqual(src_c.post("/api/source/stop", headers={"X-CSRFToken": src_tok}).status_code, 403)
        # Admin CAN stop it via existing /api/stop
        self.assertEqual(admin_c.post("/api/stop", headers={"X-CSRFToken": admin_tok}).status_code, 200)

    # 7. Sync failure rollback without leaking host IP/port to Source
    @patch("app.requests.post")
    def test_source_broadcast_rollback_hides_internal_address(self, mock_post):
        mock_post.side_effect = [
            _FakeResponse(200, {"status": "configured"}),  # Relay 0 succeeds
            ConnectionError("refused"),                    # Receiver 2 fails
            _FakeResponse(200, {"status": "stopped"}),     # Rollback /stop on Relay 0
        ]
        c, tok = self._login("source_one", "SourceSecret123", "/source")
        r = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"data"), "rollback.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 503)
        self.assertNotIn("10.0.0.20", r.json["error"])
        self.assertNotIn("5003", r.json["error"])
        self.assertEqual(mock_post.call_args_list[2].args[0], "http://10.0.0.10:5001/stop")
        self.assertEqual(os.listdir(self.uploads_dir), [])

    # 8. CSRF & Role Isolation
    def test_csrf_and_role_isolation_on_source_apis(self):
        src_c, _ = self._login("source_one", "SourceSecret123", "/source")
        self.assertEqual(src_c.post("/api/source/broadcast").status_code, 400)
        self.assertEqual(src_c.post("/api/source/stop").status_code, 400)
        self.assertEqual(
            src_c.post("/api/source/stop", headers={"X-CSRFToken": "bad-token"}).status_code, 400
        )

        anon = self.flask_app.test_client()
        atok = anon.get("/api/csrf-token").json["csrf_token"]
        self.assertEqual(anon.get("/api/source/receivers").status_code, 401)
        self.assertEqual(anon.get("/api/source/status").status_code, 401)
        self.assertEqual(anon.post("/api/source/broadcast", headers={"X-CSRFToken": atok}).status_code, 401)
        self.assertEqual(anon.post("/api/source/stop", headers={"X-CSRFToken": atok}).status_code, 401)

        # Receiver and Admin are blocked from Source APIs (403)
        for uname, pw, path in (
            ("receiver_one", "ReceiverSecret123", "/receiver"),
            ("admin_s4", "AdminSecret123", "/admin"),
        ):
            c, tok = self._login(uname, pw, path)
            self.assertEqual(c.get("/api/source/receivers").status_code, 403)
            self.assertEqual(c.get("/api/source/status").status_code, 403)
            self.assertEqual(c.post("/api/source/broadcast", headers={"X-CSRFToken": tok}).status_code, 403)
            self.assertEqual(c.post("/api/source/stop", headers={"X-CSRFToken": tok}).status_code, 403)

    # 9. Stage 4.2 Frontend HTML, Security & JS Target Integration
    def test_source_portal_page_renders_clean_ui_without_admin_controls(self):
        c, _ = self._login("source_one", "SourceSecret123", "/source")
        r = c.get("/source")
        self.assertEqual(r.status_code, 200)
        rendered = r.get_data(as_text=True)

        # Required Source UI elements & CSRF hooks
        for needle in (
            "LoRaMesh Source Portal",
            "source_one (source)",
            'name="csrf-token"',
            "X-CSRFToken",
            'action="/logout"',
            "/api/source/receivers",
            "/api/source/broadcast",
            "/api/source/status",
            "/api/source/stop",
            "/api/source/config",
            "/api/source/config/preview",
            'id="sourceSidebar"',
            'id="sidebarBackdrop"',
            'id="sidebarCollapseBtn"',
            'id="mobileMenuBtn"',
            'id="mobileCloseBtn"',
            'id="receiverSelect"',
            'id="dropzone"',
            'id="fileInput"',
            'id="startBroadcastBtn"',
            'id="stopBroadcastBtn"',
            'id="phasePill"',
            'id="progressFill"',
            'id="resultCard"',
            'id="srcFreqBand"',
            'id="srcTxPower"',
            'id="srcAirRate"',
            'id="srcDutyCycle"',
            'id="srcChunkSize"',
            'id="srcProtocolMode"',
            'id="srcSfD2d"',
            'id="srcInitialSf"',
            'id="saveSourceConfigBtn"',
        ):
            self.assertIn(needle, rendered)

        # Verify sidebar sections (including Profile) and admin-shell sibling structure
        nav_sections = re.findall(r'class="[^"]*\bnav-tab\b[^"]*"[^>]*data-section="([^"]+)"', rendered)
        self.assertEqual(nav_sections, ["dashboard", "transfer", "receivers", "config", "status", "logs", "profile"])
        for sec in nav_sections:
            self.assertIn(f'id="panel-{sec}"', rendered)
        self.assertTrue(
            rendered.index('class="admin-shell"')
            < rendered.index('id="sidebarBackdrop"')
            < rendered.index('id="sourceSidebar"')
            < rendered.index('class="admin-main"')
        )

        # Must NEVER expose Admin APIs, node editor modal, or internal node IPs
        for forbidden in (
            "/api/admin/users",
            "/api/nodes",
            "/api/sim/start",
            "/api/broadcast",
            "/api/logs",
            "/api/stop",
            "/api/preview",
            "/api/download",
            'id="nodeModal"',
            "10.0.0.10",
            "10.0.0.20",
        ):
            self.assertNotIn(forbidden, rendered, f"Forbidden token found in source_portal.html: {forbidden}")

        # Start Broadcast starts disabled and gates on TX readiness, receiver readiness, and valid file
        self.assertIn("updateStartButtonState", rendered)
        self.assertIn("selectedRx.online && selectedRx.lora_ready", rendered)
        self.assertIn("uploadedFile.size > 0", rendered)

        # Verify unique IDs, balanced HTML tags, and valid JS getElementById targets
        void_tags = {
            "area", "base", "br", "col", "embed", "hr", "img",
            "input", "link", "meta", "param", "source", "track", "wbr",
        }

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
                    self.errors.append(f"Unexpected </{tag}> at line {ln}")
                    return
                top_tag, top_ln = self.stack[-1]
                if top_tag == tag:
                    self.stack.pop()
                else:
                    self.errors.append(
                        f"Mismatched </{tag}> at line {ln}, expected </{top_tag}> (line {top_ln})"
                    )

        parser = IntegrityParser()
        parser.feed(rendered)
        counts = Counter(i for i, _ in parser.ids)
        duplicates = {k: v for k, v in counts.items() if v > 1}
        self.assertEqual(duplicates, {}, f"Duplicate HTML IDs: {duplicates}")
        self.assertEqual(parser.errors, [], f"HTML tag errors: {parser.errors}")
        self.assertEqual(parser.stack, [], f"Unclosed tags: {parser.stack}")

        js_ids = set(re.findall(r"""getElementById\(['"]([^'"]+)['"]\)""", rendered))
        self.assertGreater(len(js_ids), 15)
        missing = sorted(js_ids - set(counts.keys()))
        self.assertEqual(missing, [], f"Missing JS getElementById targets: {missing}")

    # 10. Stage 4.3 Live Status, Progress Parsing, Completion & Error Result
    @patch("app.time.sleep", return_value=None)
    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    def test_live_status_progress_completion_and_error_result(self, mock_post, mock_popen, _mock_sleep):
        mock_post.return_value = _FakeResponse(200, {"status": "configured"})

        class _ScriptedProc:
            def __init__(self, lines, returncode=0):
                self._lines = list(lines)
                self._rc = returncode
                self._done = False
                self.stdout = self

            def readline(self):
                if self._lines:
                    return self._lines.pop(0) + "\n"
                return ""

            def poll(self):
                return self._rc if self._done else None

            def wait(self, timeout=None):
                self._done = True
                return self._rc

            def terminate(self):
                self._done = True

        # Case A: Successful progression SETUP -> BROADCASTING -> FINALIZING -> COMPLETE (100%)
        mock_popen.return_value = _ScriptedProc(
            [
                "[12:00:00 source] file patch.bin: 500 bytes -> 1 batch(es), K per batch = [10], session 7",
                "[12:00:01 source] SETUP 1/3 sent, session starts in 3.0 s",
                "[12:00:04 source] DL n=5 batch=0 esi=5 SF7 (4.8k) t=4.0 s, acks=1/2",
                "[12:00:06 source] ED 1 marked updated for batch 0 at t=6.0 s",
                "[12:00:07 source] all 2 EDs updated: stopping",
            ],
            returncode=0,
        )
        c, tok = self._login("source_one", "SourceSecret123", "/source")
        r = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"P" * 500), "patch.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 202)

        # Wait briefly for daemon reader thread to finish scripted lines
        import time as _time
        deadline = _time.monotonic() + 2.0
        st = {}
        while _time.monotonic() < deadline:
            st = c.get("/api/source/status").json
            if st.get("status") == "complete":
                break
            _time.sleep(0.02)

        self.assertEqual(st["status"], "complete")
        self.assertEqual(st["phase"], "COMPLETE")
        self.assertEqual(st["progress"], 100)
        self.assertEqual(st["acks"], 2)
        self.assertEqual(st["total_acks"], 2)
        self.assertIsNone(st["error_message"])
        self.assertFalse(st["can_stop"])

        # Case B: Non-zero exit -> ERROR with error_message populated
        mock_popen.return_value = _ScriptedProc(
            ["[12:01:00 source] SETUP 1/3 sent, session starts in 3.0 s"],
            returncode=1,
        )
        r_err = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"Q" * 300), "fail.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_err.status_code, 202)

        deadline = _time.monotonic() + 2.0
        while _time.monotonic() < deadline:
            st = c.get("/api/source/status").json
            if st.get("status") == "error":
                break
            _time.sleep(0.02)

        self.assertEqual(st["status"], "error")
        self.assertEqual(st["phase"], "ERROR")
        self.assertIn("exit code 1", st["error_message"])

    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    def test_source_lora_config_edit_validate_persist_and_sync_on_broadcast(self, mock_post, mock_popen):
        c, tok = self._login("source_one", "SourceSecret123", "/source")
        headers = {"X-CSRFToken": tok}

        # 1. GET /api/source/config returns current persisted settings
        r_get = c.get("/api/source/config")
        self.assertEqual(r_get.status_code, 200)
        self.assertEqual(r_get.json["config"]["freq_band"], "EU868")
        self.assertEqual(r_get.json["config"]["tx_power"], 17)

        # 2. Validation rejects invalid parameters and invalid D2D duty cycle
        bad_payloads = [
            {"freq_band": "MARS999"},
            {"tx_power": 99},
            {"air_rate": "999"},
            {"duty_cycle": 0.1},
            {"chunk_size": 5},
            {"mode": "invalid"},
            {"sf_d2d": 15},
            {"initial_sf": 5},
            {"mode": "d2d", "duty_cycle": 100.0, "air_rate": "0.3"},
        ]
        for bad in bad_payloads:
            r_bad = c.post("/api/source/config", json=bad, headers=headers)
            self.assertEqual(r_bad.status_code, 400, bad)

        # 3. Preview validates without mutating runtime_config.json
        r_prev = c.post(
            "/api/source/config/preview",
            json={"freq_band": "IN865", "tx_power": 22, "air_rate": "9.6", "duty_cycle": 2.0, "chunk_size": 64, "mode": "d2d"},
            headers=headers,
        )
        self.assertEqual(r_prev.status_code, 200)
        self.assertEqual(r_prev.json["preview"]["dl_rate"], "9.6k")
        with open(self.runtime_cfg_path, "r", encoding="utf-8") as f:
            still_old = json.load(f)
        self.assertEqual(still_old["radio"]["channel"], 18)  # still EU868

        # 4. Save persists to runtime_config.json while keeping Admin-owned driver locked to 'sim'
        r_save = c.post(
            "/api/source/config",
            json={
                "freq_band": "IN865",
                "tx_power": 22,
                "air_rate": "9.6",
                "duty_cycle": 2.0,
                "chunk_size": 64,
                "mode": "d2d",
                "sf_d2d": 9,
                "initial_sf": 7,
                "driver": "e22",  # must be ignored; driver stays 'sim'
            },
            headers=headers,
        )
        self.assertEqual(r_save.status_code, 200)
        self.assertEqual(r_save.json["status"], "saved")
        self.assertEqual(r_save.json["config"]["driver"], "sim")
        self.assertEqual(r_save.json["config"]["freq_band"], "IN865")
        self.assertEqual(r_save.json["config"]["chunk_size"], 64)

        # 5. Starting a broadcast syncs the exact saved runtime_config to Relay + Receiver
        mock_post.return_value = _FakeResponse(200, {"status": "configured"})
        mock_popen.return_value = _FakeProc(running=True)
        r_bc = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"Z" * 256), "synced.bin"), "receiver_id": "2"},
            headers=headers,
            content_type="multipart/form-data",
        )
        self.assertEqual(r_bc.status_code, 202)
        self.assertEqual(mock_post.call_count, 2)  # 1 relay + 1 receiver
        cfgs_sent = [call.kwargs["json"]["config"] for call in mock_post.call_args_list]
        self.assertEqual(cfgs_sent[0], cfgs_sent[1])  # identical config -> identical Schedule.digest()
        self.assertEqual(cfgs_sent[0]["radio"]["channel"], 16)  # IN865
        self.assertEqual(cfgs_sent[0]["protocol"]["fragment_bytes_b"], 64)
        self.assertEqual(cfgs_sent[0]["protocol"]["SF_D2D"], 9)

        # 6. Saving config while broadcast is running -> 409
        r_busy = c.post("/api/source/config", json={"duty_cycle": 3.0}, headers=headers)
        self.assertEqual(r_busy.status_code, 409)

        # 7. RBAC: Admin, Receiver, and Anonymous cannot access /api/source/config
        c_adm, tok_adm = self._login("admin_s4", "AdminSecret123", "/admin")
        self.assertEqual(c_adm.get("/api/source/config").status_code, 403)
        self.assertEqual(c_adm.post("/api/source/config", json={}, headers={"X-CSRFToken": tok_adm}).status_code, 403)
        c_rx, _ = self._login("receiver_one", "ReceiverSecret123", "/receiver")
        self.assertEqual(c_rx.get("/api/source/config").status_code, 403)
        self.assertEqual(self.flask_app.test_client().get("/api/source/config").status_code, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
