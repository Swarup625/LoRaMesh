"""Stage 5.1 tests: Receiver Portal Backend APIs, telemetry parsing, downloads, and RBAC.

Uses a temporary SQLite database, temporary agent work_dir, Flask's test client,
and mocked HTTP node-agent calls. Never runs real LoRa hardware or transmissions.
"""

from collections import Counter
import copy
from html.parser import HTMLParser
import os
import re
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
import auth  # noqa: E402
import node_agent  # noqa: E402


def _extract_token(client, path="/login"):
    page = client.get(path).get_data(as_text=True)
    m = re.search(r"name=.csrf_token. value=.([^'\"]+)", page) or re.search(
        r"name=.csrf-token. content=.([^'\"]+)", page
    )
    return m.group(1) if m else None


class _FakeResponse:
    def __init__(self, status_code=200, payload=None, content=b"", headers=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self._content = content
        self.headers = headers or {}

    def json(self):
        return self._payload

    def iter_content(self, chunk_size=8192):
        for i in range(0, len(self._content), chunk_size):
            yield self._content[i : i + chunk_size]


class ReceiverPortalBackendTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "stage5_users.db")
        self.flask_app = app_module.app
        self.old_db = self.flask_app.config["AUTH_DB_PATH"]
        self.old_nodes_cfg = copy.deepcopy(app_module.ORCH.nodes_cfg)
        self.old_rx_node = app_module.ORCH.rx_node
        self.old_filename = app_module.ORCH.filename
        self.old_file_bytes = app_module.ORCH.file_bytes
        self.old_session_id = app_module.ORCH.session_id

        self.flask_app.config["AUTH_DB_PATH"] = self.db
        self.flask_app.config["TESTING"] = True

        app_module.ORCH.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "Relay 1", "host": "10.0.1.10", "port": 5001, "enabled": True},
                {"id": 2, "role": "receiver", "label": "Receiver Alpha", "host": "10.0.1.20", "port": 5003, "enabled": True},
                {"id": 3, "role": "receiver", "label": "Receiver Disabled", "host": "10.0.1.21", "port": 5004, "enabled": False},
                {"id": 4, "role": "receiver", "label": "Receiver Beta", "host": "10.0.1.22", "port": 5005, "enabled": True},
            ],
        }
        app_module.ORCH.rx_node = None
        app_module.ORCH.filename = None
        app_module.ORCH.file_bytes = 0
        app_module.ORCH.session_id = None

        auth.create_user("admin_s5", "AdminSecret123", "admin", self.db)
        auth.create_user("source_s5", "SourceSecret123", "source", self.db)
        auth.create_user("receiver_s5", "ReceiverSecret123", "receiver", self.db)

    def tearDown(self):
        app_module.ORCH.nodes_cfg = self.old_nodes_cfg
        app_module.ORCH.rx_node = self.old_rx_node
        app_module.ORCH.filename = self.old_filename
        app_module.ORCH.file_bytes = self.old_file_bytes
        app_module.ORCH.session_id = self.old_session_id
        self.flask_app.config["AUTH_DB_PATH"] = self.old_db
        self.tmpdir.cleanup()

    def _login(self, username, password):
        c = self.flask_app.test_client()
        tok = _extract_token(c, "/login")
        r = c.post("/login", data={"username": username, "password": password, "csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        return c

    # 1. node_agent.py GET /logs optional file metadata fields
    def test_node_agent_logs_includes_optional_file_metadata_without_paths(self):
        work_dir = os.path.join(self.tmpdir.name, "agent_rx")
        old_state = node_agent.STATE
        try:
            node_agent.STATE = node_agent.NodeAgentState(
                "receiver", 2, os.path.join(self.tmpdir.name, "receiver_pi.py"), work_dir
            )
            node_agent.STATE.session_started_at = time.time() - 5.0
            node_agent.STATE.original_filename = "firmware_v3.bin"
            agent_client = node_agent.app.test_client()

            # Before file exists: original fields preserved, optional file fields omitted
            r_empty = agent_client.get("/logs")
            self.assertEqual(r_empty.status_code, 200)
            d_empty = r_empty.json
            self.assertFalse(d_empty["file_ready"])
            self.assertEqual(d_empty["node_id"], 2)
            self.assertEqual(d_empty["role"], "receiver")
            self.assertNotIn("original_filename", d_empty)
            self.assertNotIn("file_size", d_empty)
            self.assertNotIn("file_mtime", d_empty)

            # After file is written: optional fields populated, no filesystem path exposed
            bin_path = os.path.join(node_agent.STATE.received_dir, "update_session9_receiver.bin")
            with open(bin_path, "wb") as f:
                f.write(b"Z" * 1234)
            node_agent.STATE.output_file = bin_path
            node_agent.STATE.sha_ok = True

            r_ready = agent_client.get("/logs")
            self.assertEqual(r_ready.status_code, 200)
            d_ready = r_ready.json
            self.assertTrue(d_ready["file_ready"])
            self.assertTrue(d_ready["sha_ok"])
            self.assertEqual(d_ready["original_filename"], "firmware_v3.bin")
            self.assertEqual(d_ready["file_size"], 1234)
            self.assertIsInstance(d_ready["file_mtime"], float)
            self.assertNotIn(work_dir, str(d_ready))
        finally:
            node_agent.STATE = old_state

    # 2. Telemetry parsing: SETUP, superslot, DECODED, SHA-256 OK & FAILED
    def test_parse_receiver_telemetry_states(self):
        logs_in_progress = [
            "[12:00:01 receiver ED1] SETUP: session 19, 5120 bytes, session starts in 3.0 s",
            "[12:00:15 receiver ED1] superslot 40: symbols [52] / K [103], D2D heard 11",
        ]
        t1 = app_module._parse_receiver_telemetry(
            logs_in_progress, {"status": "running", "file_ready": False, "sha_ok": None}
        )
        self.assertEqual(t1["status"], "receiving")
        self.assertEqual(t1["session_id"], 19)
        self.assertEqual(t1["file_bytes"], 5120)
        self.assertEqual(t1["symbols_received"], 52)
        self.assertEqual(t1["symbols_total_k"], 103)
        self.assertEqual(t1["d2d_heard"], 11)
        self.assertEqual(t1["progress_pct"], 50)
        self.assertEqual(t1["sha256_status"], "PENDING")

        logs_complete_fail_sha = logs_in_progress + [
            "[12:00:29 receiver ED1] batch 0 DECODED at t=28.4 s (superslot 88) from 105 symbols; beta=1 eta=0.500 -> N_D2D=12",
            "[12:00:29 receiver ED1] update written to /secret/path/update_session19_receiver.bin, SHA-256 check FAILED",
        ]
        t2 = app_module._parse_receiver_telemetry(
            logs_complete_fail_sha,
            {"status": "complete", "file_ready": True, "sha_ok": False, "original_filename": "/bad/dir/patch.bin", "file_size": 5120},
        )
        self.assertEqual(t2["status"], "complete")
        self.assertEqual(t2["progress_pct"], 100)
        self.assertEqual(t2["decoded_batches"], 1)
        self.assertEqual(t2["filename"], "patch.bin")  # basename sanitized
        self.assertFalse(t2["sha_ok"])
        self.assertEqual(t2["sha256_status"], "FAILED")
        self.assertNotIn("/secret/path", str(t2))

    # 3. GET /api/receiver/status (live telemetry, offline handling, receiver_id validation, no IPs)
    @patch("app.requests.get")
    def test_receiver_status_endpoint_and_validation(self, mock_get):
        mock_get.side_effect = [
            _FakeResponse(200, {"online": True, "lora_ready": True, "busy": True}),
            _FakeResponse(
                200,
                {
                    "status": "complete",
                    "file_ready": True,
                    "sha_ok": True,
                    "original_filename": "fw_release.bin",
                    "file_size": 2048,
                    "file_mtime": 1700000000.0,
                    "logs": [
                        "[12:00:01 receiver ED1] SETUP: session 42, 2048 bytes, session starts in 2.0 s",
                        "[12:00:10 receiver ED1] superslot 30: symbols [41] / K [41], D2D heard 8",
                        "[12:00:11 receiver ED1] batch 0 DECODED at t=10.5 s (superslot 31) from 42 symbols; beta=1 eta=0.5 -> N_D2D=10",
                        "[12:00:11 receiver ED1] update written to /internal/update_session42_receiver.bin, SHA-256 check OK",
                    ],
                },
            ),
        ]
        c = self._login("receiver_s5", "ReceiverSecret123")
        r = c.get("/api/receiver/status?receiver_id=4")
        self.assertEqual(r.status_code, 200)
        data = r.json
        self.assertTrue(data["online"])
        self.assertTrue(data["lora_ready"])
        self.assertEqual(data["receiver"], {"id": 4, "label": "Receiver Beta"})
        self.assertEqual([x["id"] for x in data["receivers"]], [2, 4])
        self.assertEqual(data["filename"], "fw_release.bin")
        self.assertEqual(data["file_bytes"], 2048)
        self.assertEqual(data["session_id"], 42)
        self.assertEqual(data["progress_pct"], 100)
        self.assertEqual(data["sha256_status"], "OK")
        # Never leak internal IPs, ports, or filesystem paths
        raw = str(data)
        for secret in ("10.0.1.22", "5005", "/internal/"):
            self.assertNotIn(secret, raw)

        # Unreachable receiver agent -> clean offline response without IP/port
        mock_get.side_effect = requests.ConnectionError("Connection refused to 10.0.1.20:5003")
        r_off = c.get("/api/receiver/status?receiver_id=2")
        self.assertEqual(r_off.status_code, 200)
        self.assertFalse(r_off.json["online"])
        self.assertEqual(r_off.json["status"], "offline")
        self.assertNotIn("10.0.1.20", r_off.json["error"])
        self.assertNotIn("5003", r_off.json["error"])

        # Invalid / disabled / relay receiver_id -> 400
        for bad in ("abc", "999", "0", "3"):
            self.assertEqual(c.get(f"/api/receiver/status?receiver_id={bad}").status_code, 400, bad)

    # 4. GET /api/receiver/files
    @patch("app.requests.get")
    def test_receiver_files_metadata_and_unreachable_502(self, mock_get):
        mock_get.return_value = _FakeResponse(
            200,
            {
                "status": "complete",
                "file_ready": True,
                "sha_ok": True,
                "original_filename": "image_ota.bin",
                "file_size": 4096,
                "file_mtime": 1700001234.5,
                "logs": ["[12:00:01 receiver ED1] SETUP: session 7, 4096 bytes, session starts in 2.0 s"],
            },
        )
        c = self._login("receiver_s5", "ReceiverSecret123")
        r = c.get("/api/receiver/files?receiver_id=2")
        self.assertEqual(r.status_code, 200)
        files = r.json["files"]
        self.assertEqual(len(files), 1)
        f0 = files[0]
        self.assertEqual(f0["filename"], "image_ota.bin")
        self.assertEqual(f0["file_bytes"], 4096)
        self.assertEqual(f0["session_id"], 7)
        self.assertTrue(f0["sha_ok"])
        self.assertEqual(f0["sha256_status"], "OK")
        self.assertEqual(f0["download_url"], "/api/receiver/download?receiver_id=2")
        self.assertNotIn("10.0.1.20", str(r.json))

        # Unreachable agent -> 502 without leaking IP/port
        mock_get.side_effect = requests.Timeout("timed out connecting 10.0.1.20:5003")
        r_err = c.get("/api/receiver/files?receiver_id=2")
        self.assertEqual(r_err.status_code, 502)
        self.assertNotIn("10.0.1.20", r_err.json["error"])

    # 5. GET /api/receiver/download streaming & error handling
    @patch("app.requests.get")
    def test_receiver_download_streaming_and_errors(self, mock_get):
        payload_bytes = b"VERIFIED_FIRMWARE_PAYLOAD_BYTES" * 10
        mock_get.side_effect = [
            _FakeResponse(200, {"status": "complete", "file_ready": True, "sha_ok": True, "logs": []}),
            _FakeResponse(
                200,
                content=payload_bytes,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="fw_release.bin"',
                },
            ),
        ]
        c = self._login("receiver_s5", "ReceiverSecret123")
        r = c.get("/api/receiver/download?receiver_id=2")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data, payload_bytes)
        self.assertIn('filename="fw_release.bin"', r.headers.get("Content-Disposition", ""))

        # In-progress / no completed file -> 404
        mock_get.side_effect = [
            _FakeResponse(200, {"status": "running", "file_ready": False, "sha_ok": None, "logs": []}),
        ]
        self.assertEqual(c.get("/api/receiver/download?receiver_id=2").status_code, 404)

        # Failed SHA-256 integrity check -> 409 (refuses to serve corrupted file)
        mock_get.side_effect = [
            _FakeResponse(200, {"status": "complete", "file_ready": True, "sha_ok": False, "logs": []}),
        ]
        r409 = c.get("/api/receiver/download?receiver_id=2")
        self.assertEqual(r409.status_code, 409)
        self.assertIn("SHA-256", r409.json["error"])

        # Unreachable agent -> 502 without leaking internal IP/port
        mock_get.side_effect = requests.ConnectionError("refused 10.0.1.20:5003")
        r502 = c.get("/api/receiver/download?receiver_id=2")
        self.assertEqual(r502.status_code, 502)
        self.assertNotIn("10.0.1.20", r502.json["error"])
        self.assertNotIn("5003", r502.json["error"])

        # Disabled receiver -> 400
        self.assertEqual(c.get("/api/receiver/download?receiver_id=3").status_code, 400)

    # 6. Admin /api/download regression check
    @patch("app.requests.get")
    def test_admin_download_preserved(self, mock_get):
        mock_get.return_value = _FakeResponse(
            200,
            content=b"ADMIN_DOWNLOAD_DATA",
            headers={"Content-Disposition": 'attachment; filename="admin_rx.bin"'},
        )
        admin_c = self._login("admin_s5", "AdminSecret123")
        r = admin_c.get("/api/download")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data, b"ADMIN_DOWNLOAD_DATA")

    # 7. Strict RBAC & GET-only enforcement
    def test_receiver_api_rbac_and_get_only(self):
        endpoints = ("/api/receiver/status", "/api/receiver/files", "/api/receiver/download")

        # Anonymous & Guest -> 401
        anon = self.flask_app.test_client()
        self.assertEqual(anon.get("/guest").status_code, 200)
        for ep in endpoints:
            self.assertEqual(anon.get(ep).status_code, 401, ep)

        # Admin & Source -> 403
        for uname, pw in (("admin_s5", "AdminSecret123"), ("source_s5", "SourceSecret123")):
            c = self._login(uname, pw)
            for ep in endpoints:
                self.assertEqual(c.get(ep).status_code, 403, (uname, ep))

        # Receiver -> GET-only (POST rejected 405 with valid CSRF token) & blocked from Admin/Source APIs
        rx_c = self._login("receiver_s5", "ReceiverSecret123")
        tok = _extract_token(rx_c, "/receiver")
        for ep in endpoints:
            self.assertEqual(rx_c.post(ep, headers={"X-CSRFToken": tok}).status_code, 405, ep)
        self.assertEqual(rx_c.get("/api/download").status_code, 403)
        self.assertEqual(rx_c.get("/api/source/receivers").status_code, 403)
        self.assertEqual(rx_c.get("/api/nodes").status_code, 403)

    # 8. Telemetry superslot, separate D2D/ACK counts & sanitized logs
    def test_telemetry_includes_superslot_acks_and_sanitized_logs(self):
        logs = [
            "[12:00:01 receiver ED1] SETUP: session 55, 1024 bytes, session starts in 2.0 s",
            "[12:00:08 receiver ED1] superslot 20: symbols [18] / K [21], D2D heard 4",
            "[12:00:10 receiver ED1] batch 0 DECODED at t=9.2 s (superslot 24) from 22 symbols; beta=1 eta=0.5 -> N_D2D=10",
            "[12:00:10 receiver ED1] update written to /home/pi/agent_data/received/update_session55_receiver.bin, SHA-256 check OK",
            "[12:00:11 receiver ED1] sent D2D n=25 superslot 0/3 batch 0 esi 10010",
            "[12:00:12 receiver ED1] sent D2D n=26 superslot 1/3 batch 0 esi 10011",
            "[12:00:13 receiver ED1] sent ACK n=27 superslot 2/3 batch 0 esi 10012",
            "[12:00:14 receiver ED1] finished: completion 9.2 s, activity 8.1 s, energy 0.123 J, logs in /home/pi/agent_data/logs/rx",
            "[12:00:15 receiver ED1] logs in C:\\Users\\pi\\agent_data\\logs\\rx_win",
        ]
        t = app_module._parse_receiver_telemetry(logs, {"status": "complete", "file_ready": True, "sha_ok": True})
        # current_superslot must come from superslot/DECODED (24), NOT n=25/26/27 in sent D2D/ACK
        self.assertEqual(t["current_superslot"], 24)
        self.assertEqual(t["d2d_heard"], 4)
        self.assertEqual(t["d2d_sent"], 2)
        self.assertEqual(t["acks_sent"], 1)
        self.assertEqual(len(t["logs"]), len(logs))
        joined = "\n".join(t["logs"])
        self.assertNotIn("/home/pi/", joined)
        self.assertNotIn("C:\\Users\\pi\\", joined)
        self.assertNotIn("logs in", joined)
        self.assertIn("update_session55_receiver.bin", joined)

    # 9. Stage 5.2 Receiver Portal HTML integrity & isolation
    def test_receiver_portal_page_renders_clean_ui_without_admin_or_source_controls(self):
        c = self._login("receiver_s5", "ReceiverSecret123")
        r = c.get("/receiver")
        self.assertEqual(r.status_code, 200)
        rendered = r.get_data(as_text=True)

        for needle in (
            "LoRaMesh Receiver Portal",
            "receiver_s5 (receiver)",
            'name="csrf-token"',
            'action="/logout"',
            "/api/receiver/status",
            "/api/receiver/files",
            "/api/receiver/download",
            'id="rxConnPill"',
            'id="rxStatusPill"',
            'id="rxSession"',
            'id="rxSuperslot"',
            'id="rxBatches"',
            'id="rxAcksSent"',
            'id="rxShaPill"',
            'id="downloadBtn"',
            'id="rxLogOutput"',
        ):
            self.assertIn(needle, rendered)

        for forbidden in (
            "/api/admin/users",
            "/api/nodes",
            "/api/sim/start",
            "/api/broadcast",
            "/api/source/broadcast",
            'type="file"',
            "10.0.1.20",
            "10.0.1.22",
        ):
            self.assertNotIn(forbidden, rendered, f"Forbidden token in receiver_portal.html: {forbidden}")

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
        self.assertEqual({k: v for k, v in counts.items() if v > 1}, {})
        self.assertEqual(parser.errors, [])
        self.assertEqual(parser.stack, [])

        js_ids = set(re.findall(r"""getElementById\(['"]([^'"]+)['"]\)""", rendered))
        self.assertGreater(len(js_ids), 15)
        self.assertEqual(sorted(js_ids - set(counts.keys())), [])

    # 10. Stage 5.3 End-to-End Receiver Lifecycle, Session Expiry & Logout
    @patch("app.requests.get")
    def test_end_to_end_receiver_lifecycle_session_expiry_and_logout(self, mock_get):
        c = self.flask_app.test_client()

        # Workflow 1: Login as receiver -> redirect to /receiver -> render portal
        login_tok = _extract_token(c, "/login")
        r_login = c.post(
            "/login",
            data={"username": "receiver_s5", "password": "ReceiverSecret123", "csrf_token": login_tok},
        )
        self.assertEqual(r_login.status_code, 302)
        self.assertEqual(r_login.headers["Location"], "/receiver")
        self.assertEqual(c.get("/receiver").status_code, 200)

        # Workflow 2, 3, 4: Poll listening -> receiving (SETUP + superslot) -> complete (DECODED + D2D/ACK + SHA OK)
        mock_get.side_effect = [
            # Step A: Listening (idle/waiting for SETUP) on Receiver Beta (id=4)
            _FakeResponse(200, {"online": True, "lora_ready": True, "busy": True}),
            _FakeResponse(200, {"status": "running", "file_ready": False, "sha_ok": None, "logs": []}),
            # Step B: Receiving SETUP + superslot progress
            _FakeResponse(200, {"online": True, "lora_ready": True, "busy": True}),
            _FakeResponse(
                200,
                {
                    "status": "running",
                    "file_ready": False,
                    "sha_ok": None,
                    "logs": [
                        "[15:00:01 receiver ED1] SETUP: session 88, 3072 bytes, session starts in 2.0 s",
                        "[15:00:10 receiver ED1] superslot 30: symbols [31] / K [62], D2D heard 9",
                    ],
                },
            ),
            # Step C: Complete with DECODED, D2D/ACK, SHA-256 OK
            _FakeResponse(200, {"online": True, "lora_ready": True, "busy": False}),
            _FakeResponse(
                200,
                {
                    "status": "complete",
                    "file_ready": True,
                    "sha_ok": True,
                    "original_filename": "ota_v5.bin",
                    "file_size": 3072,
                    "file_mtime": 1700005555.0,
                    "logs": [
                        "[15:00:01 receiver ED1] SETUP: session 88, 3072 bytes, session starts in 2.0 s",
                        "[15:00:10 receiver ED1] superslot 30: symbols [31] / K [62], D2D heard 9",
                        "[15:00:20 receiver ED1] batch 0 DECODED at t=19.1 s (superslot 64) from 63 symbols; beta=1 eta=0.5 -> N_D2D=10",
                        "[15:00:20 receiver ED1] update written to /pi/received/update_session88_receiver.bin, SHA-256 check OK",
                        "[15:00:21 receiver ED1] sent D2D n=65 superslot 0/3 batch 0 esi 10000",
                        "[15:00:22 receiver ED1] sent ACK n=66 superslot 1/3 batch 0 esi 10001",
                    ],
                },
            ),
            # Step D: /api/receiver/files metadata check
            _FakeResponse(
                200,
                {
                    "status": "complete",
                    "file_ready": True,
                    "sha_ok": True,
                    "original_filename": "ota_v5.bin",
                    "file_size": 3072,
                    "file_mtime": 1700005555.0,
                    "logs": ["[15:00:01 receiver ED1] SETUP: session 88, 3072 bytes, session starts in 2.0 s"],
                },
            ),
            # Step E: /api/receiver/download (logs verification + streamed file)
            _FakeResponse(200, {"status": "complete", "file_ready": True, "sha_ok": True, "logs": []}),
            _FakeResponse(
                200,
                content=b"STAGE5_VERIFIED_OTA_PAYLOAD",
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="ota_v5.bin"',
                },
            ),
        ]

        st_a = c.get("/api/receiver/status?receiver_id=4").json
        self.assertEqual(st_a["status"], "listening")
        self.assertTrue(st_a["online"])
        self.assertTrue(st_a["lora_ready"])

        st_b = c.get("/api/receiver/status?receiver_id=4").json
        self.assertEqual(st_b["status"], "receiving")
        self.assertEqual(st_b["session_id"], 88)
        self.assertEqual(st_b["current_superslot"], 30)
        self.assertEqual(st_b["symbols_received"], 31)
        self.assertEqual(st_b["symbols_total_k"], 62)
        self.assertEqual(st_b["progress_pct"], 50)

        st_c = c.get("/api/receiver/status?receiver_id=4").json
        self.assertEqual(st_c["status"], "complete")
        self.assertEqual(st_c["current_superslot"], 64)
        self.assertEqual(st_c["decoded_batches"], 1)
        self.assertEqual(st_c["d2d_sent"], 1)
        self.assertEqual(st_c["acks_sent"], 1)
        self.assertEqual(st_c["sha256_status"], "OK")
        self.assertEqual(st_c["progress_pct"], 100)

        # Workflow 5 & 8: File metadata + verified download with exact filename
        f_resp = c.get("/api/receiver/files?receiver_id=4")
        self.assertEqual(f_resp.status_code, 200)
        f0 = f_resp.json["files"][0]
        self.assertEqual(f0["filename"], "ota_v5.bin")
        self.assertEqual(f0["file_bytes"], 3072)
        self.assertEqual(f0["received_at"], 1700005555.0)
        self.assertEqual(f0["sha256_status"], "OK")

        dl_resp = c.get("/api/receiver/download?receiver_id=4")
        self.assertEqual(dl_resp.status_code, 200)
        self.assertEqual(dl_resp.data, b"STAGE5_VERIFIED_OTA_PAYLOAD")
        self.assertIn('filename="ota_v5.bin"', dl_resp.headers.get("Content-Disposition", ""))

        # Workflow 9 & 10: Logout invalidates session -> APIs return 401 and /receiver redirects to /login
        rx_tok = _extract_token(c, "/receiver")
        r_out = c.post("/logout", data={"csrf_token": rx_tok})
        self.assertEqual(r_out.status_code, 302)
        self.assertIn("/login", r_out.headers["Location"])
        self.assertEqual(c.get("/api/receiver/status").status_code, 401)
        self.assertEqual(c.get("/api/receiver/files").status_code, 401)
        self.assertEqual(c.get("/api/receiver/download").status_code, 401)
        self.assertEqual(c.get("/receiver").status_code, 302)

    # 11. Dedicated SHA-256 failure verification across status, files, download & agent
    @patch("app.requests.get")
    def test_sha256_failure_blocks_download_and_reports_failed_status(self, mock_get):
        failed_logs_payload = {
            "status": "complete",
            "file_ready": True,
            "sha_ok": False,
            "original_filename": "corrupt.bin",
            "file_size": 1024,
            "file_mtime": 1700009999.0,
            "logs": [
                "[15:10:01 receiver ED1] SETUP: session 33, 1024 bytes, session starts in 2.0 s",
                "[15:10:15 receiver ED1] update written to /tmp/update_session33_receiver.bin, SHA-256 check FAILED",
            ],
        }
        mock_get.side_effect = [
            _FakeResponse(200, {"online": True, "lora_ready": True, "busy": False}),
            _FakeResponse(200, failed_logs_payload),
            _FakeResponse(200, failed_logs_payload),
            _FakeResponse(200, failed_logs_payload),
        ]
        c = self._login("receiver_s5", "ReceiverSecret123")
        st = c.get("/api/receiver/status?receiver_id=2").json
        self.assertEqual(st["sha256_status"], "FAILED")
        self.assertFalse(st["sha_ok"])

        files = c.get("/api/receiver/files?receiver_id=2").json["files"]
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["sha256_status"], "FAILED")

        dl = c.get("/api/receiver/download?receiver_id=2")
        self.assertEqual(dl.status_code, 409)
        self.assertIn("SHA-256", dl.json["error"])

        # Also verify node_agent.py /received_file blocks SHA-256-failed file directly even when file exists on disk
        work_dir = os.path.join(self.tmpdir.name, "agent_sha_fail")
        os.makedirs(work_dir, exist_ok=True)
        with open(os.path.join(work_dir, "update_session33_receiver.bin"), "wb") as f:
            f.write(b"CORRUPTED_BYTES")
        old_state = node_agent.STATE
        try:
            node_agent.STATE = node_agent.NodeAgentState(
                "receiver", 2, os.path.join(self.tmpdir.name, "receiver_pi.py"), work_dir
            )
            node_agent.STATE.sha_ok = False
            ac = node_agent.app.test_client()
            r_agent = ac.get("/received_file")
            self.assertEqual(r_agent.status_code, 409)
            self.assertIn("SHA-256", r_agent.json["error"])
        finally:
            node_agent.STATE = old_state

    # 12. Dedicated offline receiver test across all three endpoints
    @patch("app.requests.get")
    def test_offline_receiver_handled_gracefully_across_all_endpoints(self, mock_get):
        mock_get.side_effect = requests.ConnectionError("Failed connecting to 10.0.1.20:5003")
        c = self._login("receiver_s5", "ReceiverSecret123")

        r_st = c.get("/api/receiver/status?receiver_id=2")
        self.assertEqual(r_st.status_code, 200)
        self.assertFalse(r_st.json["online"])
        self.assertEqual(r_st.json["status"], "offline")
        self.assertNotIn("10.0.1.20", str(r_st.json))
        self.assertNotIn("5003", str(r_st.json))

        r_fl = c.get("/api/receiver/files?receiver_id=2")
        self.assertEqual(r_fl.status_code, 502)
        self.assertNotIn("10.0.1.20", str(r_fl.json))
        self.assertNotIn("5003", str(r_fl.json))

        r_dl = c.get("/api/receiver/download?receiver_id=2")
        self.assertEqual(r_dl.status_code, 502)
        self.assertNotIn("10.0.1.20", str(r_dl.json))
        self.assertNotIn("5003", str(r_dl.json))

    # 13. Dedicated missing file test
    @patch("app.requests.get")
    def test_missing_file_returns_empty_files_and_404_download(self, mock_get):
        idle_logs = {"status": "idle", "file_ready": False, "sha_ok": None, "logs": []}
        mock_get.return_value = _FakeResponse(200, idle_logs)
        c = self._login("receiver_s5", "ReceiverSecret123")

        r_fl = c.get("/api/receiver/files?receiver_id=2")
        self.assertEqual(r_fl.status_code, 200)
        self.assertEqual(r_fl.json["files"], [])

        r_dl = c.get("/api/receiver/download?receiver_id=2")
        self.assertEqual(r_dl.status_code, 404)

    # 14. Dedicated session expiry & disabled receiver account revocation test
    def test_session_expiry_and_disabled_account_revoke_receiver_access(self):
        c = self._login("receiver_s5", "ReceiverSecret123")
        self.assertEqual(c.get("/receiver").status_code, 200)

        # Simulate expired/cleared session
        with c.session_transaction() as sess:
            sess.clear()
        self.assertEqual(c.get("/receiver").status_code, 302)
        self.assertEqual(c.get("/api/receiver/status").status_code, 401)
        self.assertEqual(c.get("/api/receiver/files").status_code, 401)
        self.assertEqual(c.get("/api/receiver/download").status_code, 401)

        # Re-login, then disable account in DB -> immediate revocation across all endpoints
        c2 = self._login("receiver_s5", "ReceiverSecret123")
        rx_user = [u for u in auth.list_users(self.db) if u["username"] == "receiver_s5"][0]
        auth.update_managed_user(rx_user["id"], is_active=False, db_path=self.db)
        self.assertEqual(c2.get("/receiver").status_code, 302)
        self.assertEqual(c2.get("/api/receiver/status").status_code, 401)
        self.assertEqual(c2.get("/api/receiver/files").status_code, 401)
        self.assertEqual(c2.get("/api/receiver/download").status_code, 401)

    # 15. Dedicated upstream download errors test (500 on /logs or /received_file, 404/ConnectionError on /received_file)
    @patch("app.requests.get")
    def test_upstream_download_errors_handled_safely(self, mock_get):
        c = self._login("receiver_s5", "ReceiverSecret123")

        # Upstream /logs returns HTTP 500 -> 502
        mock_get.side_effect = [_FakeResponse(500, {"error": "internal"})]
        self.assertEqual(c.get("/api/receiver/download?receiver_id=2").status_code, 502)

        # /logs says ready, but /received_file returns 500 -> 502 without IP/port leak
        mock_get.side_effect = [
            _FakeResponse(200, {"status": "complete", "file_ready": True, "sha_ok": True, "logs": []}),
            _FakeResponse(500, {"error": "disk error on 10.0.1.20:5003"}),
        ]
        r_up500 = c.get("/api/receiver/download?receiver_id=2")
        self.assertEqual(r_up500.status_code, 502)
        self.assertNotIn("10.0.1.20", r_up500.json["error"])
        self.assertNotIn("5003", r_up500.json["error"])

        # /logs says ready, but /received_file returns 404 (file removed/rotated) -> 404
        mock_get.side_effect = [
            _FakeResponse(200, {"status": "complete", "file_ready": True, "sha_ok": True, "logs": []}),
            _FakeResponse(404, {"error": "No completed file available"}),
        ]
        self.assertEqual(c.get("/api/receiver/download?receiver_id=2").status_code, 404)

        # /logs says ready, but /received_file drops connection -> 502 without IP/port leak
        mock_get.side_effect = [
            _FakeResponse(200, {"status": "complete", "file_ready": True, "sha_ok": True, "logs": []}),
            requests.ConnectionError("reset by peer 10.0.1.20:5003"),
        ]
        r502 = c.get("/api/receiver/download?receiver_id=2")
        self.assertEqual(r502.status_code, 502)
        self.assertNotIn("10.0.1.20", r502.json["error"])
        self.assertNotIn("5003", r502.json["error"])

    # 16. Stage 8 Receiver Portal vertical sidebar, 5 sections, unique IDs & Demo Mode compatibility
    def test_receiver_sidebar_navigation_structure_and_demo_mode_compatibility(self):
        # 1. Real Receiver mode
        c_real = self._login("receiver_s5", "ReceiverSecret123")
        real_html = c_real.get("/receiver").get_data(as_text=True)

        nav_sections = re.findall(r'class="[^"]*\bnav-tab\b[^"]*"[^>]*data-section="([^"]+)"', real_html)
        self.assertEqual(nav_sections, ["dashboard", "status", "files", "node", "logs", "profile"])
        sidebar_block = real_html.split('id="receiverSidebar"')[1].split("</aside>")[0]
        self.assertEqual(re.findall(r'data-section="([^"]+)"', sidebar_block), nav_sections)
        for sec in nav_sections:
            self.assertIn(f'id="panel-{sec}"', real_html)

        self.assertTrue(
            real_html.index('class="admin-shell"')
            < real_html.index('id="sidebarBackdrop"')
            < real_html.index('id="receiverSidebar"')
            < real_html.index('class="admin-main"')
        )

        for hook in (
            'id="sidebarCollapseBtn"',
            'id="mobileMenuBtn"',
            'id="mobileCloseBtn"',
            "toggleSidebarCollapse()",
            "openMobileSidebar()",
            "closeMobileSidebar()",
            "loramesh_receiver_sidebar_collapsed",
            "@media (max-width: 960px)",
            'id="nodeInfoLabel"',
            'id="nodeInfoDriver"',
            'id="dashRxConn"',
            'id="dashRxProgress"',
        ):
            self.assertIn(hook, real_html)
        self.assertNotIn('id="demoSessionBanner"', real_html)

        # 2. Demo Receiver mode compatibility + full HTML/ID/JS integrity on both real and demo HTML
        c_demo = self.flask_app.test_client()
        tok = _extract_token(c_demo, "/")
        r_demo = c_demo.post("/demo/login/receiver", data={"csrf_token": tok})
        self.assertEqual(r_demo.status_code, 302)
        self.assertEqual(r_demo.headers["Location"], "/receiver")
        demo_html = c_demo.get("/receiver").get_data(as_text=True)
        self.assertIn('id="demoSessionBanner"', demo_html)
        self.assertIn('id="exitDemoBtn"', demo_html)
        self.assertIn('id="receiverSidebar"', demo_html)
        self.assertIn("/api/demo/", demo_html)
        for sec in nav_sections:
            self.assertIn(f'id="panel-{sec}"', demo_html)

        void_tags = {
            "area", "base", "br", "col", "embed", "hr", "img",
            "input", "link", "meta", "param", "source", "track", "wbr",
        }
        for mode_label, doc in (("real", real_html), ("demo", demo_html)):
            class _ShellIntegrityParser(HTMLParser):
                def __init__(self):
                    super().__init__()
                    self.ids = []
                    self.stack = []
                    self.errors = []
                    self.shell_children = []
                    self.depth = 0
                    self.shell_depth = None

                def handle_startendtag(self, tag, attrs):
                    d = dict(attrs)
                    if "id" in d:
                        self.ids.append((d["id"], self.getpos()[0]))
                    if self.shell_depth is not None and self.depth == self.shell_depth + 1:
                        self.shell_children.append((tag, d.get("id"), d.get("class")))

                def handle_starttag(self, tag, attrs):
                    d = dict(attrs)
                    if "id" in d:
                        self.ids.append((d["id"], self.getpos()[0]))
                    if self.shell_depth is not None and self.depth == self.shell_depth + 1:
                        self.shell_children.append((tag, d.get("id"), d.get("class")))
                    if d.get("class") == "admin-shell":
                        self.shell_depth = self.depth
                    if tag not in void_tags:
                        self.stack.append((tag, self.getpos()[0]))
                        self.depth += 1

                def handle_endtag(self, tag):
                    if tag in void_tags:
                        return
                    if self.stack and self.stack[-1][0] == tag:
                        self.stack.pop()
                        self.depth -= 1
                        if self.shell_depth is not None and self.depth == self.shell_depth:
                            self.shell_depth = None
                    else:
                        self.errors.append((tag, self.getpos()[0], self.stack[-1] if self.stack else None))

            p = _ShellIntegrityParser()
            p.feed(doc)
            counts = Counter(i for i, _ in p.ids)
            dups = {k: v for k, v in counts.items() if v > 1}
            self.assertEqual(dups, {}, f"Duplicate IDs in {mode_label} receiver HTML: {dups}")
            self.assertEqual(p.errors, [], f"HTML errors in {mode_label} receiver HTML: {p.errors}")
            self.assertEqual(p.stack, [], f"Unclosed tags in {mode_label} receiver HTML: {p.stack}")
            self.assertEqual(
                p.shell_children,
                [
                    ("div", "sidebarBackdrop", "sidebar-backdrop"),
                    ("aside", "receiverSidebar", "sidebar"),
                    ("div", None, "admin-main"),
                ],
                f"Unexpected admin-shell direct children in {mode_label} receiver HTML",
            )
            js_ids = set(re.findall(r"""getElementById\(['"]([^'"]+)['"]\)""", doc))
            self.assertEqual(sorted(js_ids - set(counts.keys())), [], mode_label)


if __name__ == "__main__":
    unittest.main(verbosity=2)
