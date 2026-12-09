"""Stage 5.1 tests: Receiver Portal Backend APIs, telemetry parsing, downloads, and RBAC.

Uses a temporary SQLite database, temporary agent work_dir, Flask's test client,
and mocked HTTP node-agent calls. Never runs real LoRa hardware or transmissions.
"""

import copy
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
