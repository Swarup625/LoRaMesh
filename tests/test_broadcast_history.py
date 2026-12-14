"""DB-4 tests: BroadcastSession & BroadcastParticipant persistence, telemetry finalization, recovery, fault tolerance, and Demo isolation."""

import copy
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import requests
from sqlalchemy import create_engine, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
import auth  # noqa: E402
from database import (  # noqa: E402
    BroadcastParticipant,
    BroadcastSession,
    Node,
    create_broadcast_session,
    finalize_broadcast_session,
    recover_stale_running_sessions,
    save_nodes_to_db,
)


def _extract_token(client, path="/login"):
    page = client.get(path).get_data(as_text=True)
    m = re.search(r"name=.csrf_token. value=.([^'\"]+)", page) or re.search(
        r"name=.csrf-token. content=.([^'\"]+)", page
    )
    return m.group(1) if m else None


class _FakeResp:
    def __init__(self, status_code=200, payload=None, text="OK"):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.text = text

    def json(self):
        return self._payload


class _ScriptedStdout:
    def __init__(self, lines, release_event=None):
        self._lines = list(lines)
        self._idx = 0
        self._release = release_event

    def readline(self):
        if self._idx < len(self._lines):
            line = self._lines[self._idx]
            self._idx += 1
            return line
        if self._release is not None:
            self._release.wait(timeout=5.0)
        return ""


class _FakeTxProc:
    def __init__(self, lines=None, rc=0, block_until_release=False):
        self._rc = rc
        self._release = threading.Event()
        if not block_until_release:
            self._release.set()
        self.stdout = _ScriptedStdout(lines or [], self._release if block_until_release else None)
        self._done = False
        self.returncode = None

    def poll(self):
        return self.returncode if self._done else None

    def wait(self, timeout=None):
        self._release.wait(timeout=timeout or 5.0)
        self._done = True
        self.returncode = self._rc
        return self._rc

    def terminate(self):
        self._release.set()
        self._done = True
        self.returncode = -15

    def kill(self):
        self._release.set()
        self._done = True
        self.returncode = -9


class DB4BroadcastHistoryTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "db4_test.db")
        self.db_uri = f"sqlite:///{self.db_path}"
        self.uploads_dir = os.path.join(self.tmpdir.name, "uploads")
        os.makedirs(self.uploads_dir, exist_ok=True)
        self.runtime_cfg_path = os.path.join(self.tmpdir.name, "runtime_config.json")

        self.flask_app = app_module.app
        self.old_db = self.flask_app.config["AUTH_DB_PATH"]
        self.old_uploads = app_module.UPLOADS_DIR
        self.old_runtime_cfg = app_module.RUNTIME_CONFIG_PATH
        self.old_nodes_cfg = copy.deepcopy(app_module.ORCH.nodes_cfg)

        self.flask_app.config["AUTH_DB_PATH"] = self.db_path
        self.flask_app.config["TESTING"] = True
        app_module.UPLOADS_DIR = self.uploads_dir
        app_module.RUNTIME_CONFIG_PATH = self.runtime_cfg_path
        self._reset_orch()

        self.src_user = auth.create_user("src_db4", "SourceSecret123", "source", self.db_path)
        self.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "Relay-0", "host": "127.0.0.1", "port": 5701, "enabled": True, "drop_dl": 0.1},
                {"id": 2, "role": "receiver", "label": "RX-2", "host": "127.0.0.1", "port": 5703, "enabled": True, "drop_dl": 0.25},
            ],
        }
        save_nodes_to_db(self.nodes_cfg, db_uri=self.db_uri)
        app_module.ORCH.nodes_cfg = copy.deepcopy(self.nodes_cfg)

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
            app_module.ORCH.active_participants = []
            app_module.ORCH.rx_node = None
            app_module.ORCH.initiated_by = None
            app_module.ORCH.current_db_session_id = None
            app_module.ORCH.current_session_uuid = None
            app_module.ORCH._current_db_uri = None
            app_module.ORCH._finalizing = False
            app_module.ORCH._stale_recovery_done = True

    def _query_sessions(self):
        engine = create_engine(self.db_uri, poolclass=NullPool)
        try:
            with Session(engine) as sess:
                rows = sess.execute(select(BroadcastSession).order_by(BroadcastSession.id.asc())).scalars().all()
                out = []
                for r in rows:
                    parts = sess.execute(
                        select(BroadcastParticipant)
                        .where(BroadcastParticipant.broadcast_session_id == r.id)
                        .order_by(BroadcastParticipant.ed_index.asc())
                    ).scalars().all()
                    out.append((r, parts))
                return out
        finally:
            engine.dispose()

    def _login_source(self):
        c = self.flask_app.test_client()
        tok = _extract_token(c, "/login")
        r = c.post("/login", data={"username": "src_db4", "password": "SourceSecret123", "csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        return c, _extract_token(c, "/source")

    @patch("app.time.sleep")
    @patch("app.subprocess.Popen")
    @patch("app.requests.get")
    @patch("app.requests.post")
    def test_broadcast_lifecycle_persists_session_and_final_participant_telemetry(
        self, mock_post, mock_get, mock_popen, _mock_sleep
    ):
        payload = b"FIRMWARE_PAYLOAD_DB4_" * 16
        expected_sha = hashlib.sha256(payload).hexdigest()

        mock_post.return_value = _FakeResp(200, {"status": "configured"})

        def _fake_get(url, timeout=0.8, **kwargs):
            if ":5701/logs" in url:
                return _FakeResp(200, {
                    "status": "complete",
                    "logs": [
                        "[relay ED0] SETUP: session 9, 336 bytes, session starts in 0.6 s",
                        "[relay ED0] superslot 10: symbols [7] / K [7], D2D heard 1",
                        "[relay ED0] batch 0 DECODED at t=3.2 s (superslot 10) from 7 symbols; beta=0 eta=0.000 -> N_D2D=2",
                        "[relay ED0] sent D2D n=11 superslot 0/3 batch 0 esi 12",
                    ],
                })
            if ":5703/logs" in url:
                return _FakeResp(200, {
                    "status": "complete",
                    "sha_ok": True,
                    "logs": [
                        "[receiver ED1] SETUP: session 9, 336 bytes, session starts in 0.6 s",
                        "[receiver ED1] superslot 10: symbols [7] / K [7], D2D heard 2",
                        "[receiver ED1] batch 0 DECODED at t=4.1 s (superslot 11) from 7 symbols; beta=1 eta=0.143 -> N_D2D=1",
                        "[receiver ED1] sent ACK n=12 superslot 1/3 batch 0 esi 0",
                        "[receiver ED1] update written to update_session9_receiver.bin, SHA-256 check OK",
                    ],
                })
            return _FakeResp(200, {"online": True, "lora_ready": True, "busy": False})

        mock_get.side_effect = _fake_get
        mock_popen.return_value = _FakeTxProc(
            lines=[
                "[source] K per batch = [7]\n",
                "[source] SETUP 1/2\n",
                "[source] DL n=6 batch=0 esi=6 SF7 (4.8k) t=3.5 s, acks=2/2\n",
                "[source] all 2 EDs updated\n",
            ],
            rc=0,
        )

        c, tok = self._login_source()
        r = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(payload), "fw_v4.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 202)

        # Wait briefly for background _tx_reader thread to finalize the DB record
        deadline = time.time() + 5.0
        while time.time() < deadline:
            sessions = self._query_sessions()
            if sessions and sessions[0][0].status == "complete":
                break
            time.sleep(0.05)

        sessions = self._query_sessions()
        self.assertEqual(len(sessions), 1)
        sess_row, parts = sessions[0]
        self.assertEqual(len(sess_row.session_uuid), 36)
        self.assertEqual(sess_row.driver, "sim")
        self.assertEqual(sess_row.initiated_by_user_id, self.src_user["id"])
        self.assertEqual(sess_row.initiated_by_username, "src_db4")
        self.assertEqual(sess_row.target_receiver_node_id, 2)
        self.assertEqual(sess_row.target_receiver_label, "RX-2")
        self.assertEqual(sess_row.original_filename, "fw_v4.bin")
        self.assertEqual(sess_row.file_bytes, len(payload))
        self.assertEqual(sess_row.file_sha256, expected_sha)
        self.assertEqual(sess_row.status, "complete")
        self.assertEqual(sess_row.phase, "COMPLETE")
        self.assertEqual(sess_row.progress, 100)
        self.assertEqual(sess_row.acks, 2)
        self.assertIsNotNone(sess_row.completed_at)
        self.assertIn("protocol", sess_row.radio_config_json)

        # Verify source (-1), relay (0), receiver (1) participants and final telemetry
        self.assertEqual([p.role for p in parts], ["source", "relay", "receiver"])
        self.assertEqual([p.ed_index for p in parts], [-1, 0, 1])
        self.assertEqual(parts[0].final_status, "complete")
        self.assertEqual(parts[1].d2d_sent, 1)
        self.assertEqual(parts[1].d2d_heard, 1)
        self.assertEqual(parts[1].decoded_batches, 1)
        self.assertEqual(parts[2].acks_sent, 1)
        self.assertEqual(parts[2].d2d_heard, 2)
        self.assertIs(parts[2].sha_prefix_ok, True)

    @patch("app.time.sleep")
    @patch("app.subprocess.Popen")
    @patch("app.requests.get")
    @patch("app.requests.post")
    def test_stop_broadcast_finalizes_session_as_stopped(self, mock_post, mock_get, mock_popen, _mock_sleep):
        mock_post.return_value = _FakeResp(200, {"status": "configured"})
        mock_get.return_value = _FakeResp(200, {"status": "idle", "logs": []})
        mock_popen.return_value = _FakeTxProc(block_until_release=True)

        c, tok = self._login_source()
        r = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"S" * 256), "stop_me.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 202)

        r_stop = c.post("/api/source/stop", headers={"X-CSRFToken": tok})
        self.assertEqual(r_stop.status_code, 200)

        sessions = self._query_sessions()
        self.assertEqual(len(sessions), 1)
        sess_row, parts = sessions[0]
        self.assertEqual(sess_row.status, "stopped")
        self.assertEqual(sess_row.phase, "STOPPED")
        self.assertIsNotNone(sess_row.completed_at)
        self.assertEqual(parts[0].final_status, "stopped")

    def test_recover_stale_running_sessions_marks_interrupted_on_restart(self):
        sid, _ = create_broadcast_session(
            protocol_session_id=33,
            driver="sim",
            original_filename="interrupted.bin",
            stored_file_path="/tmp/interrupted.bin",
            file_bytes=512,
            file_sha256="b" * 64,
            radio_config_json={"protocol": {"N_ED": 2}},
            participants=self.nodes_cfg["nodes"],
            rx_node=self.nodes_cfg["nodes"][1],
            initiated_by=self.src_user,
            db_uri=self.db_uri,
        )
        recovered = recover_stale_running_sessions(db_uri=self.db_uri)
        self.assertEqual(recovered, 1)

        sessions = self._query_sessions()
        sess_row, parts = sessions[0]
        self.assertEqual(sess_row.id, sid)
        self.assertEqual(sess_row.status, "error")
        self.assertEqual(sess_row.phase, "INTERRUPTED")
        self.assertIn("restarted", sess_row.error_message.lower())
        self.assertIsNotNone(sess_row.completed_at)
        self.assertTrue(all(p.final_status == "error" for p in parts))

        # Running recovery again is idempotent (0 stale left)
        self.assertEqual(recover_stale_running_sessions(db_uri=self.db_uri), 0)

    @patch("app.time.sleep")
    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    def test_db_failure_never_crashes_active_radio_transfer(self, mock_post, mock_popen, _mock_sleep):
        mock_post.return_value = _FakeResp(200, {"status": "configured"})
        mock_popen.return_value = _FakeTxProc(lines=["[source] all 2 EDs updated\n"], rc=0)

        c, tok = self._login_source()
        with patch("app.create_broadcast_session", side_effect=OperationalError("INSERT", {}, Exception("pg_secret_pw"))):
            r = c.post(
                "/api/source/broadcast",
                data={"file": (io.BytesIO(b"D" * 256), "resilient.bin"), "receiver_id": "2"},
                headers={"X-CSRFToken": tok},
                content_type="multipart/form-data",
            )
        self.assertEqual(r.status_code, 202)
        deadline = time.time() + 5.0
        while time.time() < deadline and app_module.ORCH.status == "running":
            time.sleep(0.05)
        self.assertEqual(app_module.ORCH.status, "complete")
        joined_logs = "\n".join(app_module.ORCH.logs)
        self.assertIn("[BRIDGE DB WARNING]", joined_logs)
        self.assertNotIn("pg_secret_pw", joined_logs)

    def test_demo_mode_broadcast_is_isolated_from_database(self):
        c_demo = self.flask_app.test_client()
        tok = _extract_token(c_demo, "/")
        self.assertEqual(c_demo.post("/demo/login/source", data={"csrf_token": tok}).status_code, 302)
        demo_tok = _extract_token(c_demo, "/source")

        r = c_demo.post(
            "/api/demo/source/broadcast",
            data={"file": (io.BytesIO(b"DEMO" * 64), "demo_fw.bin"), "receiver_id": "3"},
            headers={"X-CSRFToken": demo_tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json.get("demo_mode"))

        # Ensure zero broadcast sessions were written to the real database
        engine = create_engine(self.db_uri, poolclass=NullPool)
        try:
            BroadcastSession.__table__.create(bind=engine, checkfirst=True)
            with Session(engine) as sess:
                count = len(sess.execute(select(BroadcastSession)).scalars().all())
            self.assertEqual(count, 0)
        finally:
            engine.dispose()

    def _login_user(self, username, password):
        c = self.flask_app.test_client()
        tok = _extract_token(c, "/login")
        r = c.post("/login", data={"username": username, "password": password, "csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        return c

    def test_db5_history_apis_scoping_pagination_filtering_and_no_path_leak(self):
        adm_u = auth.create_user("adm_db5", "AdminSecret123", "admin", self.db_path)
        src2_u = auth.create_user("src2_db5", "SourceSecret456", "source", self.db_path)
        auth.create_user("rx_db5", "ReceiverSecret123", "receiver", self.db_path)

        # Add a second enabled receiver node (id=4) so we can verify cross-receiver scoping
        two_rx_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "Relay-0", "host": "127.0.0.1", "port": 5701, "enabled": True},
                {"id": 2, "role": "receiver", "label": "RX-2", "host": "127.0.0.1", "port": 5703, "enabled": True},
                {"id": 4, "role": "receiver", "label": "RX-4", "host": "127.0.0.1", "port": 5705, "enabled": True},
            ],
        }
        save_nodes_to_db(two_rx_cfg, db_uri=self.db_uri)
        app_module.ORCH.nodes_cfg = copy.deepcopy(two_rx_cfg)

        # Seed 3 sessions: src_db4 -> RX-2 (complete), src2_db5 -> RX-4 (error), src_db4 -> RX-2 (stopped)
        s1_id, s1_uuid = create_broadcast_session(
            protocol_session_id=10, driver="sim", original_filename="alpha.bin",
            stored_file_path="C:\\secret\\uploads\\alpha.bin", file_bytes=200, file_sha256="1" * 64,
            radio_config_json={"protocol": {"N_ED": 2}}, participants=two_rx_cfg["nodes"][:2],
            rx_node=two_rx_cfg["nodes"][1], initiated_by=self.src_user, db_uri=self.db_uri,
        )
        finalize_broadcast_session(
            s1_id, status="complete", phase="COMPLETE", progress=100, acks=2, total_acks=2,
            participant_snapshots={1: {"status": "complete", "telemetry": {"acks_sent": 1, "sha_prefix_ok": True}}},
            db_uri=self.db_uri,
        )

        s2_id, s2_uuid = create_broadcast_session(
            protocol_session_id=11, driver="sim", original_filename="beta.bin",
            stored_file_path="C:\\secret\\uploads\\beta.bin", file_bytes=300, file_sha256="2" * 64,
            radio_config_json={"protocol": {"N_ED": 2}}, participants=[two_rx_cfg["nodes"][0], two_rx_cfg["nodes"][2]],
            rx_node=two_rx_cfg["nodes"][2], initiated_by=src2_u, db_uri=self.db_uri,
        )
        finalize_broadcast_session(
            s2_id, status="error", phase="ERROR", progress=40, acks=0, total_acks=2,
            error_message="Timeout", db_uri=self.db_uri,
        )

        s3_id, s3_uuid = create_broadcast_session(
            protocol_session_id=12, driver="sim", original_filename="gamma.bin",
            stored_file_path="C:\\secret\\uploads\\gamma.bin", file_bytes=400, file_sha256="3" * 64,
            radio_config_json={"protocol": {"N_ED": 2}}, participants=two_rx_cfg["nodes"][:2],
            rx_node=two_rx_cfg["nodes"][1], initiated_by=self.src_user, db_uri=self.db_uri,
        )
        finalize_broadcast_session(
            s3_id, status="stopped", phase="STOPPED", progress=25, acks=0, total_acks=2,
            error_message="Stopped", db_uri=self.db_uri,
        )

        # 1. Admin sees all 3 sessions, supports pagination + status filter + detail view, never leaks paths
        c_adm = self._login_user("adm_db5", "AdminSecret123")
        r_all = c_adm.get("/api/admin/history?page=1&per_page=2")
        self.assertEqual(r_all.status_code, 200)
        self.assertEqual(r_all.json["total"], 3)
        self.assertEqual(r_all.json["pages"], 2)
        self.assertEqual(len(r_all.json["items"]), 2)
        self.assertNotIn("stored_file_path", r_all.get_data(as_text=True))
        self.assertNotIn("C:\\\\secret", r_all.get_data(as_text=True))

        r_filt = c_adm.get("/api/admin/history?status=complete")
        self.assertEqual(r_filt.status_code, 200)
        self.assertEqual([x["session_uuid"] for x in r_filt.json["items"]], [s1_uuid])
        self.assertEqual(r_filt.json["items"][0]["sha_verification_method"], "8-byte SHA-256 prefix check")
        self.assertIs(r_filt.json["items"][0]["sha_prefix_ok"], True)

        r_det = c_adm.get(f"/api/admin/history/{s1_uuid}")
        self.assertEqual(r_det.status_code, 200)
        self.assertEqual(r_det.json["session"]["file_sha256"], "1" * 64)
        self.assertNotIn("stored_file_path", r_det.json["session"])

        # 2. Source sees ONLY own sessions; tampering ?user_id= or requesting other user's UUID fails
        c_src1 = self._login_user("src_db4", "SourceSecret123")
        r_s1 = c_src1.get(f"/api/source/history?user_id={src2_u['id']}&username=src2_db5")
        self.assertEqual(r_s1.status_code, 200)
        self.assertEqual({x["session_uuid"] for x in r_s1.json["items"]}, {s1_uuid, s3_uuid})
        self.assertEqual(c_src1.get(f"/api/source/history/{s2_uuid}").status_code, 404)
        self.assertEqual(c_src1.get(f"/api/source/history/{s1_uuid}").status_code, 200)

        # 3. Receiver sees ONLY sessions targeting selected receiver; cross-receiver UUID returns 404
        c_rx = self._login_user("rx_db5", "ReceiverSecret123")
        r_rx2 = c_rx.get("/api/receiver/history?receiver_id=2")
        self.assertEqual(r_rx2.status_code, 200)
        self.assertEqual({x["session_uuid"] for x in r_rx2.json["items"]}, {s1_uuid, s3_uuid})
        for item in r_rx2.json["items"]:
            self.assertNotIn("file_sha256", item)
            self.assertNotIn("initiated_by_username", item)
            self.assertNotIn("stored_file_path", item)
        self.assertEqual(c_rx.get(f"/api/receiver/history/{s2_uuid}?receiver_id=2").status_code, 404)
        self.assertEqual(c_rx.get(f"/api/receiver/history/{s2_uuid}?receiver_id=4").status_code, 200)

        # 4. Cross-role RBAC & Anonymous isolation
        anon = self.flask_app.test_client()
        for path in ("/api/admin/history", "/api/source/history", "/api/receiver/history"):
            self.assertEqual(anon.get(path).status_code, 401)
        self.assertEqual(c_src1.get("/api/admin/history").status_code, 403)
        self.assertEqual(c_src1.get("/api/receiver/history").status_code, 403)
        self.assertEqual(c_rx.get("/api/admin/history").status_code, 403)
        self.assertEqual(c_rx.get("/api/source/history").status_code, 403)
        self.assertEqual(c_adm.get("/api/source/history").status_code, 403)
        self.assertEqual(c_adm.get("/api/receiver/history").status_code, 403)

        # 5. Demo Mode history APIs work in-memory and remain blocked from real history APIs
        for role, demo_path, real_path in (
            ("admin", "/api/demo/admin/history", "/api/admin/history"),
            ("source", "/api/demo/source/history", "/api/source/history"),
            ("receiver", "/api/demo/receiver/history", "/api/receiver/history"),
        ):
            cd = self.flask_app.test_client()
            t = _extract_token(cd, "/")
            self.assertEqual(cd.post(f"/demo/login/{role}", data={"csrf_token": t}).status_code, 302)
            rd = cd.get(demo_path)
            self.assertEqual(rd.status_code, 200)
            self.assertTrue(rd.json.get("demo_mode"))
            self.assertGreaterEqual(rd.json["total"], 1)
            self.assertEqual(cd.get(real_path).status_code, 403)

        # 6. DB OperationalError returns clean 503 without leaking credentials
        with patch("app.list_broadcast_history", side_effect=OperationalError("SELECT", {}, Exception("pg_secret_pw"))):
            r_503 = c_adm.get("/api/admin/history")
        self.assertEqual(r_503.status_code, 503)
        self.assertNotIn("pg_secret_pw", r_503.get_data(as_text=True))

    @patch("app.time.sleep")
    @patch("app.subprocess.Popen", side_effect=OSError("missing python binary"))
    @patch("app.requests.post")
    def test_popen_failure_stops_listeners_finalizes_error_and_clears_orch_state(
        self, mock_post, _mock_popen, _mock_sleep
    ):
        mock_post.return_value = _FakeResp(200, {"status": "ok"})
        c, tok = self._login_source()
        r = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"P" * 200), "popen_fail.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 500)
        self.assertIn("Failed to start broadcast transmitter", r.json["error"])
        self.assertNotIn("uploads", r.json["error"])

        # Listeners on both participants must have received /stop cleanup calls
        stop_urls = [call.args[0] for call in mock_post.call_args_list if call.args[0].endswith("/stop")]
        self.assertEqual(len(stop_urls), 2)

        # Uploaded file removed and orchestrator no longer stuck running
        self.assertFalse(os.path.exists(os.path.join(self.uploads_dir, "popen_fail.bin")))
        self.assertFalse(app_module.ORCH.is_running())
        self.assertIsNone(app_module.ORCH.current_db_session_id)

        # DB session finalized as error instead of orphaned 'running'
        sessions = self._query_sessions()
        self.assertEqual(len(sessions), 1)
        sess_row, parts = sessions[0]
        self.assertEqual(sess_row.status, "error")
        self.assertEqual(sess_row.phase, "ERROR")
        self.assertIsNotNone(sess_row.completed_at)
        self.assertTrue(all(p.final_status == "error" for p in parts))

    @patch("app.time.sleep")
    @patch("app.subprocess.Popen")
    @patch("app.requests.get")
    @patch("app.requests.post")
    def test_finalization_state_blocks_second_broadcast_during_snapshots(
        self, mock_post, mock_get, mock_popen, _mock_sleep
    ):
        mock_post.return_value = _FakeResp(200, {"status": "configured"})
        snap_entered = threading.Event()
        snap_release = threading.Event()

        def _fake_get(url, timeout=0.8, **kwargs):
            if ":5701/logs" in url:
                snap_entered.set()
                snap_release.wait(timeout=5.0)
                return _FakeResp(200, {"status": "complete", "logs": []})
            return _FakeResp(200, {"status": "complete", "logs": []})

        mock_get.side_effect = _fake_get
        mock_popen.return_value = _FakeTxProc(lines=["[source] all 2 EDs updated\n"], rc=0)

        c, tok = self._login_source()
        r1 = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"A" * 128), "first.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r1.status_code, 202)
        self.assertTrue(snap_entered.wait(timeout=5.0), "Snapshot collection did not start")

        try:
            # Even after proc exited, _finalizing keeps is_running() True and returns 409
            self.assertTrue(app_module.ORCH.is_running())
            r2 = c.post(
                "/api/source/broadcast",
                data={"file": (io.BytesIO(b"B" * 128), "second.bin"), "receiver_id": "2"},
                headers={"X-CSRFToken": tok},
                content_type="multipart/form-data",
            )
            self.assertEqual(r2.status_code, 409)
        finally:
            snap_release.set()

        deadline = time.time() + 5.0
        while time.time() < deadline and app_module.ORCH.is_running():
            time.sleep(0.05)
        self.assertFalse(app_module.ORCH.is_running())
        sessions = self._query_sessions()
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0][0].status, "complete")

    @patch("app.time.sleep")
    @patch("app.subprocess.Popen")
    @patch("app.requests.get")
    @patch("app.requests.post")
    def test_unreachable_participant_recorded_explicitly_with_error_summary(
        self, mock_post, mock_get, mock_popen, _mock_sleep
    ):
        mock_post.return_value = _FakeResp(200, {"status": "configured"})

        def _fake_get(url, timeout=0.8, **kwargs):
            if ":5701/logs" in url:
                raise requests.ConnectionError("127.0.0.1:5701 unreachable")
            if ":5703/logs" in url:
                return _FakeResp(200, {
                    "status": "complete",
                    "logs": ["[receiver ED1] update written to out.bin, SHA-256 check OK"],
                })
            return _FakeResp(200, {"status": "idle", "logs": []})

        mock_get.side_effect = _fake_get
        mock_popen.return_value = _FakeTxProc(lines=["[source] all 2 EDs updated\n"], rc=0)

        c, tok = self._login_source()
        r = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"U" * 128), "unreach.bin"), "receiver_id": "2"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 202)

        deadline = time.time() + 5.0
        while time.time() < deadline:
            sessions = self._query_sessions()
            if sessions and sessions[0][0].status == "complete":
                break
            time.sleep(0.05)

        sess_row, parts = self._query_sessions()[0]
        self.assertEqual(sess_row.status, "complete")
        relay_part = parts[1]
        rx_part = parts[2]
        self.assertEqual(relay_part.final_status, "unreachable")
        self.assertIsNotNone(relay_part.error_summary)
        self.assertIn("unreachable", relay_part.error_summary.lower())
        self.assertNotIn("127.0.0.1", relay_part.error_summary)
        self.assertEqual(rx_part.final_status, "complete")
        self.assertIs(rx_part.sha_prefix_ok, True)

    @patch("app.time.sleep")
    @patch("app.subprocess.Popen")
    @patch("app.requests.get")
    @patch("app.requests.post")
    def test_effective_drop_dl_persisted_without_mutating_node_config(
        self, mock_post, mock_get, mock_popen, _mock_sleep
    ):
        auth.create_user("adm_drop", "AdminSecret123", "admin", self.db_path)
        clean_nodes = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "Relay-0", "host": "127.0.0.1", "port": 5701, "enabled": True},
                {"id": 2, "role": "receiver", "label": "RX-2", "host": "127.0.0.1", "port": 5703, "enabled": True},
            ],
        }
        save_nodes_to_db(clean_nodes, db_uri=self.db_uri)
        app_module.ORCH.nodes_cfg = copy.deepcopy(clean_nodes)

        mock_post.return_value = _FakeResp(200, {"status": "configured"})
        mock_get.return_value = _FakeResp(200, {"status": "complete", "logs": []})
        mock_popen.return_value = _FakeTxProc(lines=["[source] all 2 EDs updated\n"], rc=0)

        c_adm = self._login_user("adm_drop", "AdminSecret123")
        tok_adm = _extract_token(c_adm, "/admin")
        r = c_adm.post(
            "/api/broadcast",
            data={
                "file": (io.BytesIO(b"D" * 160), "drop_override.bin"),
                "nodes": json.dumps([0]),
                "receiver_id": "2",
                "duty_cycle": "10",
                "drop_dl": "0.35",
            },
            headers={"X-CSRFToken": tok_adm},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 202)

        deadline = time.time() + 5.0
        while time.time() < deadline and app_module.ORCH.is_running():
            time.sleep(0.05)

        _, parts = self._query_sessions()[0]
        rx_part = parts[2]
        self.assertAlmostEqual(rx_part.drop_dl, 0.35, places=4)
        self.assertAlmostEqual(parts[1].drop_dl, 0.0, places=4)

        # Node configuration in ORCH and DB remains untouched
        self.assertNotIn("drop_dl", app_module.ORCH.nodes_cfg["nodes"][1])
        engine = create_engine(self.db_uri, poolclass=NullPool)
        try:
            with Session(engine) as sess:
                rx_node_row = sess.get(Node, 2)
                self.assertEqual(rx_node_row.drop_dl, 0.0)
        finally:
            engine.dispose()

    def test_deferred_stale_session_recovery_when_db_unavailable_at_startup(self):
        auth.create_user("adm_rec", "AdminSecret123", "admin", self.db_path)
        sid, sess_uuid = create_broadcast_session(
            protocol_session_id=77,
            driver="sim",
            original_filename="stale_boot.bin",
            stored_file_path="/tmp/stale_boot.bin",
            file_bytes=256,
            file_sha256="c" * 64,
            radio_config_json={"protocol": {"N_ED": 2}},
            participants=self.nodes_cfg["nodes"],
            rx_node=self.nodes_cfg["nodes"][1],
            initiated_by=self.src_user,
            db_uri=self.db_uri,
        )
        app_module.ORCH._stale_recovery_done = False

        c_adm = self._login_user("adm_rec", "AdminSecret123")
        r = c_adm.get("/api/admin/history")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(app_module.ORCH._stale_recovery_done)
        self.assertEqual(r.json["total"], 1)
        item = r.json["items"][0]
        self.assertEqual(item["session_uuid"], sess_uuid)
        self.assertEqual(item["status"], "error")
        self.assertEqual(item["phase"], "INTERRUPTED")

        sess_row, parts = self._query_sessions()[0]
        self.assertEqual(sess_row.id, sid)
        self.assertTrue(all(p.final_status == "error" for p in parts))

    def test_persisted_ack_counts_clamped_between_zero_and_total_acks(self):
        sid_hi, _ = create_broadcast_session(
            protocol_session_id=81,
            driver="sim",
            original_filename="ack_hi.bin",
            stored_file_path="/tmp/ack_hi.bin",
            file_bytes=128,
            file_sha256="d" * 64,
            radio_config_json={},
            participants=self.nodes_cfg["nodes"],
            rx_node=self.nodes_cfg["nodes"][1],
            initiated_by=self.src_user,
            db_uri=self.db_uri,
        )
        finalize_broadcast_session(
            sid_hi,
            status="complete",
            phase="COMPLETE",
            progress=100,
            acks=99,
            total_acks=2,
            db_uri=self.db_uri,
        )

        sid_lo, _ = create_broadcast_session(
            protocol_session_id=82,
            driver="sim",
            original_filename="ack_lo.bin",
            stored_file_path="/tmp/ack_lo.bin",
            file_bytes=128,
            file_sha256="e" * 64,
            radio_config_json={},
            participants=self.nodes_cfg["nodes"],
            rx_node=self.nodes_cfg["nodes"][1],
            initiated_by=self.src_user,
            db_uri=self.db_uri,
        )
        finalize_broadcast_session(
            sid_lo,
            status="error",
            phase="ERROR",
            progress=10,
            acks=-5,
            total_acks=2,
            db_uri=self.db_uri,
        )

        sessions = self._query_sessions()
        self.assertEqual(sessions[0][0].acks, 2)
        self.assertEqual(sessions[0][0].total_acks, 2)
        self.assertEqual(sessions[1][0].acks, 0)
        self.assertEqual(sessions[1][0].total_acks, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
