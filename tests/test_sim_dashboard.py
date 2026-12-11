"""Stage 9.5.1 tests: Per-node loss validation, sim safety guards, per-node telemetry, RBAC/CSRF & Demo parity."""

import copy
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
import auth  # noqa: E402


def _extract_token(client, path="/login"):
    page = client.get(path).get_data(as_text=True)
    m = re.search(r"name=.csrf_token. value=.([^'\"]+)", page) or re.search(
        r"name=.csrf-token. content=.([^'\"]+)", page
    )
    return m.group(1) if m else None


class _FakeResp:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


class _FakeProc:
    def __init__(self, running=True):
        self._running = running
        self.terminated = False

    def poll(self):
        return None if self._running else 0

    def terminate(self):
        self.terminated = True
        self._running = False

    def kill(self):
        self._running = False

    def wait(self, timeout=None):
        self._running = False
        return 0


class Stage951BackendTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "stage951_users.db")
        self.flask_app = app_module.app
        self.old_db = self.flask_app.config["AUTH_DB_PATH"]
        self.old_nodes_cfg = copy.deepcopy(app_module.ORCH.nodes_cfg)

        self.flask_app.config["AUTH_DB_PATH"] = self.db
        self.flask_app.config["TESTING"] = True
        self._reset_orch()

        auth.create_user("admin_95", "AdminSecret123", "admin", self.db)
        auth.create_user("source_95", "SourceSecret123", "source", self.db)
        auth.create_user("receiver_95", "ReceiverSecret123", "receiver", self.db)

        self.save_patcher = patch("app.save_nodes_config")
        self.save_patcher.start()

    def tearDown(self):
        self.save_patcher.stop()
        self._reset_orch()
        app_module.ORCH.nodes_cfg = self.old_nodes_cfg
        self.flask_app.config["AUTH_DB_PATH"] = self.old_db
        self.tmpdir.cleanup()

    def _reset_orch(self):
        app_module.ORCH.stop_sim_agents()
        with app_module.ORCH.lock:
            app_module.ORCH.tx_process = None
            app_module.ORCH.status = "idle"
            app_module.ORCH.phase = "IDLE"
            app_module.ORCH.progress = 0
            app_module.ORCH.logs.clear()
            app_module.ORCH.active_participants = []
            app_module.ORCH.rx_node = None
            app_module.ORCH.initiated_by = None

    def _login(self, username, password, portal):
        c = self.flask_app.test_client()
        tok = _extract_token(c, "/login")
        r = c.post("/login", data={"username": username, "password": password, "csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        return c, _extract_token(c, portal)

    def test_per_node_loss_validation_and_persistence(self):
        c, tok = self._login("admin_95", "AdminSecret123", "/admin")
        headers = {"X-CSRFToken": tok}

        valid_nodes = [
            {"id": 0, "role": "relay", "host": "127.0.0.1", "port": 5001, "enabled": True, "drop_dl": 0.25, "drop_d2d": 0.1},
            {"id": 1, "role": "relay", "host": "127.0.0.1", "port": 5002, "enabled": True, "drop_dl": 0, "drop_d2d": 1},
            {"id": 2, "role": "receiver", "host": "127.0.0.1", "port": 5003, "enabled": True},
        ]
        r = c.put("/api/nodes", json={"driver": "sim", "nodes": valid_nodes}, headers=headers)
        self.assertEqual(r.status_code, 200)
        saved = r.json["nodes"]
        self.assertEqual(saved[0]["drop_dl"], 0.25)
        self.assertEqual(saved[0]["drop_d2d"], 0.1)
        self.assertEqual(saved[1]["drop_dl"], 0.0)
        self.assertEqual(saved[1]["drop_d2d"], 1.0)
        self.assertNotIn("drop_dl", saved[2])  # backward compatible when omitted

        invalid_loss_values = [True, False, "0.2", "0", -0.01, 1.01, -5, 2]
        for bad in invalid_loss_values:
            for field in ("drop_dl", "drop_d2d"):
                body = {
                    "driver": "sim",
                    "nodes": [
                        {"id": 2, "role": "receiver", "host": "127.0.0.1", "port": 5003, "enabled": True, field: bad},
                    ],
                }
                resp = c.put("/api/nodes", json=body, headers=headers)
                self.assertEqual(resp.status_code, 400, f"Expected 400 for {field}={bad!r}")

    @patch("app.requests.get")
    def test_api_nodes_exposes_loss_and_sim_pid_alive_while_source_hides_internals(self, mock_get):
        mock_get.return_value = _FakeResp(200, {"online": True, "lora_ready": True, "busy": False})
        app_module.ORCH.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "R0", "host": "127.0.0.1", "port": 5001, "enabled": True, "drop_dl": 0.3, "drop_d2d": 0.15},
                {"id": 2, "role": "receiver", "label": "RX", "host": "127.0.0.1", "port": 5003, "enabled": True, "drop_dl": 0.4},
            ],
        }
        with app_module.ORCH.lock:
            app_module.ORCH.sim_agents = {0: _FakeProc(running=True), 2: _FakeProc(running=False)}

        c_adm, _ = self._login("admin_95", "AdminSecret123", "/admin")
        r_adm = c_adm.get("/api/nodes")
        self.assertEqual(r_adm.status_code, 200)
        nodes = {n["id"]: n for n in r_adm.json["nodes"]}
        self.assertEqual(nodes[0]["drop_dl"], 0.3)
        self.assertEqual(nodes[0]["drop_d2d"], 0.15)
        self.assertTrue(nodes[0]["sim_pid_alive"])
        self.assertEqual(nodes[2]["drop_dl"], 0.4)
        self.assertEqual(nodes[2]["drop_d2d"], 0.0)
        self.assertFalse(nodes[2]["sim_pid_alive"])

        # Source portal must NOT receive internal details
        c_src, _ = self._login("source_95", "SourceSecret123", "/source")
        r_src = c_src.get("/api/source/receivers")
        self.assertEqual(r_src.status_code, 200)
        rx = r_src.json["receivers"][0]
        for forbidden in ("host", "port", "sim_pid_alive", "drop_dl", "drop_d2d"):
            self.assertNotIn(forbidden, rx)

    @patch("app.time.sleep")
    @patch("app.subprocess.Popen")
    def test_sim_start_stop_guards_against_active_broadcast_and_cleans_up_on_oserror(self, mock_popen, _mock_sleep):
        c, tok = self._login("admin_95", "AdminSecret123", "/admin")
        headers = {"X-CSRFToken": tok}

        # Active broadcast blocks both /api/sim/start and /api/sim/stop with 409
        app_module.ORCH.tx_process = _FakeProc(running=True)
        r_start_busy = c.post("/api/sim/start", headers=headers)
        self.assertEqual(r_start_busy.status_code, 409)
        self.assertIn("broadcast", r_start_busy.json["error"].lower())

        r_stop_busy = c.post("/api/sim/stop", headers=headers)
        self.assertEqual(r_stop_busy.status_code, 409)
        self.assertIn("broadcast", r_stop_busy.json["error"].lower())
        app_module.ORCH.tx_process = None

        # OSError during agent spawn returns 500 and leaves no partial sim_agents
        p0 = _FakeProc(running=True)

        def _fail_second(*args, **kwargs):
            if mock_popen.call_count == 1:
                return p0
            raise OSError("spawn failed")

        mock_popen.side_effect = _fail_second
        app_module.ORCH.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "host": "127.0.0.1", "port": 5101, "enabled": True},
                {"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5102, "enabled": True},
            ],
        }
        r_err = c.post("/api/sim/start", headers=headers)
        self.assertEqual(r_err.status_code, 500)
        self.assertTrue(p0.terminated)
        self.assertEqual(app_module.ORCH.sim_agents, {})

        # Normal start succeeds and reports agents_started
        mock_popen.side_effect = lambda *a, **kw: _FakeProc(running=True)
        r_ok = c.post("/api/sim/start", headers=headers)
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(r_ok.json["agents_started"], 2)
        self.assertTrue(r_ok.json["sim_agents_running"])

    @patch("app.requests.get")
    def test_api_logs_parses_genuine_per_node_telemetry_and_polls_in_parallel(self, mock_get):
        participants = [
            {"id": i, "role": "relay", "label": f"Relay {i}", "host": "127.0.0.1", "port": 5200 + i, "enabled": True, "drop_dl": 0.1}
            for i in range(5)
        ] + [
            {"id": 10, "role": "receiver", "label": "RX-10", "host": "127.0.0.1", "port": 5210, "enabled": True, "drop_dl": 0.3, "drop_d2d": 0.05},
        ]
        with app_module.ORCH.lock:
            app_module.ORCH.active_participants = participants
            app_module.ORCH.rx_node = participants[-1]

        lock = threading.Lock()
        active = 0
        max_active = 0

        def _mock_logs(url, timeout=0.8):
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.05)
            with lock:
                active -= 1

            if ":5200/" in url:
                return _FakeResp(200, {
                    "status": "complete",
                    "ed_index": 0,
                    "file_ready": False,
                    "logs": [
                        "[relay ED0] SETUP: session 7, 250 bytes, session starts in 0.6 s",
                        "[relay ED0] superslot 10: symbols [5] / K [5], D2D heard 1",
                        "[relay ED0] batch 0 DECODED at t=4.2 s (superslot 10) from 5 symbols; beta=0 eta=0.000 -> N_D2D=2",
                        "[relay ED0] sent D2D n=11 superslot 1/3 batch 0 esi 12",
                        "[relay ED0] sent D2D n=12 superslot 2/3 batch 0 esi 13",
                    ],
                })
            if ":5210/" in url:
                return _FakeResp(200, {
                    "status": "complete",
                    "ed_index": 5,
                    "sha_ok": True,
                    "file_ready": True,
                    "logs": [
                        "[receiver ED5] SETUP: session 7, 250 bytes, session starts in 0.6 s",
                        "[receiver ED5] superslot 10: symbols [4] / K [5], D2D heard 2",
                        "[receiver ED5] batch 0 DECODED at t=5.1 s (superslot 12) from 5 symbols; beta=1 eta=0.200 -> N_D2D=1",
                        "[receiver ED5] sent ACK n=13 superslot 0/3 batch 0 esi 0",
                        "[receiver ED5] update written to update_session7_receiver.bin, SHA-256 check OK",
                    ],
                })
            # Empty logs on other relays -> must NOT invent counts
            return _FakeResp(200, {"status": "running", "ed_index": 1, "file_ready": False, "logs": []})

        mock_get.side_effect = _mock_logs

        c_adm, _ = self._login("admin_95", "AdminSecret123", "/admin")
        r = c_adm.get("/api/logs")
        self.assertEqual(r.status_code, 200)
        self.assertGreater(max_active, 4, "Should poll >4 participants concurrently")

        nlogs = r.json["node_logs"]
        t_rel0 = nlogs["0"]["telemetry"]
        self.assertEqual(t_rel0["session_id"], 7)
        self.assertEqual(t_rel0["current_superslot"], 10)
        self.assertEqual(t_rel0["decoded_batches"], 1)
        self.assertEqual(t_rel0["d2d_sent"], 2)
        self.assertEqual(t_rel0["acks_sent"], 0)
        self.assertEqual(t_rel0["d2d_heard"], 1)
        self.assertEqual(t_rel0["drop_dl"], 0.1)
        self.assertIsNone(t_rel0["sha_prefix_ok"])

        t_rx = nlogs["10"]["telemetry"]
        self.assertEqual(t_rx["session_id"], 7)
        self.assertEqual(t_rx["current_superslot"], 12)
        self.assertEqual(t_rx["decoded_batches"], 1)
        self.assertEqual(t_rx["acks_sent"], 1)
        self.assertEqual(t_rx["d2d_heard"], 2)
        self.assertIs(t_rx["sha_prefix_ok"], True)
        self.assertEqual(t_rx["drop_dl"], 0.3)
        self.assertEqual(t_rx["drop_d2d"], 0.05)

        # Idle relay with empty logs has zero/None telemetry (not invented)
        t_empty = nlogs["1"]["telemetry"]
        self.assertIsNone(t_empty["session_id"])
        self.assertIsNone(t_empty["current_superslot"])
        self.assertEqual(t_empty["d2d_sent"], 0)
        self.assertEqual(t_empty["acks_sent"], 0)
        self.assertIsNone(t_empty["sha_prefix_ok"])

    def test_rbac_csrf_and_demo_mode_parity_and_isolation(self):
        # Source & Receiver blocked from Admin sim/node/log APIs
        c_src, src_tok = self._login("source_95", "SourceSecret123", "/source")
        self.assertEqual(c_src.post("/api/sim/start", headers={"X-CSRFToken": src_tok}).status_code, 403)
        self.assertEqual(c_src.post("/api/sim/stop", headers={"X-CSRFToken": src_tok}).status_code, 403)

        # CSRF enforced for Admin on /api/sim/start and /api/sim/stop
        c_adm, _ = self._login("admin_95", "AdminSecret123", "/admin")
        self.assertEqual(c_adm.post("/api/sim/start").status_code, 400)
        self.assertEqual(c_adm.post("/api/sim/stop").status_code, 400)

        # Demo Admin supports loss settings, sim_pid_alive, and telemetry without touching real ORCH
        before_real = copy.deepcopy(app_module.ORCH.nodes_cfg)
        c_demo = self.flask_app.test_client()
        tok = _extract_token(c_demo, "/")
        self.assertEqual(c_demo.post("/demo/login/admin", data={"csrf_token": tok}).status_code, 302)
        demo_tok = _extract_token(c_demo, "/admin")

        r_upd = c_demo.put(
            "/api/demo/nodes",
            json={
                "driver": "sim",
                "nodes": [
                    {"id": 1, "role": "relay", "label": "Demo R1", "port": 5001, "enabled": True, "drop_dl": 0.2, "drop_d2d": 0.1},
                    {"id": 3, "role": "receiver", "label": "Demo RX", "port": 5003, "enabled": True, "drop_dl": 0.35},
                ],
            },
            headers={"X-CSRFToken": demo_tok},
        )
        self.assertEqual(r_upd.status_code, 200)
        r_nodes = c_demo.get("/api/demo/nodes")
        self.assertEqual(r_nodes.status_code, 200)
        dnodes = {n["id"]: n for n in r_nodes.json["nodes"]}
        self.assertEqual(dnodes[1]["drop_dl"], 0.2)
        self.assertEqual(dnodes[1]["drop_d2d"], 0.1)
        self.assertTrue(dnodes[1]["sim_pid_alive"])

        r_logs = c_demo.get("/api/demo/logs")
        self.assertEqual(r_logs.status_code, 200)
        self.assertIn("telemetry", r_logs.json["node_logs"]["3"])
        self.assertEqual(r_logs.json["node_logs"]["3"]["telemetry"]["drop_dl"], 0.35)

        # Real ORCH state untouched by Demo session
        self.assertEqual(app_module.ORCH.nodes_cfg, before_real)
        self.assertEqual(app_module.ORCH.sim_agents, {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
