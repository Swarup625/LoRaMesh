"""Stage 9.2 tests: Dynamic N-node management, validation, sim lifecycle, ESI/sender limits, and parallel pings."""

import copy
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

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


class DynamicNodesTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmpdir.name, "stage9_users.db")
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
        self._reset_orch()

        auth.create_user("admin_s9", "AdminSecret123", "admin", self.db)
        auth.create_user("source_s9", "SourceSecret123", "source", self.db)
        auth.create_user("receiver_s9", "ReceiverSecret123", "receiver", self.db)

        self.save_patcher = patch("app.save_nodes_config")
        self.mock_save_nodes = self.save_patcher.start()

    def tearDown(self):
        self.save_patcher.stop()
        self._reset_orch()
        app_module.ORCH.nodes_cfg = self.old_nodes_cfg
        app_module.UPLOADS_DIR = self.old_uploads
        app_module.RUNTIME_CONFIG_PATH = self.old_runtime_cfg
        self.flask_app.config["AUTH_DB_PATH"] = self.old_db
        self.tmpdir.cleanup()

    def _reset_orch(self):
        app_module.ORCH.stop_sim_agents()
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

    def _login(self, username, password, portal):
        c = self.flask_app.test_client()
        tok = _extract_token(c, "/login")
        r = c.post("/login", data={"username": username, "password": password, "csrf_token": tok})
        self.assertEqual(r.status_code, 302)
        return c, _extract_token(c, portal)

    def test_dynamic_add_remove_variable_node_counts(self):
        c, tok = self._login("admin_s9", "AdminSecret123", "/admin")
        headers = {"X-CSRFToken": tok}

        # Grow to 5 relays + 2 receivers (7 nodes)
        seven_nodes = [
            {"id": i, "role": "relay", "label": f"Relay {i}", "host": "127.0.0.1", "port": 5100 + i, "enabled": True}
            for i in range(5)
        ] + [
            {"id": 10, "role": "receiver", "label": "RX Alpha", "host": "127.0.0.1", "port": 5200, "enabled": True},
            {"id": 11, "role": "receiver", "label": "RX Beta", "host": "127.0.0.1", "port": 5201, "enabled": False},
        ]
        r = c.put("/api/nodes", json={"driver": "sim", "nodes": seven_nodes}, headers=headers)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.json["nodes"]), 7)
        self.assertEqual(len(app_module.ORCH.nodes_cfg["nodes"]), 7)

        # Shrink to 1 relay + 1 receiver (2 nodes)
        two_nodes = [
            {"id": 0, "role": "relay", "label": "Relay 0", "host": "127.0.0.1", "port": 5100, "enabled": True},
            {"id": 10, "role": "receiver", "label": "RX Alpha", "host": "127.0.0.1", "port": 5200, "enabled": True},
        ]
        r2 = c.post("/api/nodes", json={"driver": "sim", "nodes": two_nodes}, headers=headers)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(len(r2.json["nodes"]), 2)

    def test_nodes_validation_rejects_invalid_configurations(self):
        c, tok = self._login("admin_s9", "AdminSecret123", "/admin")
        headers = {"X-CSRFToken": tok}

        invalid_cases = [
            # Empty list
            {"driver": "sim", "nodes": []},
            # Duplicate IDs
            {
                "driver": "sim",
                "nodes": [
                    {"id": 1, "role": "relay", "host": "127.0.0.1", "port": 5001, "enabled": True},
                    {"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5002, "enabled": True},
                ],
            },
            # Invalid role
            {
                "driver": "sim",
                "nodes": [
                    {"id": 1, "role": "gateway", "host": "127.0.0.1", "port": 5001, "enabled": True},
                    {"id": 2, "role": "receiver", "host": "127.0.0.1", "port": 5002, "enabled": True},
                ],
            },
            # Port below 1024
            {
                "driver": "sim",
                "nodes": [
                    {"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 80, "enabled": True},
                ],
            },
            # Port above 65535
            {
                "driver": "sim",
                "nodes": [
                    {"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 70000, "enabled": True},
                ],
            },
            # Duplicate host:port
            {
                "driver": "sim",
                "nodes": [
                    {"id": 1, "role": "relay", "host": "10.0.0.5", "port": 5001, "enabled": True},
                    {"id": 2, "role": "receiver", "host": "10.0.0.5", "port": 5001, "enabled": True},
                ],
            },
            # No enabled receiver
            {
                "driver": "sim",
                "nodes": [
                    {"id": 1, "role": "relay", "host": "127.0.0.1", "port": 5001, "enabled": True},
                    {"id": 2, "role": "receiver", "host": "127.0.0.1", "port": 5002, "enabled": False},
                ],
            },
            # Exceeds 256 enabled EDs
            {
                "driver": "sim",
                "nodes": [
                    {"id": i, "role": "relay", "host": "127.0.0.1", "port": 10000 + i, "enabled": True}
                    for i in range(256)
                ] + [
                    {"id": 999, "role": "receiver", "host": "127.0.0.1", "port": 20000, "enabled": True},
                ],
            },
        ]
        for body in invalid_cases:
            r = c.put("/api/nodes", json=body, headers=headers)
            self.assertEqual(r.status_code, 400, f"Expected 400 for {body}")

    def test_update_nodes_rejected_409_during_active_broadcast(self):
        c, tok = self._login("admin_s9", "AdminSecret123", "/admin")
        app_module.ORCH.tx_process = _FakeProc(running=True)
        r = c.put(
            "/api/nodes",
            json={
                "driver": "sim",
                "nodes": [
                    {"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5003, "enabled": True},
                ],
            },
            headers={"X-CSRFToken": tok},
        )
        self.assertEqual(r.status_code, 409)

    @patch("app.time.sleep")
    @patch("app.subprocess.Popen")
    def test_sim_agents_start_only_enabled_nodes_and_clean_stale_processes(self, mock_popen, _mock_sleep):
        spawned = []

        def _make_proc(*args, **kwargs):
            p = _FakeProc(running=True)
            spawned.append((args[0], p))
            return p

        mock_popen.side_effect = _make_proc

        app_module.ORCH.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "R0", "host": "127.0.0.1", "port": 5011, "enabled": True},
                {"id": 1, "role": "relay", "label": "R1-off", "host": "127.0.0.1", "port": 5012, "enabled": False},
                {"id": 2, "role": "relay", "label": "R2", "host": "127.0.0.1", "port": 5013, "enabled": True},
                {"id": 3, "role": "receiver", "label": "RX", "host": "127.0.0.1", "port": 5014, "enabled": True},
            ],
        }
        c, tok = self._login("admin_s9", "AdminSecret123", "/admin")
        headers = {"X-CSRFToken": tok}

        r = c.post("/api/sim/start", headers=headers)
        self.assertEqual(r.status_code, 200)
        # Only 3 enabled nodes should be spawned (disabled R1 skipped)
        self.assertEqual(len(spawned), 3)
        self.assertEqual(sorted(app_module.ORCH.sim_agents.keys()), [0, 2, 3])
        first_batch = [p for _, p in spawned]

        # Updating nodes while sim agents are running stops stale agents cleanly
        r_upd = c.put(
            "/api/nodes",
            json={
                "driver": "sim",
                "nodes": [
                    {"id": 0, "role": "relay", "label": "R0", "host": "127.0.0.1", "port": 5011, "enabled": True},
                    {"id": 3, "role": "receiver", "label": "RX", "host": "127.0.0.1", "port": 5014, "enabled": True},
                ],
            },
            headers=headers,
        )
        self.assertEqual(r_upd.status_code, 200)
        self.assertTrue(all(p.terminated for p in first_batch))
        self.assertFalse(app_module.ORCH.sim_agents_running())

        # Port conflict in sim start returns 409 and spawns nothing
        app_module.ORCH.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "host": "10.0.0.1", "port": 5050, "enabled": True},
                {"id": 1, "role": "receiver", "host": "10.0.0.2", "port": 5050, "enabled": True},
            ],
        }
        r_conf = c.post("/api/sim/start", headers=headers)
        self.assertEqual(r_conf.status_code, 409)

    @patch("app.subprocess.Popen")
    @patch("app.requests.post")
    def test_n_ed_calculation_sequential_ed_index_and_identical_config_sync(self, mock_post, mock_popen):
        # 4 enabled relays + 1 disabled relay + 1 enabled receiver => N_ED = 5
        app_module.ORCH.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "label": "R0", "host": "127.0.0.1", "port": 5100, "enabled": True},
                {"id": 1, "role": "relay", "label": "R1", "host": "127.0.0.1", "port": 5101, "enabled": True},
                {"id": 2, "role": "relay", "label": "R2-off", "host": "127.0.0.1", "port": 5102, "enabled": False},
                {"id": 3, "role": "relay", "label": "R3", "host": "127.0.0.1", "port": 5103, "enabled": True},
                {"id": 4, "role": "relay", "label": "R4", "host": "127.0.0.1", "port": 5104, "enabled": True},
                {"id": 5, "role": "receiver", "label": "RX", "host": "127.0.0.1", "port": 5105, "enabled": True},
            ],
        }
        cfg = build_runtime_config({"duty_cycle": 5.0, "freq_band": "IN865", "driver": "sim"})
        with open(self.runtime_cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)

        mock_post.return_value = _FakeResponse(200, {"status": "configured"})
        mock_popen.return_value = _FakeProc(running=True)

        c, tok = self._login("source_s9", "SourceSecret123", "/source")
        r = c.post(
            "/api/source/broadcast",
            data={"file": (io.BytesIO(b"N" * 256), "multi_relay.bin"), "receiver_id": "5"},
            headers={"X-CSRFToken": tok},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 202)
        self.assertEqual(mock_post.call_count, 5)

        ed_indices = [call.kwargs["json"]["ed_index"] for call in mock_post.call_args_list]
        configs = [call.kwargs["json"]["config"] for call in mock_post.call_args_list]
        self.assertEqual(ed_indices, [0, 1, 2, 3, 4])
        for pushed_cfg in configs:
            self.assertEqual(pushed_cfg, configs[0])
            self.assertEqual(pushed_cfg["protocol"]["N_ED"], 5)

    def test_launch_broadcast_enforces_8bit_sender_and_16bit_esi_limits(self):
        with self.flask_app.test_request_context():
            # 1. Exceed 8-bit sender limit (257 participants)
            too_many = [
                {"id": i, "role": "relay", "host": "127.0.0.1", "port": 10000 + i, "enabled": True}
                for i in range(256)
            ] + [{"id": 999, "role": "receiver", "host": "127.0.0.1", "port": 20000, "enabled": True}]
            cfg = build_runtime_config({"duty_cycle": 5.0, "driver": "sim"})

            class _MemUpload:
                filename = "test.bin"

                def save(self, path):
                    with open(path, "wb") as fh:
                        fh.write(b"X" * 64)

            resp, code = app_module._launch_broadcast(_MemUpload(), cfg, too_many, too_many[-1])
            self.assertEqual(code, 400)
            self.assertIn("256", resp.json["error"])

            # 2. Exceed 16-bit ESI limit (M=65500, N_D2D_max=25, N_ED=3 -> max_esi=65574 > 65535)
            three_nodes = too_many[:2] + [too_many[-1]]
            cfg_esi = build_runtime_config({"duty_cycle": 5.0, "driver": "sim"})
            cfg_esi["protocol"]["M"] = 65500
            cfg_esi["protocol"]["N_D2D_max"] = 25
            resp2, code2 = app_module._launch_broadcast(_MemUpload(), cfg_esi, three_nodes, three_nodes[-1])
            self.assertEqual(code2, 400)
            self.assertIn("65535", resp2.json["error"])

    @patch("app.requests.get")
    def test_parallel_health_checks_preserve_order_and_execute_concurrently(self, mock_get):
        nodes = [
            {"id": i, "role": "relay", "label": f"Relay {i}", "host": "127.0.0.1", "port": 5300 + i, "enabled": True}
            for i in range(4)
        ] + [
            {"id": 10, "role": "receiver", "label": "RX-A", "host": "127.0.0.1", "port": 5310, "enabled": True},
            {"id": 11, "role": "receiver", "label": "RX-B", "host": "127.0.0.1", "port": 5311, "enabled": True},
        ]
        app_module.ORCH.nodes_cfg = {"driver": "sim", "nodes": nodes}

        active_lock = threading.Lock()
        active_now = 0
        max_concurrent = 0

        def _slow_ping(url, params=None, timeout=1.5):
            nonlocal active_now, max_concurrent
            with active_lock:
                active_now += 1
                max_concurrent = max(max_concurrent, active_now)
            time.sleep(0.06)
            with active_lock:
                active_now -= 1
            return _FakeResponse(200, {"online": True, "lora_ready": True, "busy": False})

        mock_get.side_effect = _slow_ping

        c_adm, _ = self._login("admin_s9", "AdminSecret123", "/admin")
        r_adm = c_adm.get("/api/nodes")
        self.assertEqual(r_adm.status_code, 200)
        self.assertEqual([n["id"] for n in r_adm.json["nodes"]], [0, 1, 2, 3, 10, 11])
        self.assertGreater(max_concurrent, 1)  # Proves concurrent ThreadPoolExecutor execution

        # Source /api/source/receivers also runs in parallel and hides host/port
        max_concurrent = 0
        c_src, _ = self._login("source_s9", "SourceSecret123", "/source")
        r_src = c_src.get("/api/source/receivers")
        self.assertEqual(r_src.status_code, 200)
        self.assertEqual([n["id"] for n in r_src.json["receivers"]], [10, 11])
        self.assertGreater(max_concurrent, 1)
        for rx in r_src.json["receivers"]:
            self.assertNotIn("host", rx)
            self.assertNotIn("port", rx)

    def test_validate_nodes_rejects_non_integer_ids_ports_and_non_boolean_enabled(self):
        c, tok = self._login("admin_s9", "AdminSecret123", "/admin")
        headers = {"X-CSRFToken": tok}

        strict_invalid_cases = [
            # Fractional id (float)
            {"driver": "sim", "nodes": [{"id": 1.5, "role": "receiver", "host": "127.0.0.1", "port": 5001, "enabled": True}]},
            {"driver": "sim", "nodes": [{"id": 1.0, "role": "receiver", "host": "127.0.0.1", "port": 5001, "enabled": True}]},
            # String / bool id
            {"driver": "sim", "nodes": [{"id": "1", "role": "receiver", "host": "127.0.0.1", "port": 5001, "enabled": True}]},
            {"driver": "sim", "nodes": [{"id": True, "role": "receiver", "host": "127.0.0.1", "port": 5001, "enabled": True}]},
            # Fractional port (float)
            {"driver": "sim", "nodes": [{"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5001.5, "enabled": True}]},
            {"driver": "sim", "nodes": [{"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5001.0, "enabled": True}]},
            # String / bool port
            {"driver": "sim", "nodes": [{"id": 1, "role": "receiver", "host": "127.0.0.1", "port": "5001", "enabled": True}]},
            {"driver": "sim", "nodes": [{"id": 1, "role": "receiver", "host": "127.0.0.1", "port": False, "enabled": True}]},
            # Non-boolean enabled values (including "false" which must NOT become True)
            {"driver": "sim", "nodes": [{"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5001, "enabled": "false"}]},
            {"driver": "sim", "nodes": [{"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5001, "enabled": "true"}]},
            {"driver": "sim", "nodes": [{"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5001, "enabled": 1}]},
            {"driver": "sim", "nodes": [{"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5001, "enabled": None}]},
        ]
        for body in strict_invalid_cases:
            r = c.put("/api/nodes", json=body, headers=headers)
            self.assertEqual(r.status_code, 400, f"Expected 400 for {body}")

        # Omitting enabled still defaults to True
        r_default = c.put(
            "/api/nodes",
            json={"driver": "sim", "nodes": [{"id": 1, "role": "receiver", "host": "127.0.0.1", "port": 5001}]},
            headers=headers,
        )
        self.assertEqual(r_default.status_code, 200)
        self.assertIs(r_default.json["nodes"][0]["enabled"], True)

    @patch("app.subprocess.Popen")
    def test_start_sim_agents_rolls_back_and_kills_stubborn_processes_on_failure(self, mock_popen):
        class _StubbornProc(_FakeProc):
            def __init__(self, timeout_on_wait=False):
                super().__init__(running=True)
                self.timeout_on_wait = timeout_on_wait
                self.killed = False
                self.wait_calls = 0

            def terminate(self):
                self.terminated = True
                if not self.timeout_on_wait:
                    self._running = False
                    self._done.set()

            def wait(self, timeout=None):
                self.wait_calls += 1
                if self.timeout_on_wait and not self.killed:
                    raise subprocess.TimeoutExpired(cmd="sim", timeout=timeout)
                self._running = False
                self._done.set()
                return 0

            def kill(self):
                self.killed = True
                self._running = False
                self._done.set()

        p0 = _StubbornProc(timeout_on_wait=False)
        p1 = _StubbornProc(timeout_on_wait=True)

        def _spawn_side_effect(*args, **kwargs):
            if mock_popen.call_count == 1:
                return p0
            if mock_popen.call_count == 2:
                return p1
            raise OSError("simulated spawn failure")

        mock_popen.side_effect = _spawn_side_effect

        app_module.ORCH.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "host": "127.0.0.1", "port": 5400, "enabled": True},
                {"id": 1, "role": "relay", "host": "127.0.0.1", "port": 5401, "enabled": True},
                {"id": 2, "role": "receiver", "host": "127.0.0.1", "port": 5402, "enabled": True},
            ],
        }

        with self.assertRaises(OSError):
            app_module.ORCH.start_sim_agents()

        # Both previously started processes were terminated, waited on, and are no longer alive
        self.assertTrue(p0.terminated)
        self.assertGreaterEqual(p0.wait_calls, 1)
        self.assertFalse(p0.killed)
        self.assertIsNotNone(p0.poll())

        # Stubborn process that timed out on wait() was forcefully killed and is no longer alive
        self.assertTrue(p1.terminated)
        self.assertGreaterEqual(p1.wait_calls, 1)
        self.assertTrue(p1.killed)
        self.assertIsNotNone(p1.poll())

        # No partially started agents remain in ORCH.sim_agents
        self.assertEqual(app_module.ORCH.sim_agents, {})
        self.assertFalse(app_module.ORCH.sim_agents_running())


if __name__ == "__main__":
    unittest.main(verbosity=2)
