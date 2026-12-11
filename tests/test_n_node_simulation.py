"""Stage 9.4 tests: N-Node Laptop Simulation (SimRadio identities, relay-to-relay, per-node loss, E2E & recovery)."""

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

import app as app_module  # noqa: E402
from lora_config import build_runtime_config  # noqa: E402
import node_agent  # noqa: E402


def _load_sim_radio_modules():
    """Import d2d.radio, d2d.frames, d2d.schedule from relay_pi.py without running main."""
    import relay_pi  # noqa: F401
    from d2d import frames, radio, schedule
    return radio, frames, schedule


def _fast_sim_cfg(n_ed, sim_port, loss=None):
    cfg = build_runtime_config(
        {
            "freq_band": "IN865",
            "tx_power": 22,
            "air_rate": 9.6,
            "duty_cycle": 20.0,
            "chunk_size": 50,
            "mode": "d2d",
            "sf_d2d": 7,
            "driver": "sim",
        }
    )
    cfg["protocol"]["N_ED"] = n_ed
    cfg["radio"]["switch_time_ms"] = 10.0
    cfg["radio"]["rx_latency_ms"] = 2.0
    cfg["sim"]["port"] = sim_port
    if loss is not None:
        cfg["sim"]["loss"] = dict(loss)
    return cfg


class _FakeProc:
    def __init__(self):
        self.terminated = False
        self._running = True
        self.stdout = iter([])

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


class NNodeLaptopSimulationTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.old_nodes_cfg = copy.deepcopy(app_module.ORCH.nodes_cfg)

    def tearDown(self):
        app_module.ORCH.stop_sim_agents()
        app_module.ORCH.nodes_cfg = self.old_nodes_cfg
        self.tmpdir.cleanup()

    def test_sim_radio_unique_identity_relay_to_relay_and_no_self_echo(self):
        radio_mod, frames_mod, sched_mod = _load_sim_radio_modules()
        cfg = _fast_sim_cfg(n_ed=4, sim_port=47591)
        air = sched_mod.Airtime(cfg, BASE_DIR)

        names = ["source_0", "relay_0", "relay_1", "relay_2", "receiver_3"]
        radios = {name: radio_mod.SimRadio(cfg, air, name, seed=42) for name in names}
        try:
            for r in radios.values():
                r.set_rate("4.8k")
            time.sleep(0.05)

            def _drain_all():
                return {k: r.drain() for k, r in radios.items()}

            # 1. Source transmits -> all relays & receiver hear it; source does not hear itself
            dl_frame = frames_mod.dl(1, 0, 0, 0, b"A" * 50)
            radios["source_0"].send(dl_frame)
            time.sleep(0.15)
            got = _drain_all()
            self.assertEqual(len(got["source_0"]), 0, "Source must not receive its own packet")
            for peer in ("relay_0", "relay_1", "relay_2", "receiver_3"):
                self.assertEqual(len(got[peer]), 1, f"{peer} should hear source_0")
                self.assertEqual(got[peer][0][1], dl_frame)

            # 2. Relay 0 transmits D2D -> other relays, receiver, and source hear it; relay_0 does not
            d2d_frame = frames_mod.d2d(1, 0, 10, 0, 0, b"B" * 50)
            radios["relay_0"].send(d2d_frame)
            time.sleep(0.15)
            got = _drain_all()
            self.assertEqual(len(got["relay_0"]), 0, "relay_0 must not receive its own packet")
            for peer in ("source_0", "relay_1", "relay_2", "receiver_3"):
                self.assertEqual(len(got[peer]), 1, f"{peer} should hear relay_0")
                self.assertEqual(got[peer][0][1], d2d_frame)

            # 3. Receiver transmits ACK -> all relays and source hear it; receiver does not
            ack_frame = frames_mod.ack(1, 0, 3, 0)
            radios["receiver_3"].send(ack_frame)
            time.sleep(0.15)
            got = _drain_all()
            self.assertEqual(len(got["receiver_3"]), 0, "receiver_3 must not receive its own packet")
            for peer in ("source_0", "relay_0", "relay_1", "relay_2"):
                self.assertEqual(len(got[peer]), 1, f"{peer} should hear receiver_3")
                self.assertEqual(got[peer][0][1], ack_frame)
        finally:
            for r in radios.values():
                r.close()
                self.assertEqual(r.sock.fileno(), -1, f"UDP rx socket leaked for {r.name}")
                self.assertEqual(r.tx_sock.fileno(), -1, f"UDP tx socket leaked for {r.name}")

    def test_sim_radio_per_node_and_legacy_packet_loss(self):
        radio_mod, frames_mod, sched_mod = _load_sim_radio_modules()
        loss_cfg = {
            "source>relay": 0.0,
            "source>receiver": 0.4,
            "relay>relay": 0.2,
            "source>relay_1": 1.0,      # per-node role-to-node override
            "relay_0>relay_1": 1.0,     # per-node exact link override
            "receiver_3": 1.0,          # per-node inbound loss
        }
        cfg = _fast_sim_cfg(n_ed=4, sim_port=47592, loss=loss_cfg)
        air = sched_mod.Airtime(cfg, BASE_DIR)

        r_src = radio_mod.SimRadio(cfg, air, "source_0", seed=7)
        r_rel0 = radio_mod.SimRadio(cfg, air, "relay_0", seed=7)
        r_rel1 = radio_mod.SimRadio(cfg, air, "relay_1", seed=7)
        r_rel2 = radio_mod.SimRadio(cfg, air, "relay_2", seed=7)
        r_rx3 = radio_mod.SimRadio(cfg, air, "receiver_3", seed=7)
        r_rx4 = radio_mod.SimRadio(cfg, air, "receiver_4", seed=7)
        try:
            # Verify loss lookup precedence and legacy fallback
            self.assertEqual(r_rel1._loss_rate("source_0"), 1.0)
            self.assertEqual(r_rel0._loss_rate("source_0"), 0.0)
            self.assertEqual(r_rel1._loss_rate("relay_0"), 1.0)
            self.assertEqual(r_rel2._loss_rate("relay_0"), 0.2)   # legacy relay>relay
            self.assertEqual(r_rx3._loss_rate("source_0"), 1.0)   # per-node inbound
            self.assertEqual(r_rx4._loss_rate("source_0"), 0.4)   # legacy source>receiver

            for r in (r_src, r_rel0, r_rel1, r_rel2, r_rx3):
                r.set_rate("4.8k")
            time.sleep(0.05)

            # Source sends DL frame: relay_0 receives it, relay_1 and receiver_3 drop it (loss=1.0)
            dl_frame = frames_mod.dl(2, 0, 0, 0, b"C" * 50)
            r_src.send(dl_frame)
            time.sleep(0.15)
            self.assertEqual(len(r_rel0.drain()), 1)
            self.assertEqual(len(r_rel1.drain()), 0)
            self.assertEqual(len(r_rx3.drain()), 0)
        finally:
            for r in (r_src, r_rel0, r_rel1, r_rel2, r_rx3, r_rx4):
                r.close()
                self.assertEqual(r.sock.fileno(), -1)
                self.assertEqual(r.tx_sock.fileno(), -1)

    def _run_sim_session(self, payload_bytes, sim_port, session_id, disconnect_relay1=False):
        """Launch source_pi + 2 relay_pi + 1 receiver_pi over local SimRadio."""
        cfg = _fast_sim_cfg(n_ed=3, sim_port=sim_port)
        cfg_path = os.path.join(self.tmpdir.name, f"sim_cfg_{session_id}.json")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)

        payload_path = os.path.join(self.tmpdir.name, f"payload_{session_id}.bin")
        with open(payload_path, "wb") as fh:
            fh.write(payload_bytes)

        dirs = {}
        for key in ("source", "relay_0", "relay_1", "receiver_2"):
            d_out = os.path.join(self.tmpdir.name, f"s{session_id}_{key}_out")
            d_log = os.path.join(self.tmpdir.name, f"s{session_id}_{key}_logs")
            os.makedirs(d_out, exist_ok=True)
            os.makedirs(d_log, exist_ok=True)
            dirs[key] = (d_out, d_log)

        def _spawn(script, args):
            return subprocess.Popen(
                [sys.executable, "-u", os.path.join(BASE_DIR, script), *args],
                cwd=BASE_DIR,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )

        p_rel0 = _spawn(
            "relay_pi.py",
            [
                "--config", cfg_path, "--index", "0", "--sim-id", "relay_0",
                "--out", dirs["relay_0"][0], "--logs", dirs["relay_0"][1], "--seed", "11",
            ],
        )
        p_rel1 = _spawn(
            "relay_pi.py",
            [
                "--config", cfg_path, "--index", "1", "--sim-id", "relay_1",
                "--out", dirs["relay_1"][0], "--logs", dirs["relay_1"][1], "--seed", "12",
            ],
        )
        p_rx = _spawn(
            "receiver_pi.py",
            [
                "--config", cfg_path, "--index", "2", "--sim-id", "receiver_2",
                "--out", dirs["receiver_2"][0], "--logs", dirs["receiver_2"][1],
                "--drop-dl", "0.3", "--seed", "13",
            ],
        )

        # Wait briefly for listeners to bind UDP multicast and enter wait_setup()
        time.sleep(0.8)

        if disconnect_relay1:
            p_rel1.terminate()
            p_rel1.wait(timeout=5)

        p_src = _spawn(
            "source_pi.py",
            [
                "--config", cfg_path, "--file", payload_path, "--session", str(session_id),
                "--logs", dirs["source"][1], "--start-delay", "0.6", "--sim-id", "source_0",
            ],
        )

        procs = {"source": p_src, "relay_0": p_rel0, "relay_1": p_rel1, "receiver_2": p_rx}
        outputs = {}
        rcs = {}
        try:
            for name in ("receiver_2", "relay_0", "relay_1", "source"):
                p = procs[name]
                if name == "relay_1" and disconnect_relay1:
                    outputs[name] = p.stdout.read() if p.stdout else ""
                    rcs[name] = p.returncode
                    continue
                if name == "source" and disconnect_relay1:
                    # Source waits for all N_ED ACKs; once surviving relay_0 + receiver_2 finish, stop source
                    p.terminate()
                    out, _ = p.communicate(timeout=5)
                    outputs[name] = out
                    rcs[name] = p.returncode
                    continue
                out, _ = p.communicate(timeout=45)
                outputs[name] = out
                rcs[name] = p.returncode
        finally:
            for p in procs.values():
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        p.kill()
                if p.stdout:
                    try:
                        p.stdout.close()
                    except Exception:
                        pass

        rx_out_file = os.path.join(dirs["receiver_2"][0], f"update_session{session_id}_receiver.bin")
        return rcs, outputs, rx_out_file

    def test_end_to_end_source_multiple_relays_receiver_reassembly_and_sha256(self):
        payload = bytes((i * 37 + 11) % 256 for i in range(250))
        rcs, outputs, rx_file = self._run_sim_session(payload, sim_port=47593, session_id=17)

        self.assertEqual(rcs["receiver_2"], 0, f"Receiver failed:\n{outputs['receiver_2']}")
        self.assertEqual(rcs["relay_0"], 0, f"Relay 0 failed:\n{outputs['relay_0']}")
        self.assertEqual(rcs["relay_1"], 0, f"Relay 1 failed:\n{outputs['relay_1']}")
        self.assertEqual(rcs["source"], 0, f"Source failed:\n{outputs['source']}")

        self.assertTrue(os.path.exists(rx_file), "Reassembled receiver file missing")
        with open(rx_file, "rb") as fh:
            recovered = fh.read()
        self.assertEqual(recovered, payload)
        # Receiver protocol performs an 8-byte SHA-256 prefix check; test also verifies full 32-byte digest
        self.assertIn("SHA-256", outputs["receiver_2"])
        self.assertIn("OK", outputs["receiver_2"])
        self.assertEqual(hashlib.sha256(recovered).digest()[:8], hashlib.sha256(payload).digest()[:8])
        self.assertEqual(hashlib.sha256(recovered).hexdigest(), hashlib.sha256(payload).hexdigest())

    def test_node_disconnection_and_recovery_across_sessions(self):
        # Session 1: relay_1 disconnects before transmission; relay_0 + receiver_2 still succeed
        payload1 = bytes((i * 19 + 3) % 256 for i in range(200))
        rcs1, outputs1, rx_file1 = self._run_sim_session(
            payload1, sim_port=47594, session_id=21, disconnect_relay1=True
        )
        self.assertEqual(rcs1["receiver_2"], 0, f"Receiver failed during relay_1 disconnect:\n{outputs1['receiver_2']}")
        self.assertEqual(rcs1["relay_0"], 0, f"Relay 0 failed:\n{outputs1['relay_0']}")
        self.assertTrue(os.path.exists(rx_file1))
        with open(rx_file1, "rb") as fh:
            self.assertEqual(fh.read(), payload1)

        # Session 2: relay_1 recovers and rejoins; all 4 nodes complete cleanly
        payload2 = bytes((i * 53 + 7) % 256 for i in range(200))
        rcs2, outputs2, rx_file2 = self._run_sim_session(
            payload2, sim_port=47594, session_id=22, disconnect_relay1=False
        )
        self.assertEqual(rcs2["receiver_2"], 0, f"Receiver failed after recovery:\n{outputs2['receiver_2']}")
        self.assertEqual(rcs2["relay_0"], 0, f"Relay 0 failed after recovery:\n{outputs2['relay_0']}")
        self.assertEqual(rcs2["relay_1"], 0, f"Recovered relay_1 failed:\n{outputs2['relay_1']}")
        self.assertEqual(rcs2["source"], 0, f"Source failed after recovery:\n{outputs2['source']}")
        self.assertTrue(os.path.exists(rx_file2))
        with open(rx_file2, "rb") as fh:
            self.assertEqual(fh.read(), payload2)

    @patch("app.subprocess.Popen")
    def test_multiple_node_agents_use_separate_ports_data_dirs_and_sim_ids(self, mock_popen):
        spawned_cmds = []

        def _fake_popen(cmd, **kwargs):
            spawned_cmds.append(cmd)
            return _FakeProc()

        mock_popen.side_effect = _fake_popen

        app_module.ORCH.nodes_cfg = {
            "driver": "sim",
            "nodes": [
                {"id": 0, "role": "relay", "host": "127.0.0.1", "port": 5601, "enabled": True},
                {"id": 1, "role": "relay", "host": "127.0.0.1", "port": 5602, "enabled": True},
                {"id": 2, "role": "relay", "host": "127.0.0.1", "port": 5603, "enabled": True},
                {"id": 3, "role": "receiver", "host": "127.0.0.1", "port": 5604, "enabled": True},
            ],
        }

        app_module.ORCH.start_sim_agents()
        self.assertEqual(len(spawned_cmds), 4)

        ports = []
        work_dirs = []
        ids = []
        for cmd in spawned_cmds:
            ports.append(cmd[cmd.index("--port") + 1])
            work_dirs.append(cmd[cmd.index("--work-dir") + 1])
            ids.append(cmd[cmd.index("--id") + 1])

        self.assertEqual(len(set(ports)), 4)
        self.assertEqual(len(set(work_dirs)), 4)
        self.assertEqual(len(set(ids)), 4)

        # Also verify node_agent passes unique --sim-id <role>_<node_id> to protocol script
        agent_cmds = []
        with patch("node_agent.subprocess.Popen", side_effect=lambda cmd, **kw: (agent_cmds.append(cmd) or _FakeProc())):
            st_r0 = node_agent.NodeAgentState(
                "relay", 0, os.path.join(BASE_DIR, "relay_pi.py"), os.path.join(self.tmpdir.name, "a_r0")
            )
            st_r1 = node_agent.NodeAgentState(
                "relay", 1, os.path.join(BASE_DIR, "relay_pi.py"), os.path.join(self.tmpdir.name, "a_r1")
            )
            st_rx = node_agent.NodeAgentState(
                "receiver", 3, os.path.join(BASE_DIR, "receiver_pi.py"), os.path.join(self.tmpdir.name, "a_rx")
            )
            st_r0.start_listener(ed_index=0)
            st_r1.start_listener(ed_index=1)
            st_rx.start_listener(ed_index=2)
            for st in (st_r0, st_r1, st_rx):
                st.stop_process()

        sim_ids = [cmd[cmd.index("--sim-id") + 1] for cmd in agent_cmds]
        self.assertEqual(sim_ids, ["relay_0", "relay_1", "receiver_3"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
