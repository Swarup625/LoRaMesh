#!/usr/bin/env python3
"""TX Gateway Flask Bridge & Orchestrator (Port 5000).

Serves the LoRa D2D web dashboard, coordinates Relay and Receiver Flask agents
(port 5001+), pushes synchronized runtime_config.json settings so Schedule.digest()
matches on all Pis, runs source_pi.py asynchronously, streams live logs, and
proxies the reassembled file from the Receiver Pi.
"""

import argparse
import atexit
import collections
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
import random
import re
import subprocess
import sys
import threading
import time

import requests
from flask import Flask, Response, jsonify, render_template, request, stream_with_context
from werkzeug.utils import secure_filename

from lora_config import (
    BASE_DIR,
    build_runtime_config,
    load_nodes_config,
    preview_schedule,
    save_nodes_config,
)
from node_agent import probe_e22_hardware

app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))

UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
RUNTIME_CONFIG_PATH = os.path.join(BASE_DIR, "runtime_config.json")
SOURCE_SCRIPT = os.path.join(BASE_DIR, "source_pi.py")
AGENT_SCRIPT = os.path.join(BASE_DIR, "node_agent.py")

os.makedirs(UPLOADS_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)

_RE_K = re.compile(r"K per batch = \[([0-9,\s]+)\]")
_RE_DL = re.compile(r"DL n=(\d+).*?acks=(\d+)/(\d+)")
_RE_SETUP = re.compile(r"SETUP (\d+)/(\d+) sent")
_RE_ACKED = re.compile(r"ED (\d+) marked updated")


class BroadcastOrchestrator:
    def __init__(self):
        self.lock = threading.Lock()
        self.nodes_cfg = load_nodes_config()
        self.tx_process = None
        self.status = "idle"  # idle | running | complete | error
        self.phase = "IDLE"
        self.progress = 0
        self.logs = collections.deque(maxlen=400)
        self.filename = None
        self.session_id = None
        self.total_chunks = 0
        self.acks = 0
        self.total_acks = 0
        self.active_participants = []  # nodes synced for current/latest broadcast
        self.rx_node = None
        self.sim_agents = {}  # node_id -> Popen

    def is_running(self):
        return self.tx_process is not None and self.tx_process.poll() is None

    def reload_nodes_cfg(self):
        with self.lock:
            self.nodes_cfg = load_nodes_config()
            return self.nodes_cfg

    def update_nodes_cfg(self, new_cfg):
        with self.lock:
            self.nodes_cfg = new_cfg
            save_nodes_config(new_cfg)
            return self.nodes_cfg

    def _tx_reader(self, proc):
        try:
            for line in iter(proc.stdout.readline, ""):
                clean = line.rstrip("\r\n")
                if not clean:
                    continue
                with self.lock:
                    self.logs.append(clean)
                    if m_k := _RE_K.search(clean):
                        ks = [int(x.strip()) for x in m_k.group(1).split(",") if x.strip()]
                        if ks:
                            self.total_chunks = sum(ks)
                    if m_s := _RE_SETUP.search(clean):
                        self.phase = f"SETUP {m_s.group(1)}/{m_s.group(2)}"
                        self.progress = max(self.progress, 5)
                    elif m_d := _RE_DL.search(clean):
                        n_idx = int(m_d.group(1))
                        self.acks = int(m_d.group(2))
                        self.total_acks = int(m_d.group(3))
                        self.phase = "BROADCASTING"
                        k_est = max(self.total_chunks, 4)
                        dl_pct = min(88, int(10 + 78 * ((n_idx + 1) / (k_est * 1.15))))
                        ack_pct = int(90 * (self.acks / max(self.total_acks, 1)))
                        self.progress = max(self.progress, min(95, max(dl_pct, ack_pct)))
                    elif _RE_ACKED.search(clean):
                        self.acks += 1
                        if self.total_acks:
                            self.progress = max(self.progress, min(95, int(92 * (self.acks / self.total_acks))))
                    elif "all " in clean and "EDs updated" in clean:
                        self.phase = "FINALIZING"
                        self.progress = max(self.progress, 96)

            rc = proc.wait()
            with self.lock:
                if self.tx_process is proc:
                    if rc == 0:
                        self.status = "complete"
                        self.phase = "COMPLETE"
                        self.progress = 100
                    else:
                        self.status = "error"
                        self.phase = "ERROR"
                        self.logs.append(f"[BRIDGE] source_pi.py exited with code {rc}")
        except Exception as exc:
            with self.lock:
                self.logs.append(f"[BRIDGE ERROR] {exc}")
                if self.tx_process is proc:
                    self.status = "error"
                    self.phase = "ERROR"

    def start_tx(self, file_path, filename, session_id, total_chunks, participants, rx_node):
        with self.lock:
            self.logs.clear()
            self.status = "running"
            self.phase = "STARTING"
            self.progress = 2
            self.filename = filename
            self.session_id = session_id
            self.total_chunks = total_chunks
            self.acks = 0
            self.total_acks = len(participants)
            self.active_participants = list(participants)
            self.rx_node = rx_node

            cmd = [
                sys.executable,
                "-u",
                SOURCE_SCRIPT,
                "--file",
                file_path,
                "--config",
                RUNTIME_CONFIG_PATH,
                "--session",
                str(session_id),
                "--start-delay",
                "2.5",
                "--logs",
                LOGS_DIR,
            ]
            proc = subprocess.Popen(
                cmd,
                cwd=BASE_DIR,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            self.tx_process = proc
            t = threading.Thread(target=self._tx_reader, args=(proc,), daemon=True)
            t.start()

    def stop_all_sessions(self):
        with self.lock:
            proc = self.tx_process
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
            self.tx_process = None
            if self.status == "running":
                self.status = "idle"
                self.phase = "STOPPED"
            participants = list(self.active_participants) or list(self.nodes_cfg.get("nodes", []))

        for node in participants:
            try:
                requests.post(f"http://{node['host']}:{node['port']}/stop", timeout=1.5)
            except Exception:
                pass

    def start_sim_agents(self):
        self.stop_sim_agents()
        with self.lock:
            nodes = list(self.nodes_cfg.get("nodes", []))
            for node in nodes:
                nid = int(node["id"])
                role = node["role"]
                port = int(node["port"])
                work_dir = os.path.join(BASE_DIR, "agent_data", f"sim_{role}_{nid}")
                cmd = [
                    sys.executable,
                    "-u",
                    AGENT_SCRIPT,
                    "--role",
                    role,
                    "--id",
                    str(nid),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--work-dir",
                    work_dir,
                ]
                log_file = os.path.join(work_dir, "agent.log")
                os.makedirs(work_dir, exist_ok=True)
                lf = open(log_file, "w", encoding="utf-8")
                proc = subprocess.Popen(cmd, cwd=BASE_DIR, stdout=lf, stderr=subprocess.STDOUT)
                lf.close()
                self.sim_agents[nid] = proc

    def stop_sim_agents(self):
        with self.lock:
            procs = list(self.sim_agents.values())
            self.sim_agents.clear()
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()

    def sim_agents_running(self):
        with self.lock:
            return any(p.poll() is None for p in self.sim_agents.values())


ORCH = BroadcastOrchestrator()
atexit.register(ORCH.stop_sim_agents)


def _node_url(node, path):
    return f"http://{node['host']}:{int(node['port'])}{path}"


def _probe_tx_ready(driver):
    if ORCH.is_running():
        return True, None
    if driver == "sim":
        return True, None
    try:
        ok, err = probe_e22_hardware()
        return ok, err
    except Exception as exc:
        err_msg = "Serial port busy" if "SerialException" in type(exc).__name__ or "serial" in str(exc).lower() else str(exc)
        return False, err_msg


@app.get("/")
def index():
    return render_template("lora_d2d_dashboard.html")


@app.get("/api/nodes")
def api_nodes():
    cfg = ORCH.nodes_cfg
    driver = request.args.get("driver") or cfg.get("driver", "sim")
    tx_ready, tx_err = _probe_tx_ready(driver)

    results = []
    for node in cfg.get("nodes", []):
        entry = {
            "id": node["id"],
            "role": node["role"],
            "label": node.get("label", f"{node['role'].title()} {node['id']}"),
            "host": node["host"],
            "port": int(node["port"]),
            "enabled": bool(node.get("enabled", True)),
            "online": False,
            "lora_ready": False,
            "busy": False,
        }
        try:
            resp = requests.get(_node_url(node, "/ping"), params={"driver": driver}, timeout=1.5)
            if resp.status_code == 200:
                data = resp.json()
                entry["online"] = bool(data.get("online", True))
                entry["lora_ready"] = bool(data.get("lora_ready", False))
                entry["busy"] = bool(data.get("busy", False))
                if data.get("error"):
                    entry["error"] = data["error"]
            else:
                entry["error"] = f"HTTP {resp.status_code}"
        except requests.RequestException:
            entry["error"] = "Unreachable"
        results.append(entry)

    payload = {
        "driver": driver,
        "tx_ready": tx_ready,
        "tx_busy": ORCH.is_running(),
        "sim_agents_running": ORCH.sim_agents_running(),
        "nodes": results,
    }
    if tx_err:
        payload["tx_error"] = tx_err
    return jsonify(payload), 200


@app.route("/api/nodes", methods=["POST", "PUT"])
def api_update_nodes():
    body = request.get_json(silent=True) or {}
    current = ORCH.nodes_cfg
    updated = {
        "driver": body.get("driver", current.get("driver", "sim")),
        "nodes": [],
    }
    incoming_nodes = body.get("nodes")
    if isinstance(incoming_nodes, list) and incoming_nodes:
        for idx, item in enumerate(incoming_nodes):
            role = item.get("role", "relay")
            if role not in ("relay", "receiver"):
                role = "relay"
            updated["nodes"].append({
                "id": int(item.get("id", idx)),
                "role": role,
                "label": str(item.get("label") or f"{role.title()} {idx}"),
                "host": str(item.get("host") or "127.0.0.1").strip(),
                "port": int(item.get("port") or 5001),
                "enabled": bool(item.get("enabled", True)),
            })
    else:
        updated["nodes"] = current.get("nodes", [])

    ORCH.update_nodes_cfg(updated)
    return jsonify({"status": "saved", **updated}), 200


@app.post("/api/sim/start")
def api_sim_start():
    # Switch nodes.json driver to sim and point local agents to 127.0.0.1 if requested
    cfg = ORCH.nodes_cfg
    cfg["driver"] = "sim"
    ORCH.update_nodes_cfg(cfg)
    ORCH.start_sim_agents()
    time.sleep(0.8)
    return jsonify({"status": "started", "sim_agents_running": ORCH.sim_agents_running()}), 200


@app.post("/api/sim/stop")
def api_sim_stop():
    ORCH.stop_sim_agents()
    return jsonify({"status": "stopped", "sim_agents_running": False}), 200


@app.post("/api/preview")
def api_preview():
    body = request.get_json(silent=True) or {}
    cfg = build_runtime_config(body)
    file_bytes = int(body.get("file_bytes", 5120) or 5120)
    return jsonify(preview_schedule(cfg, file_bytes=file_bytes)), 200


@app.post("/api/broadcast")
def api_broadcast():
    if ORCH.is_running():
        return jsonify({"error": "Broadcast already in progress"}), 409

    if "file" not in request.files:
        return jsonify({"error": "Missing payload file"}), 400
    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Empty filename"}), 400

    safe_name = secure_filename(uploaded.filename) or "payload.bin"
    upload_path = os.path.join(UPLOADS_DIR, safe_name)
    uploaded.save(upload_path)
    file_size = os.path.getsize(upload_path)

    form = request.form
    try:
        selected_ids = json.loads(form.get("nodes", "[]"))
        selected_id_set = {int(x) for x in selected_ids}
    except Exception:
        selected_id_set = set()

    driver = form.get("driver") or ORCH.nodes_cfg.get("driver", "sim")
    mode = form.get("mode", "d2d")
    if mode not in ("d2d", "ack"):
        mode = "d2d"

    all_nodes = ORCH.nodes_cfg.get("nodes", [])
    relays = [n for n in all_nodes if n["role"] == "relay" and int(n["id"]) in selected_id_set]
    receivers = [n for n in all_nodes if n["role"] == "receiver"]
    if not receivers:
        return jsonify({"error": "No receiver node configured in nodes.json"}), 400
    rx_node = receivers[0]

    # If no relays selected and mode wasn't forced, allow direct TX-RX cleanly
    participants = relays + [rx_node]
    n_ed = len(participants)
    if len(relays) == 0 and form.get("mode") is None:
        mode = "ack"

    params = {
        "duty_cycle": form.get("duty_cycle", 10),
        "freq_band": form.get("freq_band", "IN865"),
        "tx_power": form.get("tx_power", 22),
        "air_rate": form.get("air_rate", 4.8),
        "chunk_size": form.get("chunk_size", 50),
        "n_ed": n_ed,
        "mode": mode,
        "driver": driver,
        "sf_d2d": form.get("sf_d2d", 10),
        "initial_sf": form.get("initial_sf", 7),
    }
    runtime_cfg = build_runtime_config(params)
    sched_info = preview_schedule(runtime_cfg, file_bytes=file_size)

    if mode == "d2d" and sched_info["d2d_slots_S"] < 1:
        return jsonify({
            "error": (
                f"Duty cycle ({params['duty_cycle']}%) leaves S_D2D = 0 slots at {sched_info['dl_rate']}. "
                "Lower the duty cycle or increase the air rate for D2D cooperation."
            )
        }), 400

    with open(RUNTIME_CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(runtime_cfg, f, indent=2)

    drop_dl = float(form.get("drop_dl", 0.0) or 0.0)
    drop_d2d = float(form.get("drop_d2d", 0.0) or 0.0)

    # Sync configuration and launch listeners on all participating nodes BEFORE source starts
    synced_nodes = []
    for ed_idx, node in enumerate(participants):
        is_rx = node["role"] == "receiver"
        payload = {
            "config": runtime_cfg,
            "ed_index": ed_idx,
            "start_listener": True,
            "original_filename": safe_name,
            "drop_dl": drop_dl if is_rx else 0.0,
            "drop_d2d": drop_d2d if is_rx else 0.0,
        }
        try:
            resp = requests.post(_node_url(node, "/config"), json=payload, timeout=2.5)
            if resp.status_code != 200:
                raise RuntimeError(f"HTTP {resp.status_code}: {resp.text}")
            synced_nodes.append(node)
        except Exception as exc:
            # Roll back already-started listeners so nothing holds /dev/ttyAMA0
            for started in synced_nodes:
                try:
                    requests.post(_node_url(started, "/stop"), timeout=1.0)
                except Exception:
                    pass
            return jsonify({
                "error": f"Failed to sync {node.get('label', node['role'])} ({node['host']}:{node['port']}): {exc}"
            }), 503

    # Brief pause so relay/receiver enter wait_setup() before source transmits SETUP
    time.sleep(0.45)

    session_id = random.randrange(256)
    total_chunks = max(math.ceil(max(file_size, 1) / runtime_cfg["protocol"]["fragment_bytes_b"]), 4)
    ORCH.start_tx(upload_path, safe_name, session_id, total_chunks, participants, rx_node)

    return jsonify({
        "status": "started",
        "filename": safe_name,
        "file_bytes": file_size,
        "total_chunks": total_chunks,
        "session_id": session_id,
        "n_ed": n_ed,
        "mode": mode,
        "driver": driver,
        "schedule": sched_info,
    }), 202


@app.get("/api/logs")
def api_logs():
    with ORCH.lock:
        status = ORCH.status
        phase = ORCH.phase
        progress = ORCH.progress
        logs = list(ORCH.logs)
        filename = ORCH.filename
        session_id = ORCH.session_id
        acks = ORCH.acks
        total_acks = ORCH.total_acks
        participants = list(ORCH.active_participants)
        rx_node = ORCH.rx_node

    node_logs = {}
    rx_file_ready = False

    def _fetch_node_log(node):
        try:
            resp = requests.get(_node_url(node, "/logs"), timeout=0.8)
            if resp.status_code == 200:
                return node, resp.json()
        except requests.RequestException:
            pass
        return node, None

    if participants:
        with ThreadPoolExecutor(max_workers=min(4, len(participants))) as pool:
            for node, data in pool.map(_fetch_node_log, participants):
                if not data:
                    continue
                node_logs[str(node["id"])] = {
                    "label": node.get("label", node["role"]),
                    "role": node["role"],
                    "status": data.get("status"),
                    "ed_index": data.get("ed_index"),
                    "sha_ok": data.get("sha_ok"),
                    "file_ready": data.get("file_ready", False),
                    "logs": data.get("logs", []),
                }
                if rx_node and node["id"] == rx_node["id"] and data.get("file_ready"):
                    rx_file_ready = True

    return jsonify({
        "status": status,
        "phase": phase,
        "progress": progress,
        "filename": filename,
        "session_id": session_id,
        "acks": acks,
        "total_acks": total_acks,
        "rx_file_ready": rx_file_ready,
        "logs": logs,
        "node_logs": node_logs,
    }), 200


@app.post("/api/stop")
def api_stop():
    ORCH.stop_all_sessions()
    return jsonify({"status": "stopped"}), 200


@app.get("/api/download")
def api_download():
    rx_node = ORCH.rx_node
    if not rx_node:
        receivers = [n for n in ORCH.nodes_cfg.get("nodes", []) if n["role"] == "receiver"]
        if not receivers:
            return jsonify({"error": "No receiver node configured"}), 404
        rx_node = receivers[0]

    try:
        upstream = requests.get(_node_url(rx_node, "/received_file"), stream=True, timeout=10.0)
    except requests.RequestException as exc:
        return jsonify({"error": f"Receiver unreachable: {exc}"}), 502

    if upstream.status_code != 200:
        return jsonify({"error": "No completed file available on Receiver"}), upstream.status_code

    headers = {}
    if "Content-Disposition" in upstream.headers:
        headers["Content-Disposition"] = upstream.headers["Content-Disposition"]
    else:
        fname = ORCH.filename or "received_update.bin"
        headers["Content-Disposition"] = f'attachment; filename="{fname}"'

    return Response(
        stream_with_context(upstream.iter_content(chunk_size=8192)),
        status=200,
        content_type=upstream.headers.get("Content-Type", "application/octet-stream"),
        headers=headers,
    )


def main():
    ap = argparse.ArgumentParser(description="LoRa D2D TX Gateway Flask Bridge")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()
    app.run(host=args.host, port=args.port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
