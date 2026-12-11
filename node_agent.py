#!/usr/bin/env python3
"""Lightweight Flask agent for Relay and Receiver Raspberry Pi nodes (Port 5001).

Wraps the existing relay_pi.py and receiver_pi.py scripts without modifying them:
  - GET  /ping           Probes E22 hardware (or reports Sim / active session state)
  - POST /config         Writes runtime config.json and starts listener in wait_setup()
  - GET  /received_file  Serves the reassembled binary once receiver_pi.py completes
  - GET  /logs           Returns buffered stdout/stderr telemetry from the node process
  - POST /stop           Stops an active listener process
"""

import argparse
import collections
import glob
import json
import os
import re
import subprocess
import sys
import threading
import time

from flask import Flask, jsonify, request, send_file

from lora_config import BASE_DIR, build_runtime_config, default_driver

app = Flask(__name__)

_WRITTEN_RE = re.compile(r"update written to (.+?), SHA-256 check (OK|FAILED)")


class NodeAgentState:
    def __init__(self, role, node_id, script_path, work_dir):
        self.role = role
        self.node_id = node_id
        self.script_path = script_path
        self.work_dir = work_dir
        self.received_dir = os.path.join(work_dir, "received")
        self.logs_dir = os.path.join(work_dir, "logs")
        self.config_path = os.path.join(work_dir, f"config_{role}_{node_id}.json")
        os.makedirs(self.received_dir, exist_ok=True)
        os.makedirs(self.logs_dir, exist_ok=True)

        self.lock = threading.Lock()
        self.driver = default_driver()
        self.process = None
        self.status = "idle"  # idle | running | complete | error
        self.logs = collections.deque(maxlen=250)
        self.ed_index = node_id
        self.original_filename = None
        self.output_file = None
        self.sha_ok = None
        self.session_started_at = 0.0

    def is_running(self):
        return self.process is not None and self.process.poll() is None

    def stop_process(self):
        with self.lock:
            proc = self.process
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
            self.process = None
            if self.status == "running":
                self.status = "idle"

    def _reader_loop(self, proc):
        try:
            for line in iter(proc.stdout.readline, ""):
                clean = line.rstrip("\r\n")
                if not clean:
                    continue
                m = _WRITTEN_RE.search(clean)
                with self.lock:
                    self.logs.append(clean)
                    if m:
                        candidate = m.group(1).strip()
                        if not os.path.isabs(candidate):
                            candidate = os.path.join(BASE_DIR, candidate)
                        self.output_file = candidate
                        self.sha_ok = m.group(2) == "OK"
            rc = proc.wait()
            with self.lock:
                if self.process is proc:
                    self.status = "complete" if rc == 0 else "error"
        except Exception as exc:
            with self.lock:
                self.logs.append(f"[AGENT ERROR] {exc}")
                if self.process is proc:
                    self.status = "error"

    def start_listener(self, ed_index, drop_dl=0.0, drop_d2d=0.0):
        self.stop_process()
        with self.lock:
            self.logs.clear()
            self.output_file = None
            self.sha_ok = None
            self.ed_index = ed_index
            self.session_started_at = time.time()
            self.status = "running"

            cmd = [
                sys.executable,
                "-u",
                self.script_path,
                "--config",
                self.config_path,
                "--index",
                str(ed_index),
                "--sim-id",
                f"{self.role}_{self.node_id}",
                "--out",
                self.received_dir,
                "--logs",
                self.logs_dir,
            ]
            if drop_dl and float(drop_dl) > 0:
                cmd.extend(["--drop-dl", str(float(drop_dl))])
            if drop_d2d and float(drop_d2d) > 0:
                cmd.extend(["--drop-d2d", str(float(drop_d2d))])

            proc = subprocess.Popen(
                cmd,
                cwd=BASE_DIR,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            self.process = proc
            t = threading.Thread(target=self._reader_loop, args=(proc,), daemon=True)
            t.start()

    def find_received_file(self):
        with self.lock:
            if self.output_file and os.path.exists(self.output_file):
                return self.output_file
        pattern = os.path.join(self.received_dir, f"update_session*_{self.role}.bin")
        candidates = glob.glob(pattern)
        if not candidates:
            candidates = glob.glob(os.path.join(self.received_dir, "*.bin"))
        recent = [p for p in candidates if os.path.getmtime(p) >= self.session_started_at - 1.0]
        if not recent:
            return None
        return max(recent, key=os.path.getmtime)


STATE = None


def probe_e22_hardware(uart_device="/dev/ttyAMA0", pin_m0=22, pin_m1=27, pin_aux=17):
    """Verify /dev/ttyAMA0, set M0/M1 to config mode, send 0xC1 0x00 0x09, check AUX."""
    import serial
    from gpiozero import DigitalInputDevice, DigitalOutputDevice

    m0 = m1 = aux = ser = None
    try:
        m0 = DigitalOutputDevice(pin_m0, initial_value=False)
        m1 = DigitalOutputDevice(pin_m1, initial_value=False)
        aux = DigitalInputDevice(pin_aux, pull_up=None, active_state=True)
        ser = serial.Serial(uart_device, 9600, timeout=0.5)

        def wait_aux(timeout=1.5):
            deadline = time.monotonic() + timeout
            while not aux.value:
                if time.monotonic() > deadline:
                    return False
                time.sleep(0.001)
            time.sleep(0.002)
            return True

        if not wait_aux():
            return False, "E22 AUX stayed low"

        m0.value = False
        m1.value = True
        time.sleep(0.005)
        if not wait_aux():
            return False, "E22 AUX stayed low in config mode"

        ser.reset_input_buffer()
        ser.write(bytes([0xC1, 0x00, 0x09]))
        ser.flush()
        resp = b""
        deadline = time.monotonic() + 0.8
        while len(resp) < 12 and time.monotonic() < deadline:
            resp += ser.read(12 - len(resp))

        aux_ok = bool(aux.value)
        m0.value = False
        m1.value = False
        wait_aux(0.5)

        if len(resp) >= 3 and resp[:3] == bytes([0xC1, 0x00, 0x09]) and aux_ok:
            return True, None
        return False, f"Unexpected E22 response: {resp.hex() or 'empty'}"
    finally:
        for obj in (ser, m0, m1, aux):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass


@app.get("/ping")
def ping():
    requested_driver = request.args.get("driver") or STATE.driver
    busy = STATE.is_running()

    if busy:
        return jsonify({
            "online": True,
            "lora_ready": True,
            "busy": True,
            "node_id": STATE.node_id,
            "role": STATE.role,
            "driver": STATE.driver,
        }), 200

    if requested_driver == "sim":
        return jsonify({
            "online": True,
            "lora_ready": True,
            "busy": False,
            "node_id": STATE.node_id,
            "role": STATE.role,
            "driver": "sim",
        }), 200

    try:
        ok, err = probe_e22_hardware()
        payload = {
            "online": True,
            "lora_ready": ok,
            "busy": False,
            "node_id": STATE.node_id,
            "role": STATE.role,
            "driver": "e22",
        }
        if err:
            payload["error"] = err
        return jsonify(payload), 200
    except Exception as exc:
        err_msg = "Serial port busy" if "SerialException" in type(exc).__name__ or "serial" in str(exc).lower() else str(exc)
        return jsonify({
            "online": True,
            "lora_ready": False,
            "busy": False,
            "node_id": STATE.node_id,
            "role": STATE.role,
            "driver": "e22",
            "error": err_msg,
        }), 200


@app.post("/config")
def configure():
    body = request.get_json(silent=True) or {}
    if "config" in body and isinstance(body["config"], dict):
        cfg = body["config"]
    else:
        cfg = build_runtime_config(body)

    STATE.driver = cfg.get("radio", {}).get("driver", STATE.driver)
    STATE.original_filename = body.get("original_filename") or STATE.original_filename

    with open(STATE.config_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)

    ed_index = int(body.get("ed_index", STATE.node_id))
    start_listener = body.get("start_listener", True)
    drop_dl = float(body.get("drop_dl", 0.0) or 0.0)
    drop_d2d = float(body.get("drop_d2d", 0.0) or 0.0)

    if start_listener:
        STATE.start_listener(ed_index=ed_index, drop_dl=drop_dl, drop_d2d=drop_d2d)

    return jsonify({
        "status": "configured",
        "node_id": STATE.node_id,
        "role": STATE.role,
        "ed_index": ed_index,
        "listener_started": bool(start_listener),
    }), 200


@app.get("/received_file")
def received_file():
    with STATE.lock:
        sha_ok = STATE.sha_ok
        orig_name = STATE.original_filename
    if sha_ok is False:
        return jsonify({"error": "Received file failed SHA-256 integrity verification"}), 409
    path = STATE.find_received_file()
    if not path or not os.path.exists(path):
        return jsonify({"error": "No completed file available"}), 404
    download_name = os.path.basename(orig_name) if orig_name else os.path.basename(path)
    return send_file(path, as_attachment=True, download_name=download_name)


@app.get("/logs")
def get_logs():
    with STATE.lock:
        logs = list(STATE.logs)
        status = STATE.status
        ed_index = STATE.ed_index
        sha_ok = STATE.sha_ok
        orig_name = STATE.original_filename
    if status == "running" and not STATE.is_running():
        rc = STATE.process.returncode if STATE.process else 1
        status = "complete" if rc == 0 else "error"
    received_path = STATE.find_received_file()
    file_exists = received_path is not None and os.path.exists(received_path)
    payload = {
        "node_id": STATE.node_id,
        "role": STATE.role,
        "ed_index": ed_index,
        "status": status,
        "sha_ok": sha_ok,
        "file_ready": file_exists,
        "logs": logs,
    }
    if file_exists:
        payload["original_filename"] = os.path.basename(orig_name) if orig_name else os.path.basename(received_path)
        try:
            payload["file_size"] = os.path.getsize(received_path)
            payload["file_mtime"] = os.path.getmtime(received_path)
        except OSError:
            pass
    return jsonify(payload), 200


@app.post("/stop")
def stop():
    STATE.stop_process()
    return jsonify({"status": "stopped", "node_id": STATE.node_id}), 200


def main():
    global STATE
    ap = argparse.ArgumentParser(description="LoRa D2D Node Flask Agent")
    ap.add_argument("--role", choices=["relay", "receiver"], required=True)
    ap.add_argument("--id", type=int, default=None, help="Logical node ID (default 0 for relay, 1 for receiver)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5001)
    ap.add_argument("--script", default=None, help="Path to relay_pi.py or receiver_pi.py")
    ap.add_argument("--work-dir", default=None, help="Working folder for node config, logs, and received files")
    args = ap.parse_args()

    node_id = args.id if args.id is not None else (0 if args.role == "relay" else 1)
    default_script = os.path.join(BASE_DIR, "relay_pi.py" if args.role == "relay" else "receiver_pi.py")
    script_path = os.path.abspath(args.script or default_script)
    work_dir = os.path.abspath(args.work_dir or os.path.join(BASE_DIR, "agent_data", f"{args.role}_{node_id}"))
    os.makedirs(work_dir, exist_ok=True)

    STATE = NodeAgentState(args.role, node_id, script_path, work_dir)
    app.run(host=args.host, port=args.port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
