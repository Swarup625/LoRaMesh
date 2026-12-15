#!/usr/bin/env python3
"""TX Gateway Flask Bridge & Orchestrator (Port 5000).

Serves the LoRa D2D web dashboard, coordinates Relay and Receiver Flask agents
(port 5001+), pushes synchronized runtime_config.json settings so Schedule.digest()
matches on all Pis, runs source_pi.py asynchronously, streams live logs, and
proxies the reassembled file from the Receiver Pi.
"""

import os

from dotenv import load_dotenv

# Load project .env before importing database/auth modules or initializing Flask/ORCH.
# Existing environment variables always take precedence (override=False).
_DOTENV_PATH = os.environ.get("LORA_DOTENV_PATH") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), ".env"
)
load_dotenv(_DOTENV_PATH, override=False)

import argparse
import atexit
import collections
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import timedelta
import html
import json
import math
import random
import re
import subprocess
import sys
import threading
import time

import requests
from flask import Flask, Response, jsonify, redirect, render_template, request, stream_with_context, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect, generate_csrf
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.utils import secure_filename

from auth import (
    AccountConstraintError,
    DuplicateUserError,
    InvalidPasswordError,
    ROLE_HOME,
    USERS_DB_PATH,
    VALID_ROLES,
    authenticate_user,
    change_own_password,
    create_managed_user,
    create_user,
    current_user,
    demo_role_required,
    get_or_create_secret_key,
    get_user_record,
    has_admin,
    init_db,
    is_demo_user,
    list_users,
    login_demo_session,
    login_required,
    login_user_session,
    logout_user_session,
    role_required,
    update_managed_user,
)
from demo_sandbox import DemoSandboxManager
from database import (
    compute_file_sha256,
    create_broadcast_session,
    finalize_broadcast_session,
    get_broadcast_history_detail,
    init_database,
    list_broadcast_history,
    load_nodes_from_db,
    load_radio_config_from_db,
    recover_stale_running_sessions,
    save_nodes_to_db,
    save_radio_config_to_db,
)
from lora_config import (
    AIR_RATE_STR,
    BAND_CHANNELS,
    BASE_DIR,
    BASE_CONFIG,
    POWER_MAP,
    build_runtime_config,
    load_nodes_config,
    preview_schedule,
    save_nodes_config,
)
from node_agent import probe_e22_hardware

app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))
app.secret_key = get_or_create_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("LORA_COOKIE_SECURE", "").lower() in ("1", "true", "yes"),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    AUTH_DB_PATH=USERS_DB_PATH,
    WTF_CSRF_TIME_LIMIT=None,  # token lives as long as the session (8 h)
    MAX_CONTENT_LENGTH=4 * 1024 * 1024,  # 4 MB upload cap
)
init_database(app)
if not os.environ.get("DATABASE_URL", "").strip():
    try:
        init_db(app.config["AUTH_DB_PATH"])
    except SQLAlchemyError:
        pass


def _bootstrap_users_from_env():
    """Create initial admin, source, and receiver accounts from environment variables if set."""
    env_accounts = (
        ("admin", "LORA_ADMIN_USERNAME", "LORA_ADMIN_PASSWORD"),
        ("source", "LORA_SOURCE_USERNAME", "LORA_SOURCE_PASSWORD"),
        ("receiver", "LORA_RECEIVER_USERNAME", "LORA_RECEIVER_PASSWORD"),
    )
    configured = [
        (role, os.environ.get(user_var, "").strip(), os.environ.get(pass_var, ""))
        for role, user_var, pass_var in env_accounts
    ]
    if not any(username and password for _, username, password in configured):
        return
    try:
        with app.app_context():
            db_path = app.config["AUTH_DB_PATH"]
            for role, username, password in configured:
                if not username or not password:
                    continue
                if role == "admin" and has_admin(db_path):
                    continue
                try:
                    create_user(username, password, role, db_path=db_path)
                except (ValueError, DuplicateUserError):
                    pass
    except SQLAlchemyError:
        pass


_bootstrap_users_from_env()

# Flask-WTF CSRF protection: validates a token on every POST/PUT/PATCH/DELETE
# (form field 'csrf_token' or header 'X-CSRFToken').
csrf = CSRFProtect(app)


@app.errorhandler(413)
def handle_payload_too_large(_exc):
    return jsonify({"error": "Uploaded file exceeds the maximum allowed upload size."}), 413


@app.errorhandler(CSRFError)
def handle_csrf_error(exc):
    if request.path.startswith("/api/") or request.is_json:
        return jsonify({"error": "CSRF validation failed", "detail": exc.description}), 400
    return render_template(
        "login.html",
        error="Your session security token is missing or expired. Please sign in again.",
        next_url="",
        logged_out=False,
        has_admin=has_admin(app.config["AUTH_DB_PATH"]),
    ), 400


@app.after_request
def _security_headers(resp):
    """Apply no-store caching and basic hardening headers to every dynamic response.

    Covers pages, API JSON, error pages and downloads, including any portal
    sub-path added in later stages, so signed-in content is never cached.
    """
    if not request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    return resp


UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
_DEFAULT_RUNTIME_CONFIG_PATH = os.path.join(BASE_DIR, "runtime_config.json")
RUNTIME_CONFIG_PATH = _DEFAULT_RUNTIME_CONFIG_PATH
SOURCE_SCRIPT = os.path.join(BASE_DIR, "source_pi.py")
AGENT_SCRIPT = os.path.join(BASE_DIR, "node_agent.py")

os.makedirs(UPLOADS_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)

_RE_K = re.compile(r"K per batch = \[([0-9,\s]+)\]")
_RE_DL = re.compile(r"DL n=(\d+).*?acks=(\d+)/(\d+)")
_RE_SETUP = re.compile(r"SETUP (\d+)/(\d+) sent")
_RE_ACKED = re.compile(r"ED (\d+) marked updated")

_RE_RX_SETUP = re.compile(r"SETUP:\s+session\s+(\d+),\s+(\d+)\s+bytes")
_RE_RX_SUPERSLOT = re.compile(
    r"superslot\s+(\d+):\s+symbols\s+\[([0-9,\s]+)\]\s*/\s*K\s+\[([0-9,\s]+)\],\s+D2D heard\s+(\d+)"
)
_RE_RX_DECODED = re.compile(
    r"batch\s+(\d+)\s+DECODED\s+at\s+t=([0-9.]+)\s+s\s+\(superslot\s+(\d+)\)\s+from\s+(\d+)\s+symbols"
)
_RE_RX_WRITTEN = re.compile(r"update written to (.+?), SHA-256 check (OK|FAILED)")
_RE_RX_TX_SENT = re.compile(r"sent\s+(D2D|ACK)\s+n=(\d+)")
_RE_RX_LOGS_DIR = re.compile(r"(?:,\s*)?\blogs in\s+\S+.*$", re.IGNORECASE)


class BroadcastOrchestrator:
    def __init__(self):
        self.lock = threading.Lock()
        self.nodes_cfg = self._load_initial_nodes_cfg()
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
        self.initiated_by = None  # {"id", "username", "role"}
        self.target_receiver = None  # {"id", "label"}
        self.file_bytes = 0
        self.started_at = None
        self.completed_at = None
        self.error_message = None
        self.current_db_session_id = None
        self.current_session_uuid = None
        self._current_db_uri = None
        self._finalizing = False
        self._stale_recovery_done = False
        self._stale_recovery_lock = threading.Lock()
        self.sim_agents = {}  # node_id -> Popen
        self._attempt_startup_stale_recovery()

    def _attempt_startup_stale_recovery(self, db_uri=None):
        """Recover orphaned 'running' sessions once (deferred safely if DB was down at boot)."""
        if self._stale_recovery_done:
            return 0
        with self._stale_recovery_lock:
            if self._stale_recovery_done:
                return 0
            try:
                with app.app_context():
                    count = recover_stale_running_sessions(db_uri=db_uri)
                self._stale_recovery_done = True
                return count
            except Exception:
                return 0

    def is_running(self):
        with self.lock:
            return self._finalizing or (
                self.tx_process is not None and self.tx_process.poll() is None
            )

    @staticmethod
    def _load_initial_nodes_cfg():
        """Load nodes from SQLAlchemy DB inside app context if seeded, else fall back to nodes.json."""
        try:
            with app.app_context():
                db_cfg = load_nodes_from_db()
            if db_cfg is not None:
                return db_cfg
        except SQLAlchemyError:
            pass
        return load_nodes_config()

    def reload_nodes_cfg(self):
        with self.lock:
            self.nodes_cfg = self._load_initial_nodes_cfg()
            return self.nodes_cfg

    def update_nodes_cfg(self, new_cfg, *, updated_by_user_id=None):
        with self.lock:
            save_nodes_to_db(new_cfg, updated_by_user_id=updated_by_user_id)
            self.nodes_cfg = new_cfg
            return self.nodes_cfg

    def _collect_final_participant_snapshots(self, participants):
        """Fetch one best-effort /logs telemetry snapshot per participant on finalization."""
        if not participants:
            return {}
        snapshots = {}

        def _fetch(item):
            ed_idx, node = item
            try:
                resp = requests.get(_node_url(node, "/logs"), timeout=0.8)
                if resp.status_code == 200:
                    return ed_idx, node, resp.json(), None
                return ed_idx, node, None, f"Participant agent returned HTTP {resp.status_code} during final telemetry collection."
            except Exception:
                return ed_idx, node, None, "Participant agent unreachable during final telemetry collection."

        indexed = list(enumerate(participants))
        with ThreadPoolExecutor(max_workers=min(16, len(indexed))) as pool:
            for ed_idx, node, data, fetch_err in pool.map(_fetch, indexed):
                if not data:
                    snapshots[ed_idx] = {
                        "reachable": False,
                        "error": fetch_err or "Participant agent unreachable during final telemetry collection.",
                    }
                    continue
                snapshots[ed_idx] = {
                    "reachable": True,
                    "status": data.get("status"),
                    "telemetry": _parse_node_telemetry(data.get("logs", []), node),
                }
        return snapshots

    def _take_finalize_args_locked(
        self,
        *,
        status=None,
        phase=None,
        progress=None,
        error_message=None,
        extra_log=None,
        proc_ref=None,
    ):
        """Pop pending DB finalization state and enter finalizing mode (caller holds self.lock)."""
        if self.current_db_session_id is None:
            return None
        db_sid = self.current_db_session_id
        db_uri = self._current_db_uri
        self.current_db_session_id = None
        self._finalizing = True
        return (
            db_sid,
            db_uri,
            dict(
                status=status if status is not None else self.status,
                phase=phase if phase is not None else self.phase,
                progress=progress if progress is not None else self.progress,
                acks=self.acks,
                total_acks=self.total_acks,
                error_message=error_message,
                extra_log=extra_log,
                proc_ref=proc_ref,
                participants=list(self.active_participants),
            ),
        )

    def _finalize_db_session(
        self,
        db_session_id,
        db_uri,
        *,
        status,
        phase,
        progress,
        acks,
        total_acks,
        error_message,
        extra_log=None,
        proc_ref=None,
        participants=(),
    ):
        """Persist final BroadcastSession & BroadcastParticipant state safely from any thread."""
        try:
            if db_session_id is None:
                return
            try:
                snapshots = self._collect_final_participant_snapshots(participants)
                with app.app_context():
                    finalize_broadcast_session(
                        db_session_id,
                        status=status,
                        phase=phase,
                        progress=progress,
                        acks=acks,
                        total_acks=total_acks,
                        error_message=error_message,
                        participant_snapshots=snapshots,
                        db_uri=db_uri,
                    )
            except Exception:
                with self.lock:
                    self.logs.append("[BRIDGE DB WARNING] Failed to persist final broadcast history record.")
        finally:
            with self.lock:
                if proc_ref is None or self.tx_process is proc_ref:
                    if proc_ref is not None:
                        self.status = status
                        self.phase = phase
                        self.progress = progress
                        self.error_message = error_message
                        self.completed_at = time.time()
                        if extra_log:
                            self.logs.append(extra_log)
                    self._finalizing = False
                elif self.tx_process is None:
                    self._finalizing = False

    def _tx_reader(self, proc):
        finalize_args = None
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
                        self.total_acks = max(0, int(m_d.group(3)))
                        self.acks = max(0, min(int(m_d.group(2)), self.total_acks))
                        self.phase = "BROADCASTING"
                        k_est = max(self.total_chunks, 4)
                        dl_pct = min(88, int(10 + 78 * ((n_idx + 1) / (k_est * 1.15))))
                        ack_pct = int(90 * (self.acks / max(self.total_acks, 1)))
                        self.progress = max(self.progress, min(95, max(dl_pct, ack_pct)))
                    elif _RE_ACKED.search(clean):
                        if self.total_acks > 0:
                            self.acks = max(0, min(self.acks + 1, self.total_acks))
                            self.progress = max(self.progress, min(95, int(92 * (self.acks / self.total_acks))))
                        else:
                            self.acks = max(0, self.acks + 1)
                    elif "all " in clean and "EDs updated" in clean:
                        self.phase = "FINALIZING"
                        self.progress = max(self.progress, 96)

            rc = proc.wait()
            with self.lock:
                if self.tx_process is proc:
                    if rc == 0:
                        fin_status, fin_phase, fin_prog, fin_err, fin_log = (
                            "complete", "COMPLETE", 100, None, None
                        )
                    else:
                        fin_status, fin_phase, fin_prog, fin_err, fin_log = (
                            "error",
                            "ERROR",
                            self.progress,
                            f"Transmission failed (exit code {rc}).",
                            f"[BRIDGE] source_pi.py exited with code {rc}",
                        )
                    finalize_args = self._take_finalize_args_locked(
                        status=fin_status,
                        phase=fin_phase,
                        progress=fin_prog,
                        error_message=fin_err,
                        extra_log=fin_log,
                        proc_ref=proc,
                    )
                    if finalize_args is None:
                        self.completed_at = time.time()
                        self.status = fin_status
                        self.phase = fin_phase
                        self.progress = fin_prog
                        self.error_message = fin_err
                        if fin_log:
                            self.logs.append(fin_log)
                    else:
                        self.phase = "FINALIZING"
        except Exception as exc:
            with self.lock:
                self.logs.append(f"[BRIDGE ERROR] {exc}")
                if self.tx_process is proc:
                    finalize_args = self._take_finalize_args_locked(
                        status="error",
                        phase="ERROR",
                        progress=self.progress,
                        error_message=str(exc),
                        proc_ref=proc,
                    )
                    if finalize_args is None:
                        self.completed_at = time.time()
                        self.status = "error"
                        self.phase = "ERROR"
                        self.error_message = str(exc)
                    else:
                        self.phase = "FINALIZING"
        if finalize_args is not None:
            db_sid, db_uri, kwargs = finalize_args
            self._finalize_db_session(db_sid, db_uri, **kwargs)

    def start_tx(
        self,
        file_path,
        filename,
        session_id,
        total_chunks,
        participants,
        rx_node,
        initiated_by=None,
        file_bytes=0,
        runtime_cfg=None,
        file_sha256=None,
        db_uri=None,
    ):
        self._attempt_startup_stale_recovery(db_uri=db_uri)
        db_session_id = None
        db_session_uuid = None
        try:
            driver = (
                (runtime_cfg or {}).get("radio", {}).get("driver")
                or self.nodes_cfg.get("driver", "sim")
            )
            db_session_id, db_session_uuid = create_broadcast_session(
                protocol_session_id=session_id,
                driver=driver,
                original_filename=filename,
                stored_file_path=file_path,
                file_bytes=file_bytes,
                file_sha256=file_sha256,
                radio_config_json=runtime_cfg or {},
                participants=participants,
                rx_node=rx_node,
                initiated_by=initiated_by,
                db_uri=db_uri,
            )
        except Exception:
            db_session_id = None
            db_session_uuid = None

        spawn_error = None
        with self.lock:
            self.logs.clear()
            if db_session_id is None and runtime_cfg is not None:
                self.logs.append("[BRIDGE DB WARNING] Failed to persist broadcast session start.")
            self.status = "running"
            self.phase = "STARTING"
            self.progress = 2
            self.filename = filename
            self.file_bytes = int(file_bytes or 0)
            self.session_id = session_id
            self.total_chunks = total_chunks
            self.acks = 0
            self.total_acks = len(participants)
            self.active_participants = list(participants)
            self.rx_node = rx_node
            self.initiated_by = (
                {
                    "id": initiated_by["id"],
                    "username": initiated_by["username"],
                    "role": initiated_by["role"],
                }
                if initiated_by
                else None
            )
            self.target_receiver = (
                {
                    "id": int(rx_node["id"]),
                    "label": rx_node.get("label", f"Receiver {rx_node['id']}"),
                }
                if rx_node
                else None
            )
            self.started_at = time.time()
            self.completed_at = None
            self.error_message = None
            self.current_db_session_id = db_session_id
            self.current_session_uuid = db_session_uuid
            self._current_db_uri = db_uri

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
            try:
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
            except Exception as exc:
                spawn_error = exc
                self.tx_process = None
                self.status = "error"
                self.phase = "ERROR"
                self.progress = 0
                self.completed_at = time.time()
                self.error_message = "Failed to start broadcast transmitter."
                self.logs.append(f"[BRIDGE ERROR] Failed to start transmitter: {type(exc).__name__}")
                self.current_db_session_id = None
                self.current_session_uuid = None
                self._current_db_uri = None
                self._finalizing = False

        if spawn_error is not None:
            for node in participants:
                try:
                    requests.post(_node_url(node, "/stop"), timeout=1.0)
                except Exception:
                    pass
            if db_session_id is not None:
                try:
                    with app.app_context():
                        finalize_broadcast_session(
                            db_session_id,
                            status="error",
                            phase="ERROR",
                            progress=0,
                            acks=0,
                            total_acks=len(participants),
                            error_message="Failed to start broadcast transmitter.",
                            participant_snapshots=None,
                            db_uri=db_uri,
                        )
                except Exception:
                    pass
            raise RuntimeError("Failed to start broadcast transmitter.") from spawn_error

    def stop_all_sessions(self):
        finalize_args = None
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
                self.completed_at = time.time()
                finalize_args = self._take_finalize_args_locked(
                    status="stopped",
                    phase="STOPPED",
                    error_message="Broadcast stopped by user.",
                )
            participants = list(self.active_participants) or list(self.nodes_cfg.get("nodes", []))

        for node in participants:
            try:
                requests.post(f"http://{node['host']}:{node['port']}/stop", timeout=1.5)
            except Exception:
                pass

        if finalize_args is not None:
            db_sid, db_uri, kwargs = finalize_args
            self._finalize_db_session(db_sid, db_uri, **kwargs)

    def start_sim_agents(self):
        self.stop_sim_agents()
        with self.lock:
            enabled_nodes = [
                n for n in self.nodes_cfg.get("nodes", []) if bool(n.get("enabled", True))
            ]
        seen_ports = set()
        for node in enabled_nodes:
            port = int(node["port"])
            if port in seen_ports:
                raise ValueError(f"Duplicate local simulation port {port}.")
            seen_ports.add(port)

        started = {}
        try:
            for node in enabled_nodes:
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
                with open(log_file, "w", encoding="utf-8") as lf:
                    proc = subprocess.Popen(cmd, cwd=BASE_DIR, stdout=lf, stderr=subprocess.STDOUT)
                started[nid] = proc
        except Exception:
            for proc in started.values():
                try:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            try:
                                proc.wait(timeout=1.0)
                            except Exception:
                                pass
                        else:
                            if proc.poll() is None:
                                proc.kill()
                                try:
                                    proc.wait(timeout=1.0)
                                except Exception:
                                    pass
                except Exception:
                    pass
            with self.lock:
                self.sim_agents.clear()
            raise

        with self.lock:
            self.sim_agents = started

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


def _safe_redirect_target(next_url, role):
    """Return where to send a user after login.

    Strict allow-list: the only acceptable ``next`` value is the *exact*,
    unmodified portal URL of the user's own role (e.g. ``/admin`` for admin).
    Anything else - other portals, nested paths, ``..`` or encoded traversal,
    backslashes, control characters, query strings, absolute or scheme-relative
    URLs - is ignored and the user goes to their own portal. Comparing the raw
    string (no decoding or normalisation) means nothing can sneak past it.
    """
    default_home = ROLE_HOME.get(role, "/login")
    if isinstance(next_url, str) and next_url == default_home:
        return default_home
    return default_home


def _wants_json():
    return request.is_json or (
        request.accept_mimetypes.best == "application/json"
        and not request.accept_mimetypes.accept_html
    )


def _stage1_placeholder(title, user, description):
    uname = html.escape(user["username"])
    urole = html.escape(user["role"])
    return (
        f"<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8' />"
        f"<meta name='viewport' content='width=device-width, initial-scale=1.0' />"
        f"<title>{title}</title>"
        f"<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;"
        f"background:#0b111e;color:#e6edf7;font-family:system-ui,sans-serif;padding:20px;}}"
        f".card{{max-width:520px;width:100%;background:#121b2e;border:1px solid #253659;"
        f"border-radius:12px;padding:24px;}}h1{{margin:0 0 8px;font-size:1.25rem;}}"
        f"p{{color:#8fa3c4;line-height:1.5;font-size:0.9rem;}}"
        f".pill{{display:inline-block;padding:4px 10px;border-radius:999px;font-size:0.78rem;"
        f"background:rgba(56,189,248,0.12);border:1px solid rgba(56,189,248,0.4);color:#38bdf8;}}"
        f"a.btn{{display:inline-block;margin-top:12px;padding:8px 14px;border-radius:8px;"
        f"background:#18243d;border:1px solid #253659;color:#e6edf7;text-decoration:none;font-weight:600;}}"
        f"</style></head><body><main class='card'>"
        f"<span class='pill'>Role: {urole} &bull; User: {uname}</span>"
        f"<h1>{title}</h1><p>{description}</p>"
        f"<form method='POST' action='/logout'>"
        f"<input type='hidden' name='csrf_token' value='{generate_csrf()}' />"
        f"<button class='btn' type='submit' style='cursor:pointer;font-size:inherit;'>Logout</button>"
        f"</form></main></body></html>"
    )


@app.get("/")
def index():
    user = current_user()
    if user is None:
        return render_template("portal_select.html")
    return redirect(ROLE_HOME[user["role"]])


@app.route("/login", methods=["GET", "POST"])
def login():
    existing = current_user()
    if request.method == "GET" and existing is not None:
        return redirect(ROLE_HOME[existing["role"]])

    db_path = app.config["AUTH_DB_PATH"]
    next_url = request.values.get("next", "")
    if request.method == "POST":
        body = request.get_json(silent=True) if request.is_json else request.form
        username = (body or {}).get("username", "")
        password = (body or {}).get("password", "")
        user = authenticate_user(username, password, db_path=db_path)
        if user is None:
            if _wants_json():
                return jsonify({"error": "Invalid username or password"}), 401
            return render_template(
                "login.html",
                error="Invalid username or password.",
                next_url=next_url,
                logged_out=False,
                has_admin=has_admin(db_path),
            ), 401

        login_user_session(user)
        target = _safe_redirect_target(next_url, user["role"])
        if _wants_json():
            return jsonify({"status": "ok", "user": user, "redirect": target}), 200
        return redirect(target)

    return render_template(
        "login.html",
        error=None,
        next_url=next_url,
        logged_out=bool(request.args.get("logged_out")),
        has_admin=has_admin(db_path),
    )


@app.get("/guest")
def guest_portal():
    """Read-only public Demo Mode landing page using static simulated data only."""
    return render_template("guest_dashboard.html")


@app.get("/guest/admin")
def guest_admin_portal():
    """Read-only simulated Admin Portal preview."""
    return render_template("guest_admin.html")


@app.get("/guest/source")
def guest_source_portal():
    """Read-only simulated Source Portal preview."""
    return render_template("guest_source.html")


@app.get("/guest/receiver")
def guest_receiver_portal():
    """Read-only simulated Receiver Portal preview."""
    return render_template("guest_receiver.html")


@app.post("/demo/login/<role>")
def demo_login(role):
    """Establish an isolated one-click demo session and redirect to the portal."""
    clean_role = (role or "").strip().lower()
    if clean_role not in VALID_ROLES:
        return jsonify({"error": "Invalid demo portal role."}), 404
    login_demo_session(clean_role)
    if _wants_json():
        return jsonify({"status": "ok", "demo_mode": True, "role": clean_role, "redirect": ROLE_HOME[clean_role]}), 200
    return redirect(ROLE_HOME[clean_role])


@app.post("/demo/exit")
def demo_exit():
    """Exit an active demo session cleanly without affecting normal authenticated users."""
    user = current_user()
    if user is None:
        if _wants_json():
            return jsonify({"status": "no_active_demo"}), 200
        return redirect(url_for("index"))
    if not user.get("is_demo"):
        if _wants_json():
            return jsonify({"error": "Only active demo sessions can exit demo mode."}), 403
        return redirect(ROLE_HOME.get(user["role"], url_for("index")))

    DEMO_SANDBOX.drop(user.get("demo_sid"))
    logout_user_session()
    if _wants_json():
        return jsonify({"status": "exited_demo"}), 200
    return redirect(url_for("index"))


@app.get("/api/csrf-token")
def api_csrf_token():
    """Return the session's CSRF token for JSON/API clients (send it as X-CSRFToken)."""
    resp = jsonify({"csrf_token": generate_csrf()})
    resp.headers["Cache-Control"] = "no-store"
    return resp, 200


@app.post("/logout")
def logout():
    user = current_user()
    if user and user.get("is_demo"):
        DEMO_SANDBOX.drop(user.get("demo_sid"))
    logout_user_session()
    if _wants_json():
        return jsonify({"status": "logged_out"}), 200
    return redirect(url_for("login", logged_out=1))


@app.get("/api/me")
@login_required
def api_me():
    return jsonify(current_user()), 200


@app.get("/api/profile")
@role_required("admin", "source", "receiver")
def api_profile():
    user = current_user()
    rec = get_user_record(user["id"], db_path=app.config["AUTH_DB_PATH"])
    if rec is None:
        return jsonify({"error": "User account not found."}), 404
    return jsonify({
        "profile": {
            **rec,
            "portal": ROLE_HOME.get(rec["role"], "/"),
            "demo_mode": False,
        }
    }), 200


@app.route("/api/profile/password", methods=["POST", "PUT"])
@role_required("admin", "source", "receiver")
def api_profile_change_password():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    user = current_user()
    current_pw = body.get("current_password")
    new_pw = body.get("new_password")
    confirm_pw = (
        body["confirm_password"]
        if "confirm_password" in body
        else body.get("password_confirm")
    )

    try:
        change_own_password(
            user["id"],
            current_password=current_pw,
            new_password=new_pw,
            password_confirm=confirm_pw,
            db_path=app.config["AUTH_DB_PATH"],
        )
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except (InvalidPasswordError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400

    # Revoke the active session immediately; all other sessions for this user are
    # also invalidated on their next request because pw_ver no longer matches.
    logout_user_session()
    return jsonify({
        "status": "password_changed",
        "reauth_required": True,
        "redirect": url_for("login"),
        "message": "Password changed successfully. Please sign in again with your new password.",
    }), 200


@app.get("/admin")
@role_required("admin", allow_demo=True)
def admin_portal():
    user = current_user()
    return render_template("lora_d2d_dashboard.html", current_user=user, is_demo=is_demo_user(user))


@app.get("/source")
@role_required("source", allow_demo=True)
def source_portal():
    user = current_user()
    return render_template("source_portal.html", current_user=user, is_demo=is_demo_user(user))


@app.get("/receiver")
@role_required("receiver", allow_demo=True)
def receiver_portal():
    user = current_user()
    return render_template("receiver_portal.html", current_user=user, is_demo=is_demo_user(user))


@app.get("/api/admin/users")
@role_required("admin")
def api_admin_list_users():
    actor = current_user()
    db_path = app.config["AUTH_DB_PATH"]
    return jsonify({
        "users": list_users(db_path=db_path),
        "current_user_id": actor["id"],
    }), 200


@app.post("/api/admin/users")
@role_required("admin")
def api_admin_create_user():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    username = body.get("username", "")
    password = body.get("password", "")
    role = (body.get("role") or "").strip().lower()
    pw_confirm = body.get("password_confirm") if "password_confirm" in body else None
    if "password_confirm" in body and pw_confirm is None:
        pw_confirm = ""

    try:
        created = create_managed_user(
            username=username,
            password=password,
            role=role,
            password_confirm=pw_confirm,
            db_path=app.config["AUTH_DB_PATH"],
        )
    except DuplicateUserError as exc:
        return jsonify({"error": str(exc)}), 409
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify({"status": "created", "user": created}), 201


@app.route("/api/admin/users/<int:user_id>", methods=["PUT", "PATCH"])
@role_required("admin")
def api_admin_update_user(user_id):
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    allowed_fields = ("username", "role", "is_active", "password")
    if not any(k in body for k in allowed_fields):
        return jsonify({"error": "No valid update fields provided."}), 400

    actor = current_user()
    username = body["username"] if "username" in body else None
    role = (body["role"] or "").strip().lower() if "role" in body and isinstance(body["role"], str) else (body["role"] if "role" in body else None)
    is_active = body["is_active"] if "is_active" in body else None
    password = body["password"] if "password" in body else None
    pw_confirm = body.get("password_confirm") if "password_confirm" in body else None
    if "password_confirm" in body and pw_confirm is None:
        pw_confirm = ""

    try:
        updated = update_managed_user(
            user_id,
            actor_id=actor["id"],
            username=username,
            role=role,
            is_active=is_active,
            password=password,
            password_confirm=pw_confirm,
            db_path=app.config["AUTH_DB_PATH"],
        )
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except DuplicateUserError as exc:
        return jsonify({"error": str(exc)}), 409
    except (AccountConstraintError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify({"status": "updated", "user": updated}), 200


MAX_PROTOCOL_EDS = 256  # 8-bit sender (ed_index) wire limit: 0..255
MAX_ESI_VALUE = 65535   # 16-bit ESI wire limit (Eq. 10-11)


def _ping_node(node, driver, *, include_addr=True):
    """Query a single node agent's /ping endpoint with 1.5s timeout."""
    if include_addr:
        entry = {
            "id": node["id"],
            "role": node["role"],
            "label": node.get("label", f"{node['role'].title()} {node['id']}"),
            "host": node["host"],
            "port": int(node["port"]),
            "enabled": bool(node.get("enabled", True)),
            "drop_dl": float(node.get("drop_dl", 0.0) or 0.0),
            "drop_d2d": float(node.get("drop_d2d", 0.0) or 0.0),
            "online": False,
            "lora_ready": False,
            "busy": False,
        }
    else:
        entry = {
            "id": int(node["id"]),
            "label": node.get("label", f"Receiver {node['id']}"),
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
    return entry


def _ping_nodes_parallel(nodes, driver, *, include_addr=True):
    """Ping N nodes concurrently while preserving node list order."""
    node_list = list(nodes)
    if not node_list:
        return []
    if len(node_list) == 1:
        return [_ping_node(node_list[0], driver, include_addr=include_addr)]
    workers = min(16, len(node_list))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda n: _ping_node(n, driver, include_addr=include_addr), node_list))


def _validate_nodes_list(incoming_nodes):
    """Validate a dynamic N-node list for POST/PUT /api/nodes."""
    if not isinstance(incoming_nodes, list) or len(incoming_nodes) == 0:
        return None, "nodes must be a non-empty list."

    validated = []
    seen_ids = set()
    seen_endpoints = set()
    enabled_relays = 0
    enabled_receivers = 0

    for idx, item in enumerate(incoming_nodes):
        if not isinstance(item, dict):
            return None, f"Node entry at index {idx} must be an object."

        raw_id = item.get("id")
        if not isinstance(raw_id, int) or isinstance(raw_id, bool):
            return None, f"Node entry at index {idx} requires an integer id."
        nid = raw_id
        if nid < 0:
            return None, f"Node id {nid} must be non-negative."
        if nid in seen_ids:
            return None, f"Duplicate node id {nid}."
        seen_ids.add(nid)

        role = str(item.get("role", "")).strip().lower()
        if role not in ("relay", "receiver"):
            return None, f"Node {nid} has invalid role '{role}'. Must be 'relay' or 'receiver'."

        host = str(item.get("host", "127.0.0.1")).strip()
        if not host:
            return None, f"Node {nid} requires a non-empty host."

        raw_port = item.get("port")
        if not isinstance(raw_port, int) or isinstance(raw_port, bool):
            return None, f"Node {nid} requires an integer port (1024-65535)."
        port = raw_port
        if not (1024 <= port <= 65535):
            return None, f"Node {nid} port {port} must be between 1024 and 65535."

        endpoint_key = (host.lower(), port)
        if endpoint_key in seen_endpoints:
            return None, f"Duplicate node endpoint {host}:{port}."
        seen_endpoints.add(endpoint_key)

        if "enabled" in item:
            raw_enabled = item["enabled"]
            if not isinstance(raw_enabled, bool):
                return None, f"Node {nid} 'enabled' must be a boolean."
            enabled = raw_enabled
        else:
            enabled = True
        if enabled:
            if role == "relay":
                enabled_relays += 1
            else:
                enabled_receivers += 1

        label = str(item.get("label") or f"{role.title()} {nid}").strip()
        node_entry = {
            "id": nid,
            "role": role,
            "label": label,
            "host": host,
            "port": port,
            "enabled": enabled,
        }
        for loss_key in ("drop_dl", "drop_d2d"):
            if loss_key in item and item[loss_key] is not None:
                raw_loss = item[loss_key]
                if isinstance(raw_loss, bool) or not isinstance(raw_loss, (int, float)):
                    return None, f"Node {nid} '{loss_key}' must be a number between 0.0 and 1.0."
                loss_val = float(raw_loss)
                if not math.isfinite(loss_val) or not (0.0 <= loss_val <= 1.0):
                    return None, f"Node {nid} '{loss_key}' must be between 0.0 and 1.0."
                node_entry[loss_key] = round(loss_val, 4)
        validated.append(node_entry)

    if enabled_receivers < 1:
        return None, "At least one enabled receiver node is required."
    if enabled_relays + 1 > MAX_PROTOCOL_EDS or (enabled_relays + enabled_receivers) > MAX_PROTOCOL_EDS:
        return None, f"Enabled ED participants exceed maximum protocol limit of {MAX_PROTOCOL_EDS}."

    return validated, None


@app.get("/api/nodes")
@role_required("admin")
def api_nodes():
    cfg = ORCH.nodes_cfg
    driver = request.args.get("driver") or cfg.get("driver", "sim")
    tx_ready, tx_err = _probe_tx_ready(driver)

    results = _ping_nodes_parallel(cfg.get("nodes", []), driver, include_addr=True)
    with ORCH.lock:
        sim_alive_map = {
            int(nid): (proc.poll() is None)
            for nid, proc in ORCH.sim_agents.items()
        }
    for item in results:
        item["sim_pid_alive"] = bool(sim_alive_map.get(int(item["id"]), False))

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
@role_required("admin")
def api_update_nodes():
    if ORCH.is_running():
        return jsonify({"error": "Cannot modify node configuration while a broadcast is in progress."}), 409

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    current = ORCH.nodes_cfg
    driver = body.get("driver", current.get("driver", "sim"))
    if driver not in ("sim", "e22"):
        return jsonify({"error": "Invalid driver. Must be 'sim' or 'e22'."}), 400

    nodes_changed = False
    if "nodes" in body:
        validated_nodes, err = _validate_nodes_list(body["nodes"])
        if err:
            return jsonify({"error": err}), 400
        nodes_out = validated_nodes
        nodes_changed = True
    else:
        nodes_out = current.get("nodes", [])

    updated = {
        "driver": driver,
        "nodes": nodes_out,
    }
    if nodes_changed and ORCH.sim_agents_running():
        ORCH.stop_sim_agents()
    actor = current_user()
    ORCH.update_nodes_cfg(updated, updated_by_user_id=actor["id"] if actor else None)
    return jsonify({"status": "saved", **updated}), 200


@app.post("/api/sim/start")
@role_required("admin")
def api_sim_start():
    if ORCH.is_running():
        return jsonify({
            "error": "Cannot start or restart simulation nodes while a broadcast is in progress."
        }), 409
    # Switch driver to sim in persistent store and start local agents for enabled nodes only
    cfg = copy.deepcopy(ORCH.nodes_cfg)
    cfg["driver"] = "sim"
    actor = current_user()
    ORCH.update_nodes_cfg(cfg, updated_by_user_id=actor["id"] if actor else None)
    try:
        ORCH.start_sim_agents()
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 409
    except OSError as exc:
        return jsonify({"error": f"Failed to start simulation agents: {exc}"}), 500
    time.sleep(0.8)
    with ORCH.lock:
        started_count = len(ORCH.sim_agents)
    return jsonify({
        "status": "started",
        "sim_agents_running": ORCH.sim_agents_running(),
        "agents_started": started_count,
    }), 200


@app.post("/api/sim/stop")
@role_required("admin")
def api_sim_stop():
    if ORCH.is_running():
        return jsonify({
            "error": "Cannot stop simulation nodes while a broadcast is in progress. Stop the broadcast first."
        }), 409
    ORCH.stop_sim_agents()
    return jsonify({"status": "stopped", "sim_agents_running": False}), 200


@app.post("/api/preview")
@role_required("admin")
def api_preview():
    body = request.get_json(silent=True) or {}
    cfg = build_runtime_config(body)
    file_bytes = int(body.get("file_bytes", 5120) or 5120)
    return jsonify(preview_schedule(cfg, file_bytes=file_bytes)), 200


@app.get("/api/config")
@role_required("admin")
def api_admin_get_config():
    cfg = _load_admin_runtime_config()
    return jsonify({
        "config": _extract_flat_radio_config(cfg),
        "radio_profile": _summarize_radio_profile(cfg),
        "preview": preview_schedule(cfg, file_bytes=5120),
    }), 200


@app.route("/api/config", methods=["POST", "PUT"])
@role_required("admin")
def api_admin_save_config():
    if ORCH.is_running():
        return jsonify({"error": "Cannot modify LoRa configuration while a broadcast is in progress."}), 409
    body = request.get_json(silent=True)
    new_cfg, sched, err = _validate_and_build_source_config(body)
    if err:
        return jsonify({"error": err}), 400
    actor = current_user()
    save_radio_config_to_db(new_cfg, updated_by_user_id=actor["id"] if actor else None)
    return jsonify({
        "status": "saved",
        "config": _extract_flat_radio_config(new_cfg),
        "radio_profile": _summarize_radio_profile(new_cfg),
        "preview": sched,
    }), 200


_CHANNEL_TO_BAND = {ch: band for band, ch in BAND_CHANNELS.items()}
RFC5053_MAX_K = 8192


def _load_admin_runtime_config():
    """Load the active LoRa/D2D config from SystemSetting (DB) with safe JSON fallback."""
    cfg = copy.deepcopy(BASE_CONFIG)
    saved = None
    try:
        saved = load_radio_config_from_db()
    except SQLAlchemyError:
        saved = None
    if saved is None and os.path.exists(RUNTIME_CONFIG_PATH):
        try:
            with open(RUNTIME_CONFIG_PATH, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except Exception:
            saved = None
    if isinstance(saved, dict):
        for section in ("protocol", "radio", "airtime_model", "energy", "sim"):
            if isinstance(saved.get(section), dict):
                cfg[section].update(saved[section])
    cfg["radio"]["driver"] = ORCH.nodes_cfg.get("driver", cfg["radio"].get("driver", "sim"))
    return cfg


def _summarize_radio_profile(cfg):
    """Build a safe read-only summary of Admin's active LoRa/D2D configuration."""
    p = cfg["protocol"]
    r = cfg["radio"]
    b = int(p["fragment_bytes_b"])
    nu = max(1, int(p.get("batches_nu", 1)))
    dl_rate = r["sf_to_air_rate"].get(str(p["L"]), "4.8k")
    d2d_rate = r["sf_to_air_rate"].get(str(p["SF_D2D"]), "1.2k")
    channel = int(r.get("channel", 16))
    return {
        "driver": r.get("driver", "sim"),
        "freq_band": _CHANNEL_TO_BAND.get(channel, f"CH{channel}"),
        "tx_power_dbm": int(r.get("tx_power_dbm", 22)),
        "dl_rate": dl_rate,
        "d2d_rate": d2d_rate,
        "duty_cycle_percent": float(p.get("duty_cycle_percent", 1.0)),
        "fragment_bytes_b": b,
        "batches_nu": nu,
        "mode": p.get("mode", "d2d"),
        "max_file_bytes": RFC5053_MAX_K * b * nu,
    }


def _select_receiver(all_nodes, receiver_id_raw=None, *, require_explicit=False):
    """Validate and return the target receiver node from nodes.json."""
    enabled_receivers = [
        n for n in all_nodes if n["role"] == "receiver" and bool(n.get("enabled", True))
    ]
    if receiver_id_raw is not None and str(receiver_id_raw).strip() != "":
        try:
            target_id = int(str(receiver_id_raw).strip())
        except (TypeError, ValueError):
            return None, "Invalid receiver_id."
        for node in enabled_receivers:
            if int(node["id"]) == target_id:
                return node, None
        return None, "Selected receiver is invalid or disabled."

    if require_explicit:
        return None, "Destination receiver_id is required."

    if enabled_receivers:
        return enabled_receivers[0], None
    all_receivers = [n for n in all_nodes if n["role"] == "receiver"]
    if all_receivers:
        return all_receivers[0], None
    return None, "No receiver node configured in nodes.json"


def _launch_broadcast(
    uploaded,
    runtime_cfg,
    participants,
    rx_node,
    *,
    drop_dl=0.0,
    drop_d2d=0.0,
    initiated_by=None,
    expose_node_addr=True,
):
    """Shared broadcast orchestration used by both Admin and Source portals."""
    if ORCH.is_running():
        return jsonify({"error": "Broadcast already in progress"}), 409

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Empty filename"}), 400

    safe_name = secure_filename(uploaded.filename) or "payload.bin"
    upload_path = os.path.join(UPLOADS_DIR, safe_name)
    uploaded.save(upload_path)

    def _cleanup_upload():
        try:
            if os.path.exists(upload_path):
                os.remove(upload_path)
        except OSError:
            pass

    file_size = os.path.getsize(upload_path)
    if file_size <= 0:
        _cleanup_upload()
        return jsonify({"error": "Uploaded file is empty."}), 400

    p = runtime_cfg["protocol"]
    n_ed = len(participants)
    if n_ed < 1 or n_ed > MAX_PROTOCOL_EDS:
        _cleanup_upload()
        return jsonify({
            "error": (
                f"Participant count (N_ED={n_ed}) exceeds the 8-bit sender limit "
                f"(maximum {MAX_PROTOCOL_EDS} EDs)."
            )
        }), 400
    p["N_ED"] = n_ed

    b = int(p["fragment_bytes_b"])
    nu = max(1, int(p.get("batches_nu", 1)))
    m_base = int(p.get("M", 10000))
    nmax = int(p.get("N_D2D_max", 25)) if nu == 1 else int(p.get("N_hat_D2D_max", 5))
    max_esi = m_base + (n_ed - 1) * nmax + max(nmax - 1, 0)
    if max_esi > MAX_ESI_VALUE:
        _cleanup_upload()
        return jsonify({
            "error": (
                f"Maximum D2D ESI ({max_esi}) exceeds the 16-bit protocol limit ({MAX_ESI_VALUE}) "
                f"for N_ED={n_ed}, M={m_base}, N_D2D_max={nmax}."
            )
        }), 400

    k_total = max(math.ceil(file_size / b), 1)
    max_batch_k = (k_total + nu - 1) // nu
    if max_batch_k > RFC5053_MAX_K:
        _cleanup_upload()
        max_bytes = RFC5053_MAX_K * b * nu
        return jsonify({
            "error": (
                f"File size ({file_size} bytes) exceeds RFC 5053 limit of {RFC5053_MAX_K} symbols/batch "
                f"(maximum {max_bytes} bytes for fragment size {b} B and {nu} batch(es))."
            )
        }), 400

    mode = p.get("mode", "d2d")
    driver = runtime_cfg["radio"].get("driver", "sim")
    sched_info = preview_schedule(runtime_cfg, file_bytes=file_size)

    if mode == "d2d" and sched_info["d2d_slots_S"] < 1:
        _cleanup_upload()
        return jsonify({
            "error": (
                f"Duty cycle ({p['duty_cycle_percent']}%) leaves S_D2D = 0 slots at {sched_info['dl_rate']}. "
                "Lower the duty cycle or increase the air rate for D2D cooperation."
            )
        }), 400

    try:
        save_radio_config_to_db(
            runtime_cfg,
            updated_by_user_id=initiated_by["id"] if initiated_by else None,
        )
    except SQLAlchemyError:
        pass
    with open(RUNTIME_CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(runtime_cfg, f, indent=2)

    # Sync configuration and launch listeners on all participating nodes BEFORE source starts
    synced_nodes = []
    effective_participants = []
    for ed_idx, node in enumerate(participants):
        is_rx = node["role"] == "receiver"
        node_drop_dl = (
            float(node["drop_dl"])
            if node.get("drop_dl") is not None
            else (drop_dl if is_rx else 0.0)
        )
        node_drop_d2d = (
            float(node["drop_d2d"])
            if node.get("drop_d2d") is not None
            else (drop_d2d if is_rx else 0.0)
        )
        effective_participants.append({
            **node,
            "drop_dl": node_drop_dl,
            "drop_d2d": node_drop_d2d,
        })
        payload = {
            "config": runtime_cfg,
            "ed_index": ed_idx,
            "start_listener": True,
            "original_filename": safe_name,
            "drop_dl": node_drop_dl,
            "drop_d2d": node_drop_d2d,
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
            _cleanup_upload()
            label = node.get("label", node["role"])
            if expose_node_addr:
                msg = f"Failed to sync {label} ({node['host']}:{node['port']}): {exc}"
            else:
                msg = f"Destination/relay node '{label}' is currently unreachable."
            return jsonify({"error": msg}), 503

    # Brief pause so relay/receiver enter wait_setup() before source transmits SETUP
    time.sleep(0.45)

    session_id = random.randrange(256)
    total_chunks = max(math.ceil(max(file_size, 1) / b), 4)
    file_sha256 = compute_file_sha256(upload_path)
    custom_auth_db = app.config.get("AUTH_DB_PATH")
    db_uri_override = custom_auth_db if custom_auth_db and custom_auth_db != USERS_DB_PATH else None
    try:
        ORCH.start_tx(
            upload_path,
            safe_name,
            session_id,
            total_chunks,
            effective_participants,
            rx_node,
            initiated_by=initiated_by,
            file_bytes=file_size,
            runtime_cfg=runtime_cfg,
            file_sha256=file_sha256,
            db_uri=db_uri_override,
        )
    except Exception:
        _cleanup_upload()
        return jsonify({"error": "Failed to start broadcast transmitter."}), 500

    return jsonify({
        "status": "started",
        "filename": safe_name,
        "file_bytes": file_size,
        "total_chunks": total_chunks,
        "session_id": session_id,
        "n_ed": len(participants),
        "mode": mode,
        "driver": driver,
        "target_receiver": {
            "id": int(rx_node["id"]),
            "label": rx_node.get("label", f"Receiver {rx_node['id']}"),
        },
        "schedule": sched_info,
    }), 202


@app.post("/api/broadcast")
@role_required("admin")
def api_broadcast():
    if ORCH.is_running():
        return jsonify({"error": "Broadcast already in progress"}), 409

    if "file" not in request.files:
        return jsonify({"error": "Missing payload file"}), 400
    uploaded = request.files["file"]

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
    relays = [
        n for n in all_nodes
        if n["role"] == "relay" and bool(n.get("enabled", True)) and int(n["id"]) in selected_id_set
    ]
    rx_node, rx_err = _select_receiver(all_nodes, form.get("receiver_id"), require_explicit=False)
    if rx_err:
        return jsonify({"error": rx_err}), 400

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
    drop_dl = float(form.get("drop_dl", 0.0) or 0.0)
    drop_d2d = float(form.get("drop_d2d", 0.0) or 0.0)

    return _launch_broadcast(
        uploaded,
        runtime_cfg,
        participants,
        rx_node,
        drop_dl=drop_dl,
        drop_d2d=drop_d2d,
        initiated_by=current_user(),
        expose_node_addr=True,
    )


def _extract_flat_radio_config(cfg):
    """Return flat editable radio/protocol fields from a nested runtime_config dict."""
    p = cfg["protocol"]
    r = cfg["radio"]
    channel = int(r.get("channel", 16))
    dl_rate = str(r.get("sf_to_air_rate", {}).get(str(p.get("L", 7)), "4.8k"))
    air_rate_num = dl_rate.rstrip("k")
    return {
        "driver": r.get("driver", "sim"),
        "freq_band": _CHANNEL_TO_BAND.get(channel, "IN865"),
        "tx_power": int(r.get("tx_power_dbm", 22)),
        "air_rate": air_rate_num,
        "duty_cycle": float(p.get("duty_cycle_percent", 1.0)),
        "chunk_size": int(p.get("fragment_bytes_b", 50)),
        "mode": p.get("mode", "d2d"),
        "sf_d2d": int(p.get("SF_D2D", 10)),
        "initial_sf": int(p.get("L", 7)),
    }


def _validate_and_build_source_config(body):
    """Validate Source-editable LoRa/D2D settings while locking Admin-owned driver & nodes."""
    if not isinstance(body, dict):
        return None, None, "Invalid JSON request body."

    current_cfg = _load_admin_runtime_config()
    flat = _extract_flat_radio_config(current_cfg)

    freq_band = str(body.get("freq_band", flat["freq_band"])).strip().upper()
    if freq_band not in BAND_CHANNELS:
        return None, None, f"Invalid freq_band '{freq_band}'. Allowed: {', '.join(BAND_CHANNELS)}."

    try:
        raw_pwr = body.get("tx_power", flat["tx_power"])
        if isinstance(raw_pwr, bool):
            raise ValueError("bool")
        tx_power = int(raw_pwr)
    except (TypeError, ValueError):
        return None, None, "tx_power must be an integer."
    if tx_power not in POWER_MAP:
        return None, None, "Invalid tx_power. Allowed: 22, 17, 14, 13, 10 dBm."

    air_rate_raw = str(body.get("air_rate", flat["air_rate"])).strip().lower().rstrip("k")
    if air_rate_raw not in AIR_RATE_STR:
        return None, None, f"Invalid air_rate '{air_rate_raw}'. Allowed: {', '.join(AIR_RATE_STR)}."

    try:
        raw_dc = body.get("duty_cycle", flat["duty_cycle"])
        if isinstance(raw_dc, bool):
            raise ValueError("bool")
        duty_cycle = float(raw_dc)
    except (TypeError, ValueError):
        return None, None, "duty_cycle must be a number."
    if not (0.5 <= duty_cycle <= 100.0):
        return None, None, "duty_cycle must be between 0.5 and 100.0%."

    try:
        raw_cs = body.get("chunk_size", flat["chunk_size"])
        if isinstance(raw_cs, bool):
            raise ValueError("bool")
        chunk_size = int(raw_cs)
    except (TypeError, ValueError):
        return None, None, "chunk_size must be an integer."
    if not (16 <= chunk_size <= 240):
        return None, None, "chunk_size must be between 16 and 240 bytes."

    mode = str(body.get("mode", flat["mode"])).strip().lower()
    if mode not in ("d2d", "ack"):
        return None, None, "mode must be 'd2d' or 'ack'."

    try:
        raw_sf_d2d = body.get("sf_d2d", flat["sf_d2d"])
        if isinstance(raw_sf_d2d, bool):
            raise ValueError("bool")
        sf_d2d = int(raw_sf_d2d)
    except (TypeError, ValueError):
        return None, None, "sf_d2d must be an integer."
    if not (7 <= sf_d2d <= 12):
        return None, None, "sf_d2d must be between 7 and 12."

    try:
        raw_init_sf = body.get("initial_sf", flat["initial_sf"])
        if isinstance(raw_init_sf, bool):
            raise ValueError("bool")
        initial_sf = int(raw_init_sf)
    except (TypeError, ValueError):
        return None, None, "initial_sf must be an integer."
    if not (7 <= initial_sf <= 12):
        return None, None, "initial_sf must be between 7 and 12."

    try:
        file_bytes = int(body.get("file_bytes", 5120) or 5120)
    except (TypeError, ValueError):
        file_bytes = 5120
    file_bytes = max(1, file_bytes)

    all_nodes = ORCH.nodes_cfg.get("nodes", [])
    enabled_relays = [n for n in all_nodes if n["role"] == "relay" and bool(n.get("enabled", True))]
    n_ed = max(1, len(enabled_relays) + 1)

    # Lock driver to Admin's active nodes_cfg driver so Source cannot switch hardware/sim.
    active_driver = ORCH.nodes_cfg.get("driver", "sim")
    new_cfg = build_runtime_config({
        "freq_band": freq_band,
        "tx_power": tx_power,
        "air_rate": air_rate_raw,
        "duty_cycle": duty_cycle,
        "chunk_size": chunk_size,
        "mode": mode,
        "sf_d2d": sf_d2d,
        "initial_sf": initial_sf,
        "n_ed": n_ed,
        "driver": active_driver,
    })
    # Preserve Admin-managed non-editable radio/sim fields (uart_device, sim loss, etc.)
    new_cfg["radio"]["uart_device"] = current_cfg["radio"].get("uart_device", new_cfg["radio"]["uart_device"])
    new_cfg["sim"] = copy.deepcopy(current_cfg.get("sim", new_cfg["sim"]))

    sched = preview_schedule(new_cfg, file_bytes=file_bytes)
    if mode == "d2d" and sched["d2d_slots_S"] < 1:
        return None, None, (
            f"Duty cycle ({duty_cycle}%) leaves S_D2D = 0 slots at {sched['dl_rate']}. "
            "Lower the duty cycle or increase the air rate for D2D cooperation."
        )
    return new_cfg, sched, None


@app.get("/api/source/config")
@role_required("source")
def api_source_get_config():
    cfg = _load_admin_runtime_config()
    flat = _extract_flat_radio_config(cfg)
    sched = preview_schedule(cfg, file_bytes=5120)
    return jsonify({
        "config": flat,
        "radio_profile": _summarize_radio_profile(cfg),
        "preview": sched,
    }), 200


@app.route("/api/source/config", methods=["POST", "PUT"])
@role_required("source")
def api_source_save_config():
    if ORCH.is_running():
        return jsonify({"error": "Cannot modify LoRa configuration while a broadcast is in progress."}), 409
    body = request.get_json(silent=True)
    new_cfg, sched, err = _validate_and_build_source_config(body)
    if err:
        return jsonify({"error": err}), 400
    actor = current_user()
    save_radio_config_to_db(new_cfg, updated_by_user_id=actor["id"] if actor else None)
    if RUNTIME_CONFIG_PATH != _DEFAULT_RUNTIME_CONFIG_PATH:
        with open(RUNTIME_CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(new_cfg, f, indent=2)
    return jsonify({
        "status": "saved",
        "config": _extract_flat_radio_config(new_cfg),
        "radio_profile": _summarize_radio_profile(new_cfg),
        "preview": sched,
    }), 200


@app.post("/api/source/config/preview")
@role_required("source")
def api_source_preview_config():
    body = request.get_json(silent=True)
    new_cfg, sched, err = _validate_and_build_source_config(body)
    if err:
        return jsonify({"error": err}), 400
    return jsonify({
        "config": _extract_flat_radio_config(new_cfg),
        "radio_profile": _summarize_radio_profile(new_cfg),
        "preview": sched,
    }), 200


@app.get("/api/source/receivers")
@role_required("source")
def api_source_receivers():
    cfg = ORCH.nodes_cfg
    driver = cfg.get("driver", "sim")
    tx_ready, tx_err = _probe_tx_ready(driver)
    all_nodes = cfg.get("nodes", [])
    enabled_relays = [n for n in all_nodes if n["role"] == "relay" and bool(n.get("enabled", True))]
    enabled_receivers = [n for n in all_nodes if n["role"] == "receiver" and bool(n.get("enabled", True))]

    receivers = _ping_nodes_parallel(enabled_receivers, driver, include_addr=False)

    admin_cfg = _load_admin_runtime_config()
    payload = {
        "driver": driver,
        "tx_ready": tx_ready,
        "tx_busy": ORCH.is_running(),
        "active_relays_count": len(enabled_relays),
        "radio_profile": _summarize_radio_profile(admin_cfg),
        "receivers": receivers,
    }
    if tx_err:
        payload["tx_error"] = tx_err
    return jsonify(payload), 200


@app.post("/api/source/broadcast")
@role_required("source")
def api_source_broadcast():
    if ORCH.is_running():
        return jsonify({"error": "Broadcast already in progress"}), 409

    if "file" not in request.files:
        return jsonify({"error": "Missing payload file"}), 400
    uploaded = request.files["file"]

    all_nodes = ORCH.nodes_cfg.get("nodes", [])
    rx_node, rx_err = _select_receiver(all_nodes, request.form.get("receiver_id"), require_explicit=True)
    if rx_err:
        return jsonify({"error": rx_err}), 400

    # Strictly inherit Admin-configured settings & enabled relays; ignore all client overrides.
    enabled_relays = [n for n in all_nodes if n["role"] == "relay" and bool(n.get("enabled", True))]
    participants = enabled_relays + [rx_node]

    runtime_cfg = _load_admin_runtime_config()
    runtime_cfg["protocol"]["N_ED"] = len(participants)
    if len(enabled_relays) == 0 and runtime_cfg["protocol"].get("mode") == "d2d":
        runtime_cfg["protocol"]["mode"] = "ack"

    return _launch_broadcast(
        uploaded,
        runtime_cfg,
        participants,
        rx_node,
        drop_dl=0.0,
        drop_d2d=0.0,
        initiated_by=current_user(),
        expose_node_addr=False,
    )


@app.get("/api/source/status")
@role_required("source")
def api_source_status():
    user = current_user()
    running = ORCH.is_running()
    with ORCH.lock:
        owner = ORCH.initiated_by
        is_owner = owner is not None and owner.get("id") == user["id"]
        if not is_owner:
            if running:
                return jsonify({
                    "status": "busy",
                    "phase": "BUSY",
                    "progress": 0,
                    "busy_by_other": True,
                    "is_own_broadcast": False,
                    "can_stop": False,
                }), 200
            return jsonify({
                "status": "idle",
                "phase": "IDLE",
                "progress": 0,
                "busy_by_other": False,
                "is_own_broadcast": False,
                "can_stop": False,
            }), 200

        return jsonify({
            "status": ORCH.status,
            "phase": ORCH.phase,
            "progress": ORCH.progress,
            "filename": ORCH.filename,
            "file_bytes": ORCH.file_bytes,
            "session_id": ORCH.session_id,
            "acks": ORCH.acks,
            "total_acks": ORCH.total_acks,
            "target_receiver": ORCH.target_receiver,
            "initiated_by": owner.get("username"),
            "started_at": ORCH.started_at,
            "completed_at": ORCH.completed_at,
            "error_message": ORCH.error_message,
            "busy_by_other": False,
            "is_own_broadcast": True,
            "can_stop": running,
        }), 200


@app.post("/api/source/stop")
@role_required("source")
def api_source_stop():
    user = current_user()
    if not ORCH.is_running():
        return jsonify({"status": "idle", "message": "No active broadcast to stop."}), 200
    with ORCH.lock:
        owner = ORCH.initiated_by
        is_owner = owner is not None and owner.get("id") == user["id"]
    if not is_owner:
        return jsonify({"error": "Forbidden: you can only stop a broadcast that you started."}), 403
    ORCH.stop_all_sessions()
    return jsonify({"status": "stopped"}), 200


def _parse_node_telemetry(logs, node_cfg=None):
    """Parse genuinely emitted per-node telemetry from relay_pi.py / receiver_pi.py stdout logs."""
    node_cfg = node_cfg or {}
    session_id = None
    current_superslot = None
    symbols_received = 0
    symbols_total_k = 0
    d2d_heard = 0
    d2d_sent = 0
    acks_sent = 0
    decoded_batches = set()
    total_batches = 0
    sha_prefix_ok = None
    errors = []

    for line in logs or []:
        if not isinstance(line, str):
            continue
        if "[AGENT ERROR]" in line:
            errors.append(line.strip())
        if m_setup := _RE_RX_SETUP.search(line):
            session_id = int(m_setup.group(1))
        elif m_sup := _RE_RX_SUPERSLOT.search(line):
            current_superslot = int(m_sup.group(1))
            syms = [int(x.strip()) for x in m_sup.group(2).split(",") if x.strip()]
            ks = [int(x.strip()) for x in m_sup.group(3).split(",") if x.strip()]
            if syms:
                symbols_received = sum(syms)
            if ks:
                symbols_total_k = sum(ks)
                total_batches = len(ks)
            d2d_heard = int(m_sup.group(4))
        elif m_dec := _RE_RX_DECODED.search(line):
            bt = int(m_dec.group(1))
            decoded_batches.add(bt)
            total_batches = max(total_batches, bt + 1)
            current_superslot = int(m_dec.group(3))
            symbols_received = max(symbols_received, int(m_dec.group(4)))
        elif m_wr := _RE_RX_WRITTEN.search(line):
            sha_prefix_ok = m_wr.group(2) == "OK"
        elif m_tx := _RE_RX_TX_SENT.search(line):
            if m_tx.group(1) == "ACK":
                acks_sent += 1
            else:
                d2d_sent += 1

    return {
        "session_id": session_id,
        "current_superslot": current_superslot,
        "symbols_received": symbols_received,
        "symbols_total_k": symbols_total_k,
        "decoded_batches": len(decoded_batches),
        "total_batches": total_batches,
        "d2d_sent": d2d_sent,
        "acks_sent": acks_sent,
        "d2d_heard": d2d_heard,
        "sha_prefix_ok": sha_prefix_ok,
        "drop_dl": float(node_cfg.get("drop_dl", 0.0) or 0.0),
        "drop_d2d": float(node_cfg.get("drop_d2d", 0.0) or 0.0),
        "errors": errors,
    }


@app.get("/api/logs")
@role_required("admin")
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
        with ThreadPoolExecutor(max_workers=min(16, len(participants))) as pool:
            for node, data in pool.map(_fetch_node_log, participants):
                if not data:
                    continue
                raw_node_logs = data.get("logs", [])
                node_logs[str(node["id"])] = {
                    "label": node.get("label", node["role"]),
                    "role": node["role"],
                    "status": data.get("status"),
                    "ed_index": data.get("ed_index"),
                    "sha_ok": data.get("sha_ok"),
                    "file_ready": data.get("file_ready", False),
                    "logs": raw_node_logs,
                    "telemetry": _parse_node_telemetry(raw_node_logs, node),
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
@role_required("admin")
def api_stop():
    ORCH.stop_all_sessions()
    return jsonify({"status": "stopped"}), 200


def _proxy_receiver_download(rx_node, *, expose_node_addr=True):
    """Stream the completed received file from a Receiver node agent."""
    try:
        upstream = requests.get(_node_url(rx_node, "/received_file"), stream=True, timeout=10.0)
    except requests.RequestException as exc:
        if expose_node_addr:
            return jsonify({"error": f"Receiver unreachable: {exc}"}), 502
        return jsonify({"error": "Receiver node is currently unreachable."}), 502

    if upstream.status_code != 200:
        if upstream.status_code == 409:
            return jsonify({"error": "Received file failed SHA-256 verification and cannot be downloaded."}), 409
        if upstream.status_code >= 500:
            return jsonify({"error": "Receiver node returned an error while downloading the file."}), 502
        return jsonify({"error": "No completed file available on Receiver"}), upstream.status_code

    headers = {}
    if "Content-Disposition" in upstream.headers:
        headers["Content-Disposition"] = upstream.headers["Content-Disposition"]
    else:
        fname = secure_filename(ORCH.filename or "") or "received_update.bin"
        headers["Content-Disposition"] = f'attachment; filename="{fname}"'

    return Response(
        stream_with_context(upstream.iter_content(chunk_size=8192)),
        status=200,
        content_type=upstream.headers.get("Content-Type", "application/octet-stream"),
        headers=headers,
    )


def _resolve_receiver_for_portal(receiver_id_raw=None):
    """Resolve and validate an enabled receiver node for Receiver Portal APIs."""
    all_nodes = ORCH.nodes_cfg.get("nodes", [])
    enabled_receivers = [
        n for n in all_nodes if n["role"] == "receiver" and bool(n.get("enabled", True))
    ]
    if receiver_id_raw is not None and str(receiver_id_raw).strip() != "":
        rx_node, err = _select_receiver(all_nodes, receiver_id_raw, require_explicit=True)
        if err:
            return None, enabled_receivers, err, 400
        return rx_node, enabled_receivers, None, 200

    if not enabled_receivers:
        return None, [], "No enabled receiver node configured.", 404

    with ORCH.lock:
        active_rx = ORCH.rx_node
    if active_rx:
        for node in enabled_receivers:
            if int(node["id"]) == int(active_rx["id"]):
                return node, enabled_receivers, None, 200
    return enabled_receivers[0], enabled_receivers, None, 200


def _sanitize_receiver_log_line(line):
    """Strip internal filesystem paths from receiver_pi.py log lines."""
    clean = _RE_RX_WRITTEN.sub(
        lambda m: (
            f"update written to {re.split(r'[\\\\/]', m.group(1).strip())[-1]}, "
            f"SHA-256 check {m.group(2)}"
        ),
        line,
    )
    clean = _RE_RX_LOGS_DIR.sub("", clean).rstrip()
    return clean


def _parse_receiver_telemetry(logs, agent_data, orch_meta=None):
    """Extract safe reception progress, file details, and SHA-256 status from receiver logs."""
    orch_meta = orch_meta or {}
    session_id = None
    setup_bytes = None
    current_superslot = None
    symbols_received = 0
    symbols_total_k = 0
    d2d_heard = 0
    d2d_sent = 0
    acks_sent = 0
    total_batches = 0
    decoded_batches = set()
    parsed_sha_ok = None
    sanitized_logs = []

    for line in logs or []:
        if not isinstance(line, str):
            continue
        sanitized_logs.append(_sanitize_receiver_log_line(line))
        if m_setup := _RE_RX_SETUP.search(line):
            session_id = int(m_setup.group(1))
            setup_bytes = int(m_setup.group(2))
        elif m_sup := _RE_RX_SUPERSLOT.search(line):
            current_superslot = int(m_sup.group(1))
            syms = [int(x.strip()) for x in m_sup.group(2).split(",") if x.strip()]
            ks = [int(x.strip()) for x in m_sup.group(3).split(",") if x.strip()]
            if syms:
                symbols_received = sum(syms)
            if ks:
                symbols_total_k = sum(ks)
                total_batches = len(ks)
            d2d_heard = int(m_sup.group(4))
        elif m_dec := _RE_RX_DECODED.search(line):
            bt = int(m_dec.group(1))
            decoded_batches.add(bt)
            total_batches = max(total_batches, bt + 1)
            current_superslot = int(m_dec.group(3))
            syms_used = int(m_dec.group(4))
            symbols_received = max(symbols_received, syms_used)
        elif m_wr := _RE_RX_WRITTEN.search(line):
            parsed_sha_ok = m_wr.group(2) == "OK"
        elif m_tx := _RE_RX_TX_SENT.search(line):
            if m_tx.group(1) == "ACK":
                acks_sent += 1
            else:
                d2d_sent += 1

    agent_status = (agent_data or {}).get("status", "idle")
    file_ready = bool((agent_data or {}).get("file_ready", False))
    sha_ok = (agent_data or {}).get("sha_ok")
    if sha_ok is None:
        sha_ok = parsed_sha_ok

    if sha_ok is True:
        sha256_status = "OK"
    elif sha_ok is False:
        sha256_status = "FAILED"
    else:
        sha256_status = "PENDING"

    raw_name = (agent_data or {}).get("original_filename") or orch_meta.get("filename")
    if raw_name:
        filename = os.path.basename(str(raw_name))
    elif file_ready and session_id is not None:
        filename = f"update_session{session_id}_receiver.bin"
    else:
        filename = None

    file_bytes = (agent_data or {}).get("file_size")
    if file_bytes is None:
        file_bytes = setup_bytes if setup_bytes is not None else orch_meta.get("file_bytes")
    if session_id is None:
        session_id = orch_meta.get("session_id")

    decoded_count = len(decoded_batches)
    if file_ready or agent_status == "complete" or (total_batches > 0 and decoded_count >= total_batches):
        progress_pct = 100
    elif symbols_total_k > 0:
        progress_pct = min(95, int(round(100.0 * symbols_received / symbols_total_k)))
    elif session_id is not None and agent_status == "running":
        progress_pct = 5
    else:
        progress_pct = 0

    if file_ready or agent_status == "complete":
        rx_status = "complete"
    elif agent_status == "error":
        rx_status = "error"
    elif agent_status == "running":
        rx_status = "receiving" if (session_id is not None or symbols_received > 0) else "listening"
    else:
        rx_status = "idle"

    return {
        "status": rx_status,
        "filename": filename,
        "file_bytes": int(file_bytes) if file_bytes is not None else None,
        "session_id": int(session_id) if session_id is not None else None,
        "current_superslot": current_superslot,
        "symbols_received": symbols_received,
        "symbols_total_k": symbols_total_k,
        "d2d_heard": d2d_heard,
        "d2d_sent": d2d_sent,
        "acks_sent": acks_sent,
        "decoded_batches": decoded_count,
        "total_batches": total_batches if total_batches > 0 else (1 if session_id is not None else 0),
        "progress_pct": progress_pct,
        "file_ready": file_ready,
        "sha_ok": sha_ok,
        "sha256_status": sha256_status,
        "file_mtime": (agent_data or {}).get("file_mtime"),
        "logs": sanitized_logs[-100:],
    }


@app.get("/api/receiver/status")
@role_required("receiver")
def api_receiver_status():
    rx_node, enabled_receivers, err, err_code = _resolve_receiver_for_portal(
        request.args.get("receiver_id")
    )
    if err:
        return jsonify({"error": err}), err_code

    driver = ORCH.nodes_cfg.get("driver", "sim")
    safe_receivers = [
        {"id": int(n["id"]), "label": n.get("label", f"Receiver {n['id']}")}
        for n in enabled_receivers
    ]
    selected_meta = {
        "id": int(rx_node["id"]),
        "label": rx_node.get("label", f"Receiver {rx_node['id']}"),
    }

    online = False
    lora_ready = False
    busy = False
    node_error = None
    try:
        ping_resp = requests.get(_node_url(rx_node, "/ping"), params={"driver": driver}, timeout=1.5)
        if ping_resp.status_code == 200:
            pdata = ping_resp.json()
            online = bool(pdata.get("online", True))
            lora_ready = bool(pdata.get("lora_ready", False))
            busy = bool(pdata.get("busy", False))
            if pdata.get("error"):
                node_error = str(pdata["error"])
        else:
            node_error = f"Receiver health check failed (HTTP {ping_resp.status_code})."
    except requests.RequestException:
        node_error = "Receiver node is currently unreachable."

    agent_data = {}
    if online:
        try:
            logs_resp = requests.get(_node_url(rx_node, "/logs"), timeout=1.5)
            if logs_resp.status_code == 200:
                agent_data = logs_resp.json() or {}
        except requests.RequestException:
            online = False
            lora_ready = False
            node_error = "Receiver node is currently unreachable."

    orch_meta = {}
    with ORCH.lock:
        if ORCH.rx_node and int(ORCH.rx_node["id"]) == int(rx_node["id"]):
            orch_meta = {
                "filename": ORCH.filename,
                "file_bytes": ORCH.file_bytes if ORCH.file_bytes else None,
                "session_id": ORCH.session_id,
            }

    telemetry = _parse_receiver_telemetry(agent_data.get("logs", []), agent_data, orch_meta)
    if not online:
        telemetry["status"] = "offline"

    payload = {
        "driver": driver,
        "receiver": selected_meta,
        "receivers": safe_receivers,
        "online": online,
        "lora_ready": lora_ready,
        "busy": busy,
        **telemetry,
    }
    if node_error:
        payload["error"] = node_error
    return jsonify(payload), 200


@app.get("/api/receiver/files")
@role_required("receiver")
def api_receiver_files():
    rx_node, enabled_receivers, err, err_code = _resolve_receiver_for_portal(
        request.args.get("receiver_id")
    )
    if err:
        return jsonify({"error": err}), err_code

    try:
        logs_resp = requests.get(_node_url(rx_node, "/logs"), timeout=2.0)
        if logs_resp.status_code != 200:
            return jsonify({"error": "Failed to query files from receiver node."}), 502
        agent_data = logs_resp.json() or {}
    except requests.RequestException:
        return jsonify({"error": "Receiver node is currently unreachable."}), 502

    orch_meta = {}
    with ORCH.lock:
        if ORCH.rx_node and int(ORCH.rx_node["id"]) == int(rx_node["id"]):
            orch_meta = {
                "filename": ORCH.filename,
                "file_bytes": ORCH.file_bytes if ORCH.file_bytes else None,
                "session_id": ORCH.session_id,
            }

    telemetry = _parse_receiver_telemetry(agent_data.get("logs", []), agent_data, orch_meta)
    rx_id = int(rx_node["id"])
    rx_label = rx_node.get("label", f"Receiver {rx_id}")
    files = []
    if telemetry["file_ready"]:
        files.append({
            "receiver_id": rx_id,
            "receiver_label": rx_label,
            "filename": telemetry["filename"] or "received_update.bin",
            "file_bytes": telemetry["file_bytes"],
            "session_id": telemetry["session_id"],
            "sha_ok": telemetry["sha_ok"],
            "sha256_status": telemetry["sha256_status"],
            "received_at": telemetry["file_mtime"],
            "download_url": f"/api/receiver/download?receiver_id={rx_id}",
        })

    return jsonify({
        "receiver": {"id": rx_id, "label": rx_label},
        "receivers": [
            {"id": int(n["id"]), "label": n.get("label", f"Receiver {n['id']}")}
            for n in enabled_receivers
        ],
        "files": files,
    }), 200


@app.get("/api/receiver/download")
@role_required("receiver")
def api_receiver_download():
    rx_node, _enabled, err, err_code = _resolve_receiver_for_portal(
        request.args.get("receiver_id")
    )
    if err:
        return jsonify({"error": err}), err_code

    try:
        logs_resp = requests.get(_node_url(rx_node, "/logs"), timeout=2.0)
        if logs_resp.status_code != 200:
            return jsonify({"error": "Failed to verify file status on receiver node."}), 502
        agent_data = logs_resp.json() or {}
    except requests.RequestException:
        return jsonify({"error": "Receiver node is currently unreachable."}), 502

    telemetry = _parse_receiver_telemetry(agent_data.get("logs", []), agent_data)
    if not telemetry["file_ready"]:
        return jsonify({"error": "No completed file available on Receiver"}), 404
    if telemetry["sha_ok"] is False:
        return jsonify({"error": "Received file failed SHA-256 verification and cannot be downloaded."}), 409

    return _proxy_receiver_download(rx_node, expose_node_addr=False)


@app.get("/api/download")
@role_required("admin")
def api_download():
    rx_node = ORCH.rx_node
    if not rx_node:
        receivers = [n for n in ORCH.nodes_cfg.get("nodes", []) if n["role"] == "receiver"]
        if not receivers:
            return jsonify({"error": "No receiver node configured"}), 404
        rx_node = receivers[0]
    return _proxy_receiver_download(rx_node, expose_node_addr=True)


def _parse_history_query_args():
    """Parse pagination and status/date filter query parameters safely."""
    status = request.args.get("status")
    date_from = request.args.get("date_from")
    date_to = request.args.get("date_to")
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 10))
    except (TypeError, ValueError):
        return None, "page and per_page must be valid integers."
    if page < 1 or not (1 <= per_page <= 50):
        return None, "page must be >= 1 and per_page must be between 1 and 50."
    return {
        "status": status,
        "date_from": date_from,
        "date_to": date_to,
        "page": page,
        "per_page": per_page,
    }, None


def _active_history_db_uri():
    custom_auth_db = app.config.get("AUTH_DB_PATH")
    db_uri = custom_auth_db if custom_auth_db and custom_auth_db != USERS_DB_PATH else None
    ORCH._attempt_startup_stale_recovery(db_uri=db_uri)
    return db_uri


@app.get("/api/admin/history")
@role_required("admin")
def api_admin_history():
    q, err = _parse_history_query_args()
    if err:
        return jsonify({"error": err}), 400
    try:
        payload = list_broadcast_history(
            role_scope="admin",
            db_uri=_active_history_db_uri(),
            **q,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(payload), 200


@app.get("/api/admin/history/<session_uuid>")
@role_required("admin")
def api_admin_history_detail(session_uuid):
    item = get_broadcast_history_detail(
        session_uuid,
        role_scope="admin",
        db_uri=_active_history_db_uri(),
    )
    if item is None:
        return jsonify({"error": "Broadcast session not found."}), 404
    return jsonify({"session": item}), 200


@app.get("/api/source/history")
@role_required("source")
def api_source_history():
    q, err = _parse_history_query_args()
    if err:
        return jsonify({"error": err}), 400
    user = current_user()
    try:
        payload = list_broadcast_history(
            role_scope="source",
            user_id=user["id"],
            db_uri=_active_history_db_uri(),
            **q,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(payload), 200


@app.get("/api/source/history/<session_uuid>")
@role_required("source")
def api_source_history_detail(session_uuid):
    user = current_user()
    item = get_broadcast_history_detail(
        session_uuid,
        role_scope="source",
        user_id=user["id"],
        db_uri=_active_history_db_uri(),
    )
    if item is None:
        return jsonify({"error": "Broadcast session not found."}), 404
    return jsonify({"session": item}), 200


@app.get("/api/receiver/history")
@role_required("receiver")
def api_receiver_history():
    q, err = _parse_history_query_args()
    if err:
        return jsonify({"error": err}), 400
    rx_node, _enabled_rxs, rx_err, status_code = _resolve_receiver_for_portal(
        request.args.get("receiver_id")
    )
    if rx_err:
        return jsonify({"error": rx_err}), status_code
    try:
        payload = list_broadcast_history(
            role_scope="receiver",
            receiver_node_id=int(rx_node["id"]),
            db_uri=_active_history_db_uri(),
            **q,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(payload), 200


@app.get("/api/receiver/history/<session_uuid>")
@role_required("receiver")
def api_receiver_history_detail(session_uuid):
    rx_node, _enabled_rxs, rx_err, status_code = _resolve_receiver_for_portal(
        request.args.get("receiver_id")
    )
    if rx_err:
        return jsonify({"error": rx_err}), status_code
    item = get_broadcast_history_detail(
        session_uuid,
        role_scope="receiver",
        receiver_node_id=int(rx_node["id"]),
        db_uri=_active_history_db_uri(),
    )
    if item is None:
        return jsonify({"error": "Broadcast session not found."}), 404
    return jsonify({"session": item}), 200


DEMO_SANDBOX = DemoSandboxManager()
DEMO_MAX_UPLOAD_BYTES = 256 * 1024  # 256 KB cap for simulated demo uploads


def _read_demo_upload_bounded(uploaded):
    """Read at most DEMO_MAX_UPLOAD_BYTES + 1 bytes without buffering oversized files."""
    raw = uploaded.stream.read(DEMO_MAX_UPLOAD_BYTES + 1)
    if len(raw) > DEMO_MAX_UPLOAD_BYTES:
        return None, f"Demo upload exceeds the {DEMO_MAX_UPLOAD_BYTES // 1024} KB simulated file size limit.", 413
    return raw, None, 200


def _demo_sid():
    user = current_user() or {}
    return user.get("demo_sid", "default")


@app.get("/api/demo/profile")
@demo_role_required("admin", "source", "receiver")
def api_demo_profile():
    user = current_user()
    return jsonify({
        "profile": DEMO_SANDBOX.get_profile(_demo_sid(), user["role"]),
        "demo_mode": True,
    }), 200


@app.route("/api/demo/profile/password", methods=["POST", "PUT"])
@demo_role_required("admin", "source", "receiver")
def api_demo_profile_change_password():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    user = current_user()
    current_pw = body.get("current_password")
    new_pw = body.get("new_password")
    confirm_pw = (
        body["confirm_password"]
        if "confirm_password" in body
        else body.get("password_confirm")
    )
    try:
        payload = DEMO_SANDBOX.change_profile_password(
            _demo_sid(),
            user["role"],
            current_password=current_pw,
            new_password=new_pw,
            password_confirm=confirm_pw,
        )
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except (InvalidPasswordError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(payload), 200


@app.get("/api/demo/admin/users")
@demo_role_required("admin")
def api_demo_admin_list_users():
    return jsonify({
        "users": DEMO_SANDBOX.list_users(_demo_sid()),
        "current_user_id": 1,
        "demo_mode": True,
    }), 200


@app.post("/api/demo/admin/users")
@demo_role_required("admin")
def api_demo_admin_create_user():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400
    username = body.get("username", "")
    password = body.get("password", "")
    role = (body.get("role") or "").strip().lower()
    pw_confirm = body.get("password_confirm") if "password_confirm" in body else None
    if "password_confirm" in body and pw_confirm is None:
        pw_confirm = ""
    try:
        created = DEMO_SANDBOX.create_user(
            _demo_sid(), username=username, password=password, role=role, password_confirm=pw_confirm
        )
    except DuplicateUserError as exc:
        return jsonify({"error": str(exc)}), 409
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "created", "user": created, "demo_mode": True}), 201


@app.route("/api/demo/admin/users/<int:user_id>", methods=["PUT", "PATCH"])
@demo_role_required("admin")
def api_demo_admin_update_user(user_id):
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400
    allowed_fields = ("username", "role", "is_active", "password")
    if not any(k in body for k in allowed_fields):
        return jsonify({"error": "No valid update fields provided."}), 400
    username = body["username"] if "username" in body else None
    role = (
        (body["role"] or "").strip().lower()
        if "role" in body and isinstance(body["role"], str)
        else (body["role"] if "role" in body else None)
    )
    is_active = body["is_active"] if "is_active" in body else None
    password = body["password"] if "password" in body else None
    pw_confirm = body.get("password_confirm") if "password_confirm" in body else None
    if "password_confirm" in body and pw_confirm is None:
        pw_confirm = ""
    try:
        updated = DEMO_SANDBOX.update_user(
            _demo_sid(),
            user_id,
            username=username,
            role=role,
            is_active=is_active,
            password=password,
            password_confirm=pw_confirm,
        )
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except DuplicateUserError as exc:
        return jsonify({"error": str(exc)}), 409
    except (AccountConstraintError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "updated", "user": updated, "demo_mode": True}), 200


@app.get("/api/demo/nodes")
@demo_role_required("admin")
def api_demo_nodes():
    return jsonify(DEMO_SANDBOX.get_nodes(_demo_sid())), 200


@app.route("/api/demo/nodes", methods=["POST", "PUT"])
@demo_role_required("admin")
def api_demo_update_nodes():
    body = request.get_json(silent=True) or {}
    return jsonify(DEMO_SANDBOX.update_nodes(_demo_sid(), body)), 200


@app.post("/api/demo/sim/start")
@demo_role_required("admin")
def api_demo_sim_start():
    return jsonify(DEMO_SANDBOX.set_sim_running(_demo_sid(), True)), 200


@app.post("/api/demo/sim/stop")
@demo_role_required("admin")
def api_demo_sim_stop():
    return jsonify(DEMO_SANDBOX.set_sim_running(_demo_sid(), False)), 200


@app.post("/api/demo/preview")
@demo_role_required("admin")
def api_demo_preview():
    body = request.get_json(silent=True) or {}
    cfg = build_runtime_config(body)
    file_bytes = int(body.get("file_bytes", 5120) or 5120)
    info = preview_schedule(cfg, file_bytes=file_bytes)
    info["demo_mode"] = True
    return jsonify(info), 200


@app.get("/api/demo/config")
@demo_role_required("admin")
def api_demo_admin_get_config():
    return jsonify(DEMO_SANDBOX.get_source_config(_demo_sid())), 200


@app.route("/api/demo/config", methods=["POST", "PUT"])
@demo_role_required("admin")
def api_demo_admin_save_config():
    if DEMO_SANDBOX.is_running(_demo_sid()):
        return jsonify({"error": "Cannot modify LoRa configuration while a broadcast is in progress."}), 409
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400
    payload, err = DEMO_SANDBOX.save_source_config(_demo_sid(), body)
    if err:
        return jsonify({"error": err}), 400
    return jsonify(payload), 200


@app.post("/api/demo/broadcast")
@demo_role_required("admin")
def api_demo_broadcast():
    uploaded = request.files.get("file")
    if uploaded and uploaded.filename:
        raw, err, code = _read_demo_upload_bounded(uploaded)
        if err:
            return jsonify({"error": err}), code
        if len(raw) == 0:
            return jsonify({"error": "Uploaded file is empty."}), 400
        fname = secure_filename(uploaded.filename) or "demo_payload.bin"
        fbytes = len(raw)
    else:
        fname = "firmware_v2.4.bin"
        fbytes = 2458
    res, err, code = DEMO_SANDBOX.start_broadcast(
        _demo_sid(), filename=fname, file_bytes=fbytes, actor=current_user()
    )
    if err:
        return jsonify({"error": err}), code
    return jsonify(res), code


@app.post("/api/demo/stop")
@demo_role_required("admin")
def api_demo_stop():
    return jsonify(DEMO_SANDBOX.stop_broadcast(_demo_sid())), 200


@app.get("/api/demo/logs")
@demo_role_required("admin")
def api_demo_logs():
    return jsonify(DEMO_SANDBOX.get_admin_logs(_demo_sid())), 200


@app.get("/api/demo/download")
@demo_role_required("admin")
def api_demo_admin_download():
    fname, payload = DEMO_SANDBOX.get_demo_download(_demo_sid())
    if payload is None:
        return jsonify({"error": "No completed simulated file available."}), 404
    safe_name = secure_filename(fname) or "demo_sample.bin"
    return Response(
        payload,
        status=200,
        content_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-LoRaMesh-Demo-Simulated": "true",
        },
    )


@app.get("/api/demo/source/config")
@demo_role_required("source")
def api_demo_source_get_config():
    return jsonify(DEMO_SANDBOX.get_source_config(_demo_sid())), 200


@app.route("/api/demo/source/config", methods=["POST", "PUT"])
@demo_role_required("source")
def api_demo_source_save_config():
    body = request.get_json(silent=True) or {}
    payload, err = DEMO_SANDBOX.save_source_config(_demo_sid(), body)
    if err:
        return jsonify({"error": err}), 400
    return jsonify(payload), 200


@app.post("/api/demo/source/config/preview")
@demo_role_required("source")
def api_demo_source_preview_config():
    body = request.get_json(silent=True) or {}
    payload, err = DEMO_SANDBOX.preview_source_config(_demo_sid(), body)
    if err:
        return jsonify({"error": err}), 400
    return jsonify(payload), 200


@app.get("/api/demo/source/receivers")
@demo_role_required("source")
def api_demo_source_receivers():
    return jsonify(DEMO_SANDBOX.get_source_receivers(_demo_sid())), 200


@app.post("/api/demo/source/broadcast")
@demo_role_required("source")
def api_demo_source_broadcast():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "No file uploaded."}), 400
    raw, err, code = _read_demo_upload_bounded(uploaded)
    if err:
        return jsonify({"error": err}), code
    if len(raw) == 0:
        return jsonify({"error": "Uploaded file is empty."}), 400
    fname = secure_filename(uploaded.filename) or "demo_payload.bin"
    receiver_id = request.form.get("receiver_id")
    res, err, code = DEMO_SANDBOX.start_broadcast(
        _demo_sid(), filename=fname, file_bytes=len(raw), receiver_id=receiver_id, actor=current_user()
    )
    if err:
        return jsonify({"error": err}), code
    return jsonify(res), code


@app.get("/api/demo/source/status")
@demo_role_required("source")
def api_demo_source_status():
    return jsonify(DEMO_SANDBOX.get_source_status(_demo_sid())), 200


@app.post("/api/demo/source/stop")
@demo_role_required("source")
def api_demo_source_stop():
    return jsonify(DEMO_SANDBOX.stop_broadcast(_demo_sid())), 200


@app.get("/api/demo/receiver/status")
@demo_role_required("receiver")
def api_demo_receiver_status():
    return jsonify(DEMO_SANDBOX.get_receiver_status(_demo_sid())), 200


@app.get("/api/demo/receiver/files")
@demo_role_required("receiver")
def api_demo_receiver_files():
    return jsonify(DEMO_SANDBOX.get_receiver_files(_demo_sid())), 200


@app.get("/api/demo/receiver/download")
@demo_role_required("receiver")
def api_demo_receiver_download():
    fname, payload = DEMO_SANDBOX.get_demo_download(_demo_sid())
    if payload is None:
        return jsonify({"error": "No completed simulated file available."}), 404
    safe_name = secure_filename(fname) or "demo_sample.bin"
    return Response(
        payload,
        status=200,
        content_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-LoRaMesh-Demo-Simulated": "true",
        },
    )


@app.get("/api/demo/admin/history")
@demo_role_required("admin")
def api_demo_admin_history():
    q, err = _parse_history_query_args()
    if err:
        return jsonify({"error": err}), 400
    return jsonify(
        DEMO_SANDBOX.list_history(
            _demo_sid(), role_scope="admin", status=q["status"], page=q["page"], per_page=q["per_page"]
        )
    ), 200


@app.get("/api/demo/admin/history/<session_uuid>")
@demo_role_required("admin")
def api_demo_admin_history_detail(session_uuid):
    item = DEMO_SANDBOX.get_history_detail(_demo_sid(), session_uuid, role_scope="admin")
    if item is None:
        return jsonify({"error": "Broadcast session not found."}), 404
    return jsonify({"session": item, "demo_mode": True}), 200


@app.get("/api/demo/source/history")
@demo_role_required("source")
def api_demo_source_history():
    q, err = _parse_history_query_args()
    if err:
        return jsonify({"error": err}), 400
    return jsonify(
        DEMO_SANDBOX.list_history(
            _demo_sid(), role_scope="source", status=q["status"], page=q["page"], per_page=q["per_page"]
        )
    ), 200


@app.get("/api/demo/source/history/<session_uuid>")
@demo_role_required("source")
def api_demo_source_history_detail(session_uuid):
    item = DEMO_SANDBOX.get_history_detail(_demo_sid(), session_uuid, role_scope="source")
    if item is None:
        return jsonify({"error": "Broadcast session not found."}), 404
    return jsonify({"session": item, "demo_mode": True}), 200


@app.get("/api/demo/receiver/history")
@demo_role_required("receiver")
def api_demo_receiver_history():
    q, err = _parse_history_query_args()
    if err:
        return jsonify({"error": err}), 400
    return jsonify(
        DEMO_SANDBOX.list_history(
            _demo_sid(), role_scope="receiver", status=q["status"], page=q["page"], per_page=q["per_page"]
        )
    ), 200


@app.get("/api/demo/receiver/history/<session_uuid>")
@demo_role_required("receiver")
def api_demo_receiver_history_detail(session_uuid):
    item = DEMO_SANDBOX.get_history_detail(_demo_sid(), session_uuid, role_scope="receiver")
    if item is None:
        return jsonify({"error": "Broadcast session not found."}), 404
    return jsonify({"session": item, "demo_mode": True}), 200


def main():
    ap = argparse.ArgumentParser(description="LoRa D2D TX Gateway Flask Bridge")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()
    app.run(host=args.host, port=args.port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
