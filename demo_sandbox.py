"""Isolated in-memory simulation sandbox for One-Click Demo Login sessions.

Demo sessions never touch SQLite (users.db), nodes_config.json,
runtime_config.json, uploads/, logs/, Raspberry Pi node agents, or
subprocesses (source_pi.py / relay_pi.py / receiver_pi.py).
"""

import collections
import copy
from datetime import datetime, timezone
import hashlib
import math
import threading
import time
import uuid

from auth import (
    AccountConstraintError,
    DuplicateUserError,
    InvalidPasswordError,
    MANAGED_ROLES,
    MAX_PASSWORD_LENGTH,
    ROLE_HOME,
    VALID_ROLES,
    _validate_password,
    _validate_username,
)
from lora_config import AIR_RATE_STR, BAND_CHANNELS, POWER_MAP, build_runtime_config, preview_schedule

SAMPLE_DEMO_PAYLOAD = (
    b"LORAMESH_DEMO_SAMPLE_SIMULATED_FILE\n"
    b"Firmware: demo_sample_v2.4 (canned simulated download)\n"
    b"Mode: DEMO MODE - SIMULATED DATA\n"
    b"Integrity: 8-byte SHA-256 prefix check OK (simulated)\n"
)


class _DemoSessionState:
    def __init__(self):
        now_iso = datetime.now(timezone.utc).isoformat()
        self.next_user_id = 4
        self.users = [
            {
                "id": 1,
                "username": "demo_admin",
                "role": "admin",
                "is_active": True,
                "created_at": now_iso,
                "password_reset_count": 0,
                "password_updated_at": None,
            },
            {
                "id": 2,
                "username": "demo_source",
                "role": "source",
                "is_active": True,
                "created_at": now_iso,
                "password_reset_count": 0,
                "password_updated_at": None,
            },
            {
                "id": 3,
                "username": "demo_receiver",
                "role": "receiver",
                "is_active": True,
                "created_at": now_iso,
                "password_reset_count": 0,
                "password_updated_at": None,
            },
        ]
        self.driver = "sim"
        self.sim_running = True
        self.radio_cfg = {
            "driver": "sim",
            "freq_band": "IN865",
            "tx_power": 22,
            "air_rate": "4.8",
            "duty_cycle": 1.0,
            "chunk_size": 50,
            "mode": "d2d",
            "sf_d2d": 10,
            "initial_sf": 7,
        }
        self.nodes = [
            {
                "id": 1,
                "role": "relay",
                "label": "Relay Node-1 (Simulated)",
                "host": "sim-relay-1.local",
                "port": 5001,
                "enabled": True,
                "drop_dl": 0.0,
                "drop_d2d": 0.0,
                "online": True,
                "lora_ready": True,
                "busy": False,
                "sim_pid_alive": True,
            },
            {
                "id": 2,
                "role": "relay",
                "label": "Relay Node-2 (Simulated)",
                "host": "sim-relay-2.local",
                "port": 5002,
                "enabled": True,
                "drop_dl": 0.0,
                "drop_d2d": 0.0,
                "online": True,
                "lora_ready": True,
                "busy": False,
                "sim_pid_alive": True,
            },
            {
                "id": 3,
                "role": "receiver",
                "label": "Receiver Node-1 (Simulated)",
                "host": "sim-rx-1.local",
                "port": 5003,
                "enabled": True,
                "drop_dl": 0.0,
                "drop_d2d": 0.0,
                "online": True,
                "lora_ready": True,
                "busy": False,
                "sim_pid_alive": True,
            },
        ]
        self.session_id = 42
        self.status = "complete"
        self.phase = "COMPLETE"
        self.progress = 100
        self.filename = "firmware_v2.4.bin"
        self.file_bytes = len(SAMPLE_DEMO_PAYLOAD)
        self.acks = 3
        self.total_acks = 3
        self.target_receiver = {"id": 3, "label": "Receiver Node-1 (Simulated)"}
        self.initiated_by = {"id": 0, "username": "demo_source", "role": "source"}
        self.started_at = time.time() - 12.0
        self.completed_at = time.time() - 2.0
        self.error_message = None
        self.logs = [
            "[DEMO] Session #42 initialized: firmware_v2.4.bin (simulated), K=[21]",
            "[DEMO] SETUP 1/3 sent to Receiver Node-1 + 2 D2D relays",
            "[DEMO] DL n=14 acks=2/3 relays assisting via D2D",
            "[DEMO] all 3 EDs updated; broadcast COMPLETE (simulated)",
        ]
        self.rx_logs = [
            "[DEMO receiver ED2] SETUP: session 42, 108 bytes, session starts in 2.5 s",
            "[DEMO receiver ED2] superslot 16: symbols [15] / K [21], D2D heard 4",
            "[DEMO receiver ED2] batch 0 DECODED at t=8.4 s (superslot 24) from 22 symbols",
            "[DEMO receiver ED2] update written to firmware_v2.4.bin, 8-byte SHA-256 prefix check OK",
            "[DEMO receiver ED2] sent ACK n=25 superslot 0/3 batch 0 esi 10012",
        ]
        self.file_mtime = time.time() - 2.0
        self.history = [
            {
                "session_uuid": "demo-session-0000-0000-000000000042",
                "protocol_session_id": 42,
                "driver": "sim",
                "initiated_by_username": "demo_source",
                "target_receiver_label": "Receiver Node-1 (Simulated)",
                "original_filename": "firmware_v2.4.bin",
                "file_bytes": len(SAMPLE_DEMO_PAYLOAD),
                "file_sha256": hashlib.sha256(SAMPLE_DEMO_PAYLOAD).hexdigest(),
                "status": "complete",
                "phase": "COMPLETE",
                "progress": 100,
                "acks": 3,
                "total_acks": 3,
                "sha_prefix_ok": True,
                "sha_verification_method": "8-byte SHA-256 prefix check",
                "error_message": None,
                "started_at": now_iso,
                "completed_at": now_iso,
                "duration_s": 10.0,
                "participant_count": 4,
                "participants": [
                    {"ed_index": -1, "role": "source", "label": "TX Gateway (Source)", "final_status": "complete", "d2d_sent": 0, "d2d_heard": 0, "acks_sent": 0, "decoded_batches": 0, "total_batches": 0, "sha_prefix_ok": None, "error_summary": None},
                    {"ed_index": 0, "role": "relay", "label": "Relay Node-1 (Simulated)", "final_status": "complete", "d2d_sent": 2, "d2d_heard": 1, "acks_sent": 0, "decoded_batches": 1, "total_batches": 1, "sha_prefix_ok": None, "error_summary": None},
                    {"ed_index": 1, "role": "relay", "label": "Relay Node-2 (Simulated)", "final_status": "complete", "d2d_sent": 1, "d2d_heard": 2, "acks_sent": 0, "decoded_batches": 1, "total_batches": 1, "sha_prefix_ok": None, "error_summary": None},
                    {"ed_index": 2, "role": "receiver", "label": "Receiver Node-1 (Simulated)", "final_status": "complete", "d2d_sent": 0, "d2d_heard": 4, "acks_sent": 1, "decoded_batches": 1, "total_batches": 1, "sha_prefix_ok": True, "error_summary": None},
                ],
                "demo_mode": True,
            }
        ]


class DemoSandboxManager:
    """Thread-safe per-session in-memory demo state manager."""

    def __init__(self, max_sessions=64):
        self._lock = threading.Lock()
        self._sessions = collections.OrderedDict()
        self._max_sessions = max_sessions

    def _get(self, demo_sid):
        sid = str(demo_sid or "default")
        state = self._sessions.get(sid)
        if state is None:
            state = _DemoSessionState()
            self._sessions[sid] = state
            while len(self._sessions) > self._max_sessions:
                self._sessions.popitem(last=False)
        else:
            self._sessions.move_to_end(sid)
        return state

    def drop(self, demo_sid):
        with self._lock:
            self._sessions.pop(str(demo_sid or ""), None)

    # --- Profile (Simulated) ---
    def get_profile(self, demo_sid, role):
        with self._lock:
            st = self._get(demo_sid)
            target = next((u for u in st.users if u["role"] == role), None)
            if target is None:
                raise LookupError("Demo profile not found.")
            return {
                "id": target["id"],
                "username": target["username"],
                "role": target["role"],
                "is_active": bool(target["is_active"]),
                "created_at": target["created_at"],
                "password_reset_count": int(target.get("password_reset_count", 0)),
                "password_updated_at": target.get("password_updated_at"),
                "portal": ROLE_HOME.get(target["role"], "/"),
                "demo_mode": True,
            }

    def change_profile_password(
        self,
        demo_sid,
        role,
        current_password,
        new_password,
        password_confirm=None,
    ):
        if not isinstance(current_password, str) or not current_password:
            raise InvalidPasswordError("Current password is required.")
        if len(current_password) > MAX_PASSWORD_LENGTH:
            raise InvalidPasswordError(f"Current password must be at most {MAX_PASSWORD_LENGTH} characters.")
        if password_confirm is None:
            raise ValueError("Password confirmation is required.")
        _validate_password(new_password, password_confirm=password_confirm)
        if new_password == current_password:
            raise ValueError("New password must be different from your current password.")

        with self._lock:
            st = self._get(demo_sid)
            target = next((u for u in st.users if u["role"] == role), None)
            if target is None:
                raise LookupError("Demo profile not found.")
            now_iso = datetime.now(timezone.utc).isoformat()
            target["password_reset_count"] = int(target.get("password_reset_count", 0)) + 1
            target["password_updated_at"] = now_iso
            st.logs.append(
                f"[DEMO] Password change simulated in memory for {target['username']} "
                f"(simulated updates: {target['password_reset_count']}; no database modified)."
            )
            return {
                "status": "password_changed_simulated",
                "simulated": True,
                "demo_mode": True,
                "reauth_required": False,
                "password_reset_count": target["password_reset_count"],
                "password_updated_at": now_iso,
                "message": (
                    "Demo Mode: Password change simulated in memory only "
                    "(no real account or database modified)."
                ),
            }

    # --- Admin User Management (Simulated) ---
    def list_users(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            return copy.deepcopy(st.users)

    def create_user(self, demo_sid, username, password, role, password_confirm=None):
        if role not in MANAGED_ROLES:
            raise ValueError("Only 'source' and 'receiver' accounts can be created here.")
        clean_user = _validate_username(username)
        _validate_password(password, password_confirm=password_confirm)
        with self._lock:
            st = self._get(demo_sid)
            if any(u["username"] == clean_user for u in st.users):
                raise DuplicateUserError(f"Username '{clean_user}' already exists.")
            created = {
                "id": st.next_user_id,
                "username": clean_user,
                "role": role,
                "is_active": True,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "password_reset_count": 0,
                "password_updated_at": None,
            }
            st.next_user_id += 1
            st.users.append(created)
            return copy.deepcopy(created)

    def update_user(
        self,
        demo_sid,
        target_id,
        *,
        username=None,
        role=None,
        is_active=None,
        password=None,
        password_confirm=None,
    ):
        with self._lock:
            st = self._get(demo_sid)
            target = next((u for u in st.users if u["id"] == target_id), None)
            if target is None:
                raise LookupError("User not found.")

            if username is not None:
                clean_user = _validate_username(username)
                if any(u["username"] == clean_user and u["id"] != target_id for u in st.users):
                    raise DuplicateUserError(f"Username '{clean_user}' already exists.")
            else:
                clean_user = target["username"]

            new_role = target["role"]
            if role is not None:
                if role not in VALID_ROLES:
                    raise ValueError(f"Invalid role '{role}'.")
                if role != target["role"]:
                    if target["id"] == 1:
                        raise AccountConstraintError("You cannot change your own role.")
                    if role == "admin":
                        raise AccountConstraintError("Cannot promote accounts to admin via user management.")
                    if target["role"] == "admin":
                        active_admins = sum(1 for u in st.users if u["role"] == "admin" and u["is_active"])
                        if target["is_active"] and active_admins <= 1:
                            raise AccountConstraintError("Cannot demote the last active admin account.")
                    new_role = role

            new_active = target["is_active"]
            if is_active is not None:
                if not isinstance(is_active, bool):
                    raise ValueError("is_active must be a boolean.")
                if not is_active and target["is_active"]:
                    if target["id"] == 1:
                        raise AccountConstraintError("You cannot disable your own admin account.")
                    if target["role"] == "admin":
                        active_admins = sum(1 for u in st.users if u["role"] == "admin" and u["is_active"])
                        if active_admins <= 1:
                            raise AccountConstraintError("Cannot disable the last active admin account.")
                new_active = is_active

            if password is not None:
                _validate_password(password, password_confirm=password_confirm)
                target["password_reset_count"] = int(target.get("password_reset_count", 0)) + 1
                target["password_updated_at"] = datetime.now(timezone.utc).isoformat()
                st.logs.append(
                    f"[DEMO] Password reset simulated for '{clean_user}' "
                    f"(resets={target['password_reset_count']}; password not stored)"
                )

            target["username"] = clean_user
            target["role"] = new_role
            target["is_active"] = new_active
            return copy.deepcopy(target)

    # --- Nodes & Simulation (Simulated) ---
    def get_nodes(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            return {
                "driver": st.driver,
                "tx_ready": True,
                "tx_busy": False,
                "sim_agents_running": st.sim_running,
                "nodes": copy.deepcopy(st.nodes),
                "demo_mode": True,
            }

    def update_nodes(self, demo_sid, body):
        with self._lock:
            st = self._get(demo_sid)
            if isinstance(body, dict):
                drv = body.get("driver")
                if drv in ("sim", "e22"):
                    st.driver = drv
                incoming = body.get("nodes")
                if isinstance(incoming, list) and incoming:
                    new_nodes = []
                    for idx, item in enumerate(incoming):
                        role = item.get("role", "relay")
                        if role not in ("relay", "receiver"):
                            role = "relay"
                        drop_dl_raw = item.get("drop_dl", 0.0)
                        drop_d2d_raw = item.get("drop_d2d", 0.0)
                        drop_dl = (
                            round(float(drop_dl_raw), 4)
                            if (not isinstance(drop_dl_raw, bool) and isinstance(drop_dl_raw, (int, float))
                                and math.isfinite(float(drop_dl_raw)) and 0.0 <= float(drop_dl_raw) <= 1.0)
                            else 0.0
                        )
                        drop_d2d = (
                            round(float(drop_d2d_raw), 4)
                            if (not isinstance(drop_d2d_raw, bool) and isinstance(drop_d2d_raw, (int, float))
                                and math.isfinite(float(drop_d2d_raw)) and 0.0 <= float(drop_d2d_raw) <= 1.0)
                            else 0.0
                        )
                        new_nodes.append({
                            "id": int(item.get("id", idx + 1)),
                            "role": role,
                            "label": str(item.get("label", f"{role.title()} {idx + 1}")),
                            "host": f"sim-{role}-{idx + 1}.local",
                            "port": int(item.get("port", 5001 + idx)),
                            "enabled": bool(item.get("enabled", True)),
                            "drop_dl": drop_dl,
                            "drop_d2d": drop_d2d,
                            "online": st.sim_running,
                            "lora_ready": st.sim_running,
                            "busy": False,
                            "sim_pid_alive": st.sim_running,
                        })
                    st.nodes = new_nodes
            return {"status": "saved", "demo_mode": True, "config": {"driver": st.driver, "nodes": copy.deepcopy(st.nodes)}}

    def set_sim_running(self, demo_sid, running):
        with self._lock:
            st = self._get(demo_sid)
            st.sim_running = bool(running)
            for node in st.nodes:
                node["online"] = st.sim_running
                node["lora_ready"] = st.sim_running
                node["sim_pid_alive"] = st.sim_running
            return {
                "status": "started" if st.sim_running else "stopped",
                "sim_agents_running": st.sim_running,
                "agents_started": len([n for n in st.nodes if n.get("enabled", True)]) if st.sim_running else 0,
                "demo_mode": True,
            }

    # --- Source LoRa Config (Simulated) ---
    def _build_demo_radio_payload(self, st, overrides=None, save=False):
        flat = copy.deepcopy(st.radio_cfg)
        body = overrides if isinstance(overrides, dict) else {}
        freq_band = str(body.get("freq_band", flat["freq_band"])).strip().upper()
        if freq_band not in BAND_CHANNELS:
            return None, f"Invalid freq_band '{freq_band}'."
        try:
            raw_pwr = body.get("tx_power", flat["tx_power"])
            if isinstance(raw_pwr, bool):
                raise ValueError("bool")
            tx_power = int(raw_pwr)
        except (TypeError, ValueError):
            return None, "tx_power must be an integer."
        if tx_power not in POWER_MAP:
            return None, "Invalid tx_power."
        air_rate = str(body.get("air_rate", flat["air_rate"])).strip().lower().rstrip("k")
        if air_rate not in AIR_RATE_STR:
            return None, f"Invalid air_rate '{air_rate}'."
        try:
            raw_dc = body.get("duty_cycle", flat["duty_cycle"])
            raw_cs = body.get("chunk_size", flat["chunk_size"])
            raw_sf_d2d = body.get("sf_d2d", flat["sf_d2d"])
            raw_init_sf = body.get("initial_sf", flat["initial_sf"])
            if any(isinstance(v, bool) for v in (raw_dc, raw_cs, raw_sf_d2d, raw_init_sf)):
                raise ValueError("bool")
            duty_cycle = float(raw_dc)
            chunk_size = int(raw_cs)
            sf_d2d = int(raw_sf_d2d)
            initial_sf = int(raw_init_sf)
        except (TypeError, ValueError):
            return None, "Invalid numeric LoRa parameter."
        mode = str(body.get("mode", flat["mode"])).strip().lower()
        if not (0.5 <= duty_cycle <= 100.0) or not (16 <= chunk_size <= 240) or mode not in ("d2d", "ack"):
            return None, "LoRa parameter out of valid range."
        if not (7 <= sf_d2d <= 12) or not (7 <= initial_sf <= 12):
            return None, "SF values must be between 7 and 12."

        nested = build_runtime_config({
            "freq_band": freq_band,
            "tx_power": tx_power,
            "air_rate": air_rate,
            "duty_cycle": duty_cycle,
            "chunk_size": chunk_size,
            "mode": mode,
            "sf_d2d": sf_d2d,
            "initial_sf": initial_sf,
            "driver": st.driver,
        })
        sched = preview_schedule(nested, file_bytes=5120)
        if mode == "d2d" and sched["d2d_slots_S"] < 1:
            return None, f"Duty cycle ({duty_cycle}%) leaves S_D2D = 0 slots at {sched['dl_rate']}."
        new_flat = {
            "driver": st.driver,
            "freq_band": freq_band,
            "tx_power": POWER_MAP[tx_power],
            "air_rate": air_rate,
            "duty_cycle": duty_cycle,
            "chunk_size": chunk_size,
            "mode": mode,
            "sf_d2d": sf_d2d,
            "initial_sf": initial_sf,
        }
        if save:
            st.radio_cfg = new_flat
        profile = {
            "driver": st.driver,
            "freq_band": freq_band,
            "tx_power_dbm": POWER_MAP[tx_power],
            "dl_rate": AIR_RATE_STR[air_rate],
            "d2d_rate": nested["radio"]["sf_to_air_rate"].get(str(sf_d2d), "1.2k"),
            "duty_cycle_percent": duty_cycle,
            "fragment_bytes_b": chunk_size,
            "batches_nu": 1,
            "mode": mode,
            "max_file_bytes": 8192 * chunk_size,
        }
        return {"config": new_flat, "radio_profile": profile, "preview": sched, "demo_mode": True}, None

    def get_source_config(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            payload, _ = self._build_demo_radio_payload(st)
            return payload

    def preview_source_config(self, demo_sid, body):
        with self._lock:
            st = self._get(demo_sid)
            return self._build_demo_radio_payload(st, overrides=body, save=False)

    def is_running(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            return st.status == "running"

    def save_source_config(self, demo_sid, body):
        with self._lock:
            st = self._get(demo_sid)
            payload, err = self._build_demo_radio_payload(st, overrides=body, save=True)
            if err:
                return None, err
            payload["status"] = "saved"
            return payload, None

    # --- Broadcast & Logs (Simulated) ---
    def start_broadcast(self, demo_sid, filename, file_bytes, receiver_id=None, actor=None):
        with self._lock:
            st = self._get(demo_sid)
            receivers = [n for n in st.nodes if n["role"] == "receiver" and n.get("enabled", True)]
            if not receivers:
                return None, "No enabled receiver node configured.", 400
            rx = receivers[0]
            if receiver_id is not None and str(receiver_id).strip() != "":
                try:
                    rid = int(receiver_id)
                except ValueError:
                    return None, "Invalid receiver_id.", 400
                found = next((n for n in receivers if int(n["id"]) == rid), None)
                if not found:
                    return None, "Selected receiver is not available.", 400
                rx = found

            st.session_id += 1
            st.filename = filename or "demo_payload.bin"
            st.file_bytes = max(1, int(file_bytes or len(SAMPLE_DEMO_PAYLOAD)))
            st.status = "complete"
            st.phase = "COMPLETE"
            st.progress = 100
            st.acks = len([n for n in st.nodes if n.get("enabled", True)])
            st.total_acks = st.acks
            st.target_receiver = {"id": int(rx["id"]), "label": rx["label"]}
            st.initiated_by = (
                {"id": 0, "username": actor["username"], "role": actor["role"]}
                if actor
                else {"id": 0, "username": "demo_admin", "role": "admin"}
            )
            st.started_at = time.time() - 1.0
            st.completed_at = time.time()
            st.file_mtime = st.completed_at
            st.error_message = None
            st.logs = [
                f"[DEMO] Session #{st.session_id} initialized: {st.filename} ({st.file_bytes} bytes, simulated)",
                f"[DEMO] SETUP 1/3 sent to {rx['label']}",
                f"[DEMO] DL complete; {st.acks}/{st.total_acks} simulated ACKs received",
                f"[DEMO] Session #{st.session_id} COMPLETE (no real LoRa hardware used)",
            ]
            st.rx_logs = [
                f"[DEMO receiver] SETUP: session {st.session_id}, {st.file_bytes} bytes, session starts in 2.5 s",
                f"[DEMO receiver] superslot 12: symbols [18] / K [21], D2D heard 4",
                f"[DEMO receiver] batch 0 DECODED at t=5.2 s (superslot 18) from 22 symbols",
                f"[DEMO receiver] update written to {st.filename}, 8-byte SHA-256 prefix check OK",
                f"[DEMO receiver] sent ACK n=19 superslot 0/3 batch 0 esi 10005",
            ]
            now_iso = datetime.now(timezone.utc).isoformat()
            st.history.insert(0, {
                "session_uuid": str(uuid.uuid4()),
                "protocol_session_id": st.session_id,
                "driver": st.driver,
                "initiated_by_username": st.initiated_by["username"],
                "target_receiver_label": rx["label"],
                "original_filename": st.filename,
                "file_bytes": st.file_bytes,
                "file_sha256": hashlib.sha256(SAMPLE_DEMO_PAYLOAD).hexdigest(),
                "status": "complete",
                "phase": "COMPLETE",
                "progress": 100,
                "acks": st.acks,
                "total_acks": st.total_acks,
                "sha_prefix_ok": True,
                "sha_verification_method": "8-byte SHA-256 prefix check",
                "error_message": None,
                "started_at": now_iso,
                "completed_at": now_iso,
                "duration_s": 1.0,
                "participant_count": st.total_acks + 1,
                "participants": [
                    {"ed_index": -1, "role": "source", "label": "TX Gateway (Source)", "final_status": "complete", "d2d_sent": 0, "d2d_heard": 0, "acks_sent": 0, "decoded_batches": 0, "total_batches": 0, "sha_prefix_ok": None, "error_summary": None},
                    {"ed_index": 0, "role": "receiver", "label": rx["label"], "final_status": "complete", "d2d_sent": 0, "d2d_heard": 4, "acks_sent": 1, "decoded_batches": 1, "total_batches": 1, "sha_prefix_ok": True, "error_summary": None},
                ],
                "demo_mode": True,
            })
            st.history = st.history[:50]
            return {
                "status": "started",
                "session_id": st.session_id,
                "filename": st.filename,
                "file_bytes": st.file_bytes,
                "target_receiver": copy.deepcopy(st.target_receiver),
                "demo_mode": True,
            }, None, 200

    def stop_broadcast(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            st.status = "idle"
            st.phase = "IDLE"
            st.progress = 0
            st.acks = 0
            st.file_mtime = None
            st.logs.append("[DEMO] Simulated broadcast stopped.")
            st.rx_logs.append("[DEMO receiver] Session stopped; no completed file available.")
            return {"status": "stopped", "demo_mode": True}

    def get_admin_logs(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            node_logs = {
                str(n["id"]): {
                    "label": n["label"],
                    "role": n["role"],
                    "status": "complete" if st.status == "complete" else "idle",
                    "file_ready": n["role"] == "receiver" and st.status == "complete",
                    "logs": list(st.rx_logs) if n["role"] == "receiver" else [f"[DEMO {n['label']}] D2D relay ready (simulated)"],
                    "telemetry": {
                        "session_id": st.session_id if st.status == "complete" else None,
                        "current_superslot": 12 if st.status == "complete" else None,
                        "symbols_received": 50 if st.status == "complete" else 0,
                        "symbols_total_k": 50 if st.status == "complete" else 0,
                        "decoded_batches": 1 if st.status == "complete" else 0,
                        "total_batches": 1 if st.status == "complete" else 0,
                        "d2d_sent": 2 if (n["role"] == "relay" and st.status == "complete") else 0,
                        "acks_sent": 1 if (n["role"] == "receiver" and st.status == "complete") else 0,
                        "d2d_heard": 2 if (n["role"] == "receiver" and st.status == "complete") else 0,
                        "sha_prefix_ok": True if (n["role"] == "receiver" and st.status == "complete") else None,
                        "drop_dl": float(n.get("drop_dl", 0.0) or 0.0),
                        "drop_d2d": float(n.get("drop_d2d", 0.0) or 0.0),
                        "errors": [],
                    },
                }
                for n in st.nodes
                if n.get("enabled", True)
            }
            return {
                "status": st.status,
                "phase": st.phase,
                "progress": st.progress,
                "filename": st.filename,
                "session_id": st.session_id,
                "acks": st.acks,
                "total_acks": st.total_acks,
                "rx_file_ready": st.status == "complete",
                "logs": list(st.logs),
                "node_logs": node_logs,
                "demo_mode": True,
            }

    # --- Source Portal (Simulated) ---
    def get_source_receivers(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            receivers = [
                {
                    "id": int(n["id"]),
                    "label": n["label"],
                    "online": bool(n["online"]),
                    "lora_ready": bool(n["lora_ready"]),
                    "busy": False,
                }
                for n in st.nodes
                if n["role"] == "receiver" and n.get("enabled", True)
            ]
            cfg_payload, _ = self._build_demo_radio_payload(st)
            return {
                "driver": st.driver,
                "tx_ready": True,
                "tx_busy": False,
                "active_relays_count": len([n for n in st.nodes if n["role"] == "relay" and n.get("enabled", True)]),
                "radio_profile": cfg_payload["radio_profile"],
                "receivers": receivers,
                "demo_mode": True,
            }

    def get_source_status(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            return {
                "status": st.status,
                "phase": st.phase,
                "progress": st.progress,
                "filename": st.filename,
                "file_bytes": st.file_bytes,
                "session_id": st.session_id,
                "acks": st.acks,
                "total_acks": st.total_acks,
                "target_receiver": copy.deepcopy(st.target_receiver),
                "initiated_by": st.initiated_by["username"] if st.initiated_by else "demo_source",
                "is_owner": True,
                "can_stop": st.status == "running",
                "started_at": st.started_at,
                "completed_at": st.completed_at,
                "error_message": st.error_message,
                "logs": list(st.logs),
                "demo_mode": True,
            }

    # --- Receiver Portal (Simulated) ---
    def get_receiver_status(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            receivers = [
                {"id": int(n["id"]), "label": n["label"]}
                for n in st.nodes
                if n["role"] == "receiver" and n.get("enabled", True)
            ]
            selected = receivers[0] if receivers else {"id": 3, "label": "Receiver Node-1 (Simulated)"}
            is_complete = st.status == "complete"
            return {
                "driver": st.driver,
                "receiver": selected,
                "receivers": receivers,
                "online": bool(st.sim_running),
                "lora_ready": bool(st.sim_running),
                "busy": False,
                "status": "complete" if is_complete else ("idle" if st.sim_running else "offline"),
                "filename": st.filename if is_complete else None,
                "file_bytes": st.file_bytes if is_complete else None,
                "session_id": st.session_id if is_complete else None,
                "current_superslot": 24 if is_complete else None,
                "symbols_received": 22 if is_complete else 0,
                "symbols_total_k": 21 if is_complete else 0,
                "d2d_heard": 4 if is_complete else 0,
                "d2d_sent": 2 if is_complete else 0,
                "acks_sent": 1 if is_complete else 0,
                "decoded_batches": 1 if is_complete else 0,
                "total_batches": 1 if is_complete else 0,
                "progress_pct": 100 if is_complete else 0,
                "file_ready": is_complete,
                "sha_ok": True if is_complete else None,
                "sha256_status": "OK" if is_complete else "PENDING",
                "file_mtime": st.file_mtime if is_complete else None,
                "logs": list(st.rx_logs),
                "demo_mode": True,
            }

    def get_receiver_files(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            receivers = [
                {"id": int(n["id"]), "label": n["label"]}
                for n in st.nodes
                if n["role"] == "receiver" and n.get("enabled", True)
            ]
            selected = receivers[0] if receivers else {"id": 3, "label": "Receiver Node-1 (Simulated)"}
            files = []
            if st.status == "complete":
                files.append({
                    "receiver_id": selected["id"],
                    "receiver_label": selected["label"],
                    "filename": st.filename,
                    "file_bytes": st.file_bytes,
                    "session_id": st.session_id,
                    "sha_ok": True,
                    "sha256_status": "OK",
                    "received_at": st.file_mtime,
                    "download_url": f"/api/demo/receiver/download?receiver_id={selected['id']}",
                    "simulated_sample": True,
                })
            return {
                "receiver": selected,
                "receivers": receivers,
                "files": files,
                "demo_mode": True,
            }

    def get_demo_download(self, demo_sid):
        with self._lock:
            st = self._get(demo_sid)
            if st.status != "complete":
                return None, None
            base = st.filename or "firmware_v2.4.bin"
            sample_name = base if base.startswith("demo_sample_") else f"demo_sample_{base}"
            return sample_name, SAMPLE_DEMO_PAYLOAD

    # --- Broadcast History (Simulated) ---
    def _filter_demo_history_item(self, item, role_scope):
        out = copy.deepcopy(item)
        if role_scope == "receiver":
            out.pop("initiated_by_username", None)
            out.pop("file_sha256", None)
            out["participants"] = [p for p in out.get("participants", []) if p.get("role") == "receiver"]
        return out

    def list_history(self, demo_sid, *, role_scope, status=None, page=1, per_page=10):
        with self._lock:
            st = self._get(demo_sid)
            items = list(st.history)
            if status:
                items = [x for x in items if x.get("status") == status]
            total = len(items)
            page_num = max(1, int(page or 1))
            limit = max(1, min(50, int(per_page or 10)))
            pages = math.ceil(total / limit) if total > 0 else 0
            sliced = items[(page_num - 1) * limit : page_num * limit]
            return {
                "items": [self._filter_demo_history_item(x, role_scope) for x in sliced],
                "total": total,
                "page": page_num,
                "per_page": limit,
                "pages": pages,
                "demo_mode": True,
            }

    def get_history_detail(self, demo_sid, session_uuid, *, role_scope):
        with self._lock:
            st = self._get(demo_sid)
            for item in st.history:
                if item.get("session_uuid") == session_uuid:
                    return self._filter_demo_history_item(item, role_scope)
            return None
