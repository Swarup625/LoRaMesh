"""Shared configuration translation and node registry helpers for the LoRa D2D testbed.

Translates flat UI / REST API parameters into the nested config.json schema
required by source_pi.py, relay_pi.py, and receiver_pi.py so all nodes produce
an identical Schedule.digest() hash.
"""

import copy
import json
import math
import os
import platform

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
NODES_FILE = os.path.join(BASE_DIR, "nodes.json")

BAND_CHANNELS = {
    "IN865": 16,  # 850.125 + 16 = 866.125 MHz (India 865-867 MHz)
    "EU868": 18,  # 850.125 + 18 = 868.125 MHz (EU 868 MHz)
    "US915": 65,  # 850.125 + 65 = 915.125 MHz (US 915 MHz)
}

AIR_RATE_STR = {
    "0.3": "0.3k",
    "1.2": "1.2k",
    "2.4": "2.4k",
    "4.8": "4.8k",
    "9.6": "9.6k",
    "19.2": "19.2k",
    "38.4": "38.4k",
    "62.5": "62.5k",
}

# E22-900T22D POWER_CODES in radio.py only accepts {22, 17, 13, 10}.
# Map 14 dBm (from the implementation guide UI) safely to 13 dBm.
POWER_MAP = {22: 22, 17: 17, 14: 13, 13: 13, 10: 10}

# Mirrors EMBEDDED_CONFIG in source_pi.py / relay_pi.py / receiver_pi.py.
BASE_CONFIG = {
    "protocol": {
        "fragment_bytes_b": 50,
        "M": 10000,
        "L": 7,
        "w": 300,
        "SF_D2D": 10,
        "S_star": 20,
        "N_D2D_max": 25,
        "N_D2D_min": 10,
        "c": 0.25,
        "N_ED": 2,
        "duty_cycle_percent": 1.0,
        "Tp_ms": 30.0,
        "lambda": 1,
        "batches_nu": 1,
        "N_hat_D2D_max": 5,
        "N_hat_D2D_min": 2,
        "mode": "d2d",
        "setup_repeats": 3,
        "guard_slots": "auto",
        "skip_completed_batches": False,
    },
    "radio": {
        "driver": "e22",
        "uart_device": "/dev/ttyAMA0",
        "uart_baud": 115200,
        "pin_m0": 22,
        "pin_m1": 27,
        "pin_aux": 17,
        "channel": 16,
        "tx_power_dbm": 22,
        "address": 65535,
        "netid": 0,
        "rssi_byte": True,
        "sf_to_air_rate": {
            "7": "4.8k",
            "8": "2.4k",
            "9": "2.4k",
            "10": "1.2k",
            "11": "0.3k",
            "12": "0.3k",
        },
        "rx_latency_ms": 10.0,
        "switch_time_ms": 120.0,
        "calibration_file": "calibration.json",
    },
    "airtime_model": {
        "preamble_symbols": 8,
        "explicit_header": True,
        "coding_rate_c": 1,
        "bandwidth_hz": 125000,
        "preset_equivalent_sf": {
            "0.3k": 12,
            "1.2k": 10,
            "2.4k": 9,
            "4.8k": 8,
            "9.6k": 7,
            "19.2k": 7,
            "38.4k": 7,
            "62.5k": 7,
        },
        "preset_equivalent_bw_hz": {
            "19.2k": 250000,
            "38.4k": 500000,
            "62.5k": 500000,
        },
    },
    "energy": {
        "I_tx_mA": 83.0,
        "I_rx_mA": 38.0,
        "V_b": 3.7,
    },
    "sim": {
        "port": 47474,
        "loss": {
            "source>relay": 0.0,
            "source>receiver": 0.0,
            "relay>relay": 0.0,
            "relay>receiver": 0.0,
            "receiver>relay": 0.0,
            "relay>source": 0.0,
            "receiver>source": 0.0,
        },
    },
}


def default_driver():
    """Use real E22 hardware on Linux when UART exists, else local SimRadio."""
    if platform.system() == "Linux" and os.path.exists("/dev/ttyAMA0"):
        return "e22"
    return "sim"


def default_nodes_config():
    """Default 4-node topology (TX + 2 Relays + 1 Receiver) with editable IPs/ports."""
    return {
        "driver": default_driver(),
        "nodes": [
            {
                "id": 0,
                "role": "relay",
                "label": "Relay Node-1",
                "host": "127.0.0.1",
                "port": 5001,
                "enabled": True,
            },
            {
                "id": 1,
                "role": "relay",
                "label": "Relay Node-2",
                "host": "127.0.0.1",
                "port": 5002,
                "enabled": False,
            },
            {
                "id": 2,
                "role": "receiver",
                "label": "Receiver Node",
                "host": "127.0.0.1",
                "port": 5003,
                "enabled": True,
            },
        ],
    }


def load_nodes_config(path=NODES_FILE):
    """Load nodes.json or create defaults if missing."""
    if not os.path.exists(path):
        cfg = default_nodes_config()
        save_nodes_config(cfg, path)
        return cfg
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_nodes_config(cfg, path=NODES_FILE):
    """Persist nodes.json cleanly."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


def normalize_air_rate(val):
    """Convert numeric or string air rate (e.g. 4.8 or '4.8k') to E22 preset string."""
    if isinstance(val, str):
        cleaned = val.strip().lower().rstrip("k")
        if cleaned in AIR_RATE_STR:
            return AIR_RATE_STR[cleaned]
    try:
        key = f"{float(val):g}"
        if key in AIR_RATE_STR:
            return AIR_RATE_STR[key]
    except (TypeError, ValueError):
        pass
    return "4.8k"


def build_runtime_config(params):
    """Translate flat UI parameters into the exact nested config.json for all Pis."""
    cfg = copy.deepcopy(BASE_CONFIG)
    p = cfg["protocol"]
    r = cfg["radio"]

    if "duty_cycle" in params and params["duty_cycle"] is not None:
        p["duty_cycle_percent"] = max(0.5, min(100.0, float(params["duty_cycle"])))

    if "chunk_size" in params and params["chunk_size"] is not None:
        p["fragment_bytes_b"] = max(16, min(240, int(params["chunk_size"])))

    if "n_ed" in params and params["n_ed"] is not None:
        p["N_ED"] = max(1, int(params["n_ed"]))

    if "mode" in params and params["mode"] in ("d2d", "ack"):
        p["mode"] = params["mode"]

    if "initial_sf" in params and params["initial_sf"] is not None:
        p["L"] = max(7, min(12, int(params["initial_sf"])))

    if "sf_d2d" in params and params["sf_d2d"] is not None:
        p["SF_D2D"] = max(7, min(12, int(params["sf_d2d"])))

    if "freq_band" in params and params["freq_band"] in BAND_CHANNELS:
        r["channel"] = BAND_CHANNELS[params["freq_band"]]

    if "tx_power" in params and params["tx_power"] is not None:
        pwr = int(params["tx_power"])
        r["tx_power_dbm"] = POWER_MAP.get(pwr, 22)

    if "air_rate" in params and params["air_rate"] is not None:
        rate_str = normalize_air_rate(params["air_rate"])
        r["sf_to_air_rate"][str(p["L"])] = rate_str
        # Also align SF_D2D if the caller requested matching D2D rate or default 1.2k
        if params.get("match_d2d_rate"):
            r["sf_to_air_rate"][str(p["SF_D2D"])] = rate_str

    if "driver" in params and params["driver"] in ("e22", "sim"):
        r["driver"] = params["driver"]

    if "uart_device" in params and params["uart_device"]:
        r["uart_device"] = str(params["uart_device"])

    if "sim_loss" in params and isinstance(params["sim_loss"], dict):
        for k, v in params["sim_loss"].items():
            if k in cfg["sim"]["loss"]:
                cfg["sim"]["loss"][k] = max(0.0, min(1.0, float(v)))

    return cfg


def _lora_airtime_s(sf, nbytes, bw=125000, npr=8, explicit_header=True, c=1):
    h = 1 if explicit_header else 0
    ldro = (2 ** sf) / bw > 0.016
    y = 1 if ldro else 0
    n_payload = max(math.ceil((2 * nbytes - sf - 5 * h + 11) / (sf - 2 * y)) * (c + 4), 0)
    return (npr + 12.5 + n_payload) * (2 ** sf) / bw


def preview_schedule(cfg, file_bytes=5120):
    """Compute key schedule timing numbers without importing/mutating cwd."""
    p = cfg["protocol"]
    r = cfg["radio"]
    m = cfg["airtime_model"]
    b = p["fragment_bytes_b"]
    nu = p["batches_nu"]
    Tp = p["Tp_ms"] / 1000.0
    tau = p["duty_cycle_percent"]
    dl_len = b + 11
    d2d_len = (b + 12) if p["mode"] == "d2d" else 10

    def frame_s(rate, nbytes):
        sf = m["preset_equivalent_sf"][rate]
        bw = m["preset_equivalent_bw_hz"].get(rate, m["bandwidth_hz"])
        air = _lora_airtime_s(sf, nbytes, bw, m["preamble_symbols"], m["explicit_header"], m["coding_rate_c"])
        return air + nbytes * 10.0 / r["uart_baud"]

    dl_rate = r["sf_to_air_rate"][str(p["L"])]
    d2d_rate = r["sf_to_air_rate"][str(p["SF_D2D"])]
    l_dl = frame_s(dl_rate, dl_len)
    l_d2d = frame_s(d2d_rate, d2d_len)
    Gp = math.ceil(l_dl / Tp - 1e-9)
    Wp = math.ceil(100.0 * l_dl / (tau * Tp) - 1e-9)
    Ep = math.ceil(l_d2d / Tp - 1e-9)
    g = 1 if dl_rate == d2d_rate else math.ceil((r["switch_time_ms"] / 1000.0) / Tp - 1e-9)
    S = max(min((Wp - Gp - 2 * g) // Ep, p["S_star"]), 0)
    k_est = max(math.ceil(max(file_bytes, 1) / b), 4)
    return {
        "dl_rate": dl_rate,
        "d2d_rate": d2d_rate,
        "dl_frame_bytes": dl_len,
        "d2d_frame_bytes": d2d_len,
        "dl_airtime_ms": round(l_dl * 1000, 1),
        "d2d_airtime_ms": round(l_d2d * 1000, 1),
        "slot_period_s": round(Wp * Tp, 2),
        "d2d_slots_S": S,
        "estimated_k": k_est,
        "batches_nu": nu,
    }
