<div align="center">
  <img src="static/loramesh-logo.jpg" alt="LoRaMesh Logo" width="132" />
  <h1>LoRaMesh</h1>
  <p><strong>Open-Source LoRa IoT Platform for Direct &amp; Cooperative D2D Broadcasts</strong></p>
  <p>
    An open-source, role-based LoRa IoT control plane and over-the-air file broadcast platform for
    <strong>Raspberry Pi + E22 LoRa</strong> networks. Send files or firmware <strong>directly</strong>
    (Source &rarr; Receiver without relays) or enable <strong>optional D2D relaying</strong> with
    <strong>RFC 5053 Raptor coding</strong>.
  </p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-38bdf8.svg" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/Python-3.12%2B-6366f1.svg" alt="Python 3.12+" />
    <img src="https://img.shields.io/badge/Flask-3.x-0ea5e9.svg" alt="Flask 3.x" />
    <img src="https://img.shields.io/badge/Database-PostgreSQL%20%7C%20SQLite-22c55e.svg" alt="PostgreSQL or SQLite" />
    <a href="https://github.com/Swarup625/LoRaMesh/actions/workflows/ci.yml"><img src="https://github.com/Swarup625/LoRaMesh/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  </p>
</div>

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Role-Based Portals & Guest Preview](#role-based-portals--guest-preview)
- [Radio & Protocol Parameters](#radio--protocol-parameters)
- [Repository Structure](#repository-structure)
- [Quickstart (Local Simulation — No Hardware Required)](#quickstart-local-simulation--no-hardware-required)
- [Raspberry Pi + E22 Hardware Deployment](#raspberry-pi--e22-hardware-deployment)
- [Database & Migrations (PostgreSQL / SQLite)](#database--migrations-postgresql--sqlite)
- [Environment Variables Reference](#environment-variables-reference)
- [Cloud Deployment (Render)](#cloud-deployment-render)
- [Running Tests](#running-tests)
- [Security & Contributing](#security--contributing)
- [User & Operator Manual](docs/USER_MANUAL.md)
- [License](#license)

---

## Overview

**LoRaMesh** is an open-source LoRa IoT platform for reliable file, payload, and firmware delivery over long-range LoRa radio—supporting both **direct Source → Receiver broadcasts** (no relay required) and **optional cooperative D2D relaying**:

1. **RFC 5053 Raptor Fountain Coding**: Source payloads are fragmented and fountain-encoded so receivers can reconstruct batches from any sufficient subset of symbols.
2. **Cooperative D2D Relaying (`SETUP → DL → D2D → ACK`)**: Relay and receiver nodes assist each other via Device-to-Device (D2D) retransmissions during dedicated D2D superslots, dramatically improving delivery reliability.
3. **Synchronized Schedule Digest (`Schedule.digest()`)**: `lora_config.py` translates flat UI/API settings into the nested `runtime_config.json` schema so `source_pi.py`, `relay_pi.py`, and `receiver_pi.py` compute an identical schedule hash before every broadcast.
4. **End-to-End Integrity Verification**: Every receiver validates an **8-byte SHA-256 prefix** check before persisting the reconstructed file.
5. **Local Simulation Mode (`SimRadio`)**: Test full multi-node broadcasts, drop rates (`drop_dl`, `drop_d2d`), logs, and file downloads on any laptop without physical LoRa hardware.

---

## Architecture

```text
+-------------------------------------------------------------------------+
|                        Browser / Web Clients                            |
|   Portal Select (/)   Login (/login)   Guest Previews (/guest/*)        |
|   Admin (/admin)      Source (/source) Receiver (/receiver)             |
+------------------------------------+------------------------------------+
                                     | HTTPS / HTTP + CSRF + Session RBAC
                                     v
+-------------------------------------------------------------------------+
|                  TX Gateway Bridge (app.py, port 5000)                  |
|  - Flask + Flask-WTF (CSRF) + Flask-SQLAlchemy + Flask-Migrate/Alembic  |
|  - Orchestrates source_pi.py, syncs runtime_config.json, streams logs   |
|  - Persists Users, Nodes, SystemSettings, BroadcastSessions & History   |
+-------------------+---------------------------------+-------------------+
                    | LAN HTTP (node_agent.py)        | SQLAlchemy ORM
                    v                                 v
+---------------------------------------+   +-----------------------------+
|  Relay & Receiver Pis (port 5001)     |   |  PostgreSQL 15+ or SQLite   |
|  node_agent.py                        |   |  (loramesh_orm.db / users)  |
|   ├── /ping, /config, /logs, /stop    |   +-----------------------------+
|   ├── /received_file                  |
|   └── relay_pi.py / receiver_pi.py    |
+-------------------+-------------------+
                    | RF (E22-900T22D UART/GPIO) or Local Sim
                    v
         [ Cooperative LoRa Mesh ]
```

---

## Role-Based Portals & Guest Preview

All operational portals enforce **server-side Role-Based Access Control (RBAC)**, `HttpOnly` session cookies, `SameSite=Lax`, and `Flask-WTF` CSRF protection:

| Route | Role | Capabilities |
| --- | --- | --- |
| `/` | Public | Portal selection page linking to Admin, Source, Receiver logins and Guest Previews |
| `/login` | Public | Sign-in page with role-aware redirect and optional `LORA_ADMIN_*` bootstrap notice |
| `/admin` | `admin` | Full system dashboard: User Management, Dynamic Node Management, LoRa Config, Broadcast Control, Local Sim, Live Logs, Broadcast History, Profile |
| `/source` | `source` | Select an online/LoRa-ready target receiver, upload firmware/binary payloads (4 MB cap), start/stop owned broadcasts, view live progress/ACKs/TX logs & history |
| `/receiver` | `receiver` | Inspect receiver readiness, follow superslots, decoded batches, D2D/ACK telemetry, SHA-256 verification, and download received files |
| `/guest` | Public | Read-only system architecture overview & interactive simulated transfer replay |
| `/guest/admin`, `/guest/source`, `/guest/receiver` | Public | Read-only portal previews using static simulated data |

---

## Radio & Protocol Parameters

`lora_config.py` exposes safe UI/API controls and maps them to the exact radio/protocol schema:

- **Frequency Bands (`BAND_CHANNELS`)**:
  - `IN865`: Channel `16` → `866.125 MHz` (India 865–867 MHz)
  - `EU868`: Channel `18` → `868.125 MHz` (EU 868 MHz)
  - `US915`: Channel `65` → `915.125 MHz` (US 915 MHz)
- **Air Data Rates (`AIR_RATE_STR`)**: `0.3k`, `1.2k`, `2.4k`, `4.8k`, `9.6k`, `19.2k`, `38.4k`, `62.5k`
- **TX Power (`POWER_MAP`)**: `22`, `17`, `13`, `10` dBm (`14` dBm maps safely to `13` dBm for `E22-900T22D`)
- **Protocol Defaults (`BASE_CONFIG`)**:
  - `fragment_bytes_b`: `50` bytes, `Tp_ms`: `30.0` ms, `duty_cycle_percent`: `1.0%`
  - `mode`: `d2d`, `driver`: `e22` (hardware) or `sim` (local simulation)
  - `uart_device`: `/dev/ttyAMA0`, `uart_baud`: `115200`

> [!IMPORTANT]
> Always verify local ISM band, transmit power, and duty-cycle regulations before operating physical E22 LoRa hardware.

---

## Repository Structure

```text
LoRaMesh/
├── app.py                        # TX Gateway Flask server, RBAC routes, broadcast orchestrator
├── auth.py                       # SQLAlchemy user persistence, Werkzeug hashing, RBAC decorators
├── lora_config.py                # Radio/protocol schema translator & Schedule.digest() alignment
├── node_agent.py                 # Relay/Receiver Raspberry Pi HTTP agent (port 5001)
├── source_pi.py                  # Source node RFC 5053 Raptor + D2D broadcast implementation
├── relay_pi.py                   # Relay node implementation
├── receiver_pi.py                # Receiver node implementation
├── demo_sandbox.py               # Isolated in-memory demo sandbox manager
├── create_admin.py               # Interactive CLI to create the initial admin account
├── create_demo_users.py          # Helper script for demo user setup
├── requirements.txt              # Python dependencies
├── .env.example                  # Environment variable template
├── database/
│   ├── __init__.py
│   ├── db.py                     # SQLAlchemy, Flask-Migrate, pooling, and 503 error handlers
│   ├── models.py                 # User, SystemSetting, Node, BroadcastSession, BroadcastParticipant
│   ├── config_store.py           # DB-backed node & radio configuration persistence
│   └── session_store.py          # Broadcast session & participant telemetry history store
├── migrations/                   # Flask-Migrate / Alembic schema migrations
│   └── versions/f5a45867b3e3_initial_loramesh_schema.py
├── scripts/
│   └── migrate_sqlite_to_pg.py   # Idempotent, read-only SQLite/JSON -> PostgreSQL migration CLI
├── docs/
│   └── POSTGRESQL_DEPLOYMENT.md  # Windows PostgreSQL setup, migration & backup/restore guide
├── static/
│   └── loramesh-logo.jpg         # LoRaMesh brand logo
├── templates/                    # Jinja2 HTML templates & partials
├── tests/                        # 14 unittest suites (auth, RBAC, DB, portals, simulation)
└── .github/                      # CI workflow, issue templates, PR template
```

---

## Quickstart (Local Simulation — No Hardware Required)

Requires **Python 3.12+**.

1. **Clone and create a virtual environment:**
   ```bash
   git clone https://github.com/Swarup625/LoRaMesh.git
   cd LoRaMesh
   python -m venv .venv
   ```
   Activate it:
   - **Windows PowerShell:** `.\.venv\Scripts\Activate.ps1`
   - **Linux / macOS:** `source .venv/bin/activate`

2. **Install dependencies and configure environment:**
   ```bash
   pip install -r requirements.txt
   cp .env.example .env
   ```

3. **Apply migrations and create an admin user:**
   ```bash
   flask --app app db upgrade
   python create_admin.py
   ```

4. **Start the server:**
   ```bash
   python app.py --host 0.0.0.0 --port 5000
   ```

5. **Run a simulated broadcast:**
   - Open `http://127.0.0.1:5000` and log into the **Admin Portal**.
   - Ensure **Local Sim** is selected and click **Start Local Sim Nodes**.
   - In **User Management**, create a `source` user (and optionally a `receiver` user).
   - Sign in to the **Source Portal**, upload any test file (e.g., `1 KB – 10 KB`), set Duty Cycle (e.g., `5%` or `10%`), and start the broadcast.
   - Monitor live logs across TX, Relay, and Receiver, then download the SHA-256-verified file from the **Receiver Portal**.

---

## Raspberry Pi + E22 Hardware Deployment

Install system and Python dependencies on **every** Raspberry Pi:

```bash
pip install -r requirements.txt
sudo apt install -y python3-serial python3-gpiozero python3-lgpio
```

### 1. Start Relay & Receiver Agents (`node_agent.py`)

`node_agent.py` CLI options:
- `--role` (`relay` or `receiver`, required)
- `--id` (logical node ID; default `0` for relay, `1` for receiver)
- `--host` (default `0.0.0.0`)
- `--port` (default `5001`)
- `--script` (custom path to `relay_pi.py` or `receiver_pi.py`)
- `--work-dir` (working directory for node config, logs, and received files)

```bash
# Relay Pi 1:
python3 node_agent.py --role relay --id 0 --port 5001

# Relay Pi 2 (optional, for 4-node TX-H1-H2-RX):
python3 node_agent.py --role relay --id 1 --port 5001

# Receiver Pi:
python3 node_agent.py --role receiver --id 2 --port 5001
```

### 2. Start TX Gateway (`app.py`)

```bash
python3 app.py --host 0.0.0.0 --port 5000
```

Open `http://<TX_PI_IP>:5000`, go to **Admin Portal → Node Management** to register your Relay/Receiver Pi LAN IPs, switch driver mode to **E22 Hardware**, and start broadcasting.

---

## Database & Migrations (PostgreSQL / SQLite)

- When `DATABASE_URL` is **unset**, LoRaMesh defaults to local SQLite (`loramesh_orm.db` for ORM + `users.db` for legacy SQLite auth).
- When `DATABASE_URL` is **set** (PostgreSQL or SQLite), **Flask-Migrate / Alembic** manages all 5 tables (`users`, `system_settings`, `nodes`, `broadcast_sessions`, `broadcast_participants`).
- PostgreSQL URLs (`postgres://...` or `postgresql://...`) are automatically normalized to `postgresql+psycopg://...` with `pool_pre_ping`, connection pooling, and graceful HTTP `503` handling if the database is temporarily unreachable.

For full Windows PostgreSQL setup, backup/restore (`pg_dump` / `pg_restore`), and migrating existing `users.db` / `nodes.json` / `runtime_config.json` data using `scripts/migrate_sqlite_to_pg.py`, see [docs/POSTGRESQL_DEPLOYMENT.md](docs/POSTGRESQL_DEPLOYMENT.md).

---

## Environment Variables Reference

| Variable | Required | Description |
| --- | --- | --- |
| `FLASK_APP` | For CLI | Set to `app.py` when running `flask db upgrade` |
| `DATABASE_URL` | No | PostgreSQL or SQLite SQLAlchemy URI (defaults to local SQLite if unset) |
| `LORA_SECRET_KEY` | Recommended | 64-char hex secret for Flask session signing (auto-persisted to `.flask_secret` if unset) |
| `LORA_COOKIE_SECURE` | Production | Set `true` behind HTTPS to mark session cookies `Secure` |
| `LORA_ADMIN_USERNAME` | Optional | Auto-creates an initial `admin` user on startup if no active admin exists |
| `LORA_ADMIN_PASSWORD` | Optional | Password (min 8 chars) for `LORA_ADMIN_USERNAME` |
| `LORA_SOURCE_USERNAME` | Optional | Auto-creates an initial `source` user on startup if username does not exist |
| `LORA_SOURCE_PASSWORD` | Optional | Password (min 8 chars) for `LORA_SOURCE_USERNAME` |
| `LORA_RECEIVER_USERNAME` | Optional | Auto-creates an initial `receiver` user on startup if username does not exist |
| `LORA_RECEIVER_PASSWORD` | Optional | Password (min 8 chars) for `LORA_RECEIVER_USERNAME` |

---

## Cloud Deployment (Render)

- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `flask --app app db upgrade && gunicorn --workers 1 --threads 4 --bind 0.0.0.0:$PORT app:app`
- **Environment:**
  - Set `FLASK_APP=app.py`, `LORA_SECRET_KEY`, and `LORA_COOKIE_SECURE=true`.
  - Attach a PostgreSQL `DATABASE_URL` for persistent storage across restarts/deploys.
  - On Render Free plans (no Shell access), set `LORA_ADMIN_USERNAME`, `LORA_ADMIN_PASSWORD`, `LORA_SOURCE_*`, and `LORA_RECEIVER_*` in the **Environment** tab to provision accounts automatically.

---

## Running Tests

Run the full `unittest` suite (`tests/`):

```bash
python -m unittest discover -s tests -v
```

Test coverage includes:
- `test_auth.py`, `test_user_management.py`, `test_profile.py`
- `test_database_models.py`, `test_db_migration.py`
- `test_admin_dashboard.py`, `test_source_portal.py`, `test_receiver_portal.py`
- `test_broadcast_history.py`, `test_dynamic_nodes.py`, `test_n_node_simulation.py`, `test_sim_dashboard.py`
- `test_guest_mode.py`, `test_demo_login.py`, `test_demo_users.py`

---

## Security & Contributing

- Please review [SECURITY.md](SECURITY.md) before reporting vulnerabilities.
- Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for dev setup and PR guidelines.

## License

This project is licensed under the [MIT License](LICENSE) — &copy; 2026 **Omm Swarup**.
