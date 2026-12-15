<div align="center">
  <img src="static/loramesh-logo.jpg" alt="LoRaMesh Logo" width="120" />
  <h1>LoRaMesh</h1>
  <p><strong>D2D-Aided Cooperative LoRa Update Broadcast System</strong></p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-38bdf8.svg" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/Python-3.12%2B-6366f1.svg" alt="Python 3.12+" />
    <a href="https://github.com/Swarup625/LoRaMesh/actions/workflows/ci.yml"><img src="https://github.com/Swarup625/LoRaMesh/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  </p>
</div>

---

**LoRaMesh** is an open-source, role-based web control plane and cooperative LoRa broadcast system built around **RFC 5053 Raptor coding** and **Device-to-Device (D2D) relaying** on **Raspberry Pi + E22-900T22D** hardware—with a built-in **Local Simulation** mode and **Guest Preview** so anyone can test without LoRa radios.

## Key Features

- **Cooperative D2D LoRa Broadcast (`SETUP → DL → D2D → ACK`)**
  - Wraps `source_pi.py`, `relay_pi.py`, and `receiver_pi.py` with synchronized `Schedule.digest()` configuration across all nodes.
  - Supports multi-node relay topologies (`TX → H1 → RX`, `TX → H1 → H2 → RX`, and dynamic N-node fleets).
  - Verifies integrity with an 8-byte SHA-256 prefix check before saving received payloads.
- **Role-Based Portals & Security**
  - **Admin Portal (`/admin`)**: User management, dynamic node fleet management, LoRa radio & D2D parameter control, Local Sim orchestration, live logs, and broadcast history.
  - **Source Portal (`/source`)**: Upload payloads (with RFC 5053 validation), select online/ready target receivers, start/stop broadcasts, and track live ACKs.
  - **Receiver Portal (`/receiver`)**: Monitor superslots, decoded batches, D2D/ACK telemetry, SHA-256 verification status, and download completed files.
  - **Guest Preview (`/guest`)**: Read-only architecture and portal previews using simulated data.
  - Server-side RBAC, CSRF protection (`Flask-WTF`), Werkzeug password hashing, and `HttpOnly` sessions.
- **Database & Migrations**
  - PostgreSQL primary (via `psycopg` v3 + connection pooling) and SQLite fallback for local development, managed with **Flask-Migrate / Alembic**.

---

## Repository Structure

| Path | Purpose |
| --- | --- |
| `app.py` | TX Gateway Flask server (port `5000`): portals, RBAC APIs, broadcast orchestration, log streaming |
| `node_agent.py` | Lightweight agent (port `5001`) for Relay & Receiver Pis (`/ping`, `/config`, `/received_file`, `/logs`, `/stop`) |
| `lora_config.py` | Translates UI radio settings into shared `runtime_config.json` for matching `Schedule.digest()` |
| `source_pi.py`, `relay_pi.py`, `receiver_pi.py` | Core RFC 5053 Raptor + D2D LoRa broadcast protocol nodes |
| `auth.py` | SQLAlchemy-backed authentication, RBAC decorators, and user management |
| `database/` | SQLAlchemy models, PostgreSQL/SQLite config, session & broadcast history stores |
| `migrations/` | Alembic schema migrations |
| `scripts/migrate_sqlite_to_pg.py` | Idempotent SQLite/JSON → PostgreSQL migration utility |
| `tests/` | `unittest` suite covering auth, RBAC, models, migrations, portals, and simulation |

---

## Quickstart (Local Simulation — No Hardware Required)

Requires **Python 3.12+**.

```bash
git clone https://github.com/Swarup625/LoRaMesh.git
cd LoRaMesh

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
```

Initialize the database and create your first admin user:

```bash
flask --app app db upgrade
python create_admin.py
python app.py
```

1. Open `http://127.0.0.1:5000` and sign in to the **Admin Portal**.
2. Select **Local Sim** mode and click **Start Local Sim Nodes**.
3. Sign in to the **Source Portal** (create a `source` user in Admin → User Management), upload a test file (e.g., `1 KB – 10 KB`), and start a broadcast.
4. Watch live logs across TX, Relay, and Receiver, then download the verified file from the **Receiver Portal**.

---

## Raspberry Pi + E22 Hardware Deployment

Install dependencies on all Raspberry Pis:

```bash
pip install -r requirements.txt
sudo apt install -y python3-serial python3-gpiozero python3-lgpio
```

1. **Relay Pi(s):**
   ```bash
   python3 node_agent.py --role relay --id 0 --port 5001
   # Optional second relay:
   python3 node_agent.py --role relay --id 1 --port 5001
   ```
2. **Receiver Pi:**
   ```bash
   python3 node_agent.py --role receiver --id 2 --port 5001
   ```
3. **TX Gateway Pi:**
   ```bash
   python3 app.py --port 5000
   ```
4. In the **Admin Portal → Node Management**, add your Relay/Receiver Pi LAN IPs, switch driver mode to **E22 Hardware**, and ensure your frequency band and duty cycle comply with local ISM regulations.

---

## Cloud / PostgreSQL Deployment (Render)

- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `flask --app app db upgrade && gunicorn --workers 1 --threads 4 --bind 0.0.0.0:$PORT app:app`
- **Environment Variables:** See [`.env.example`](.env.example) and [`docs/POSTGRESQL_DEPLOYMENT.md`](docs/POSTGRESQL_DEPLOYMENT.md).
- On platforms without interactive shell access, set `LORA_ADMIN_USERNAME` / `LORA_ADMIN_PASSWORD` (and optionally `LORA_SOURCE_*` / `LORA_RECEIVER_*`) to seed initial accounts automatically on startup.

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) before opening a pull request.

Licensed under the [MIT License](LICENSE) &copy; 2026 **Omm Swarup**.
