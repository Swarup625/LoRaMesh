# LoRaMesh User & Operator Manual

**Version:** 1.0 &bull; **Author:** [Omm Swarup](https://omm-swarup.vercel.app) &bull; **License:** [MIT](../LICENSE)

This manual explains how to set up, operate, and troubleshoot **LoRaMesh**—an open-source LoRa IoT platform supporting both **direct Source → Receiver broadcasts** (without relays) and **optional D2D cooperative relaying**—across all three portals (**Admin**, **Source**, **Receiver**), **Local Simulation** mode, and **Raspberry Pi + E22-900T22D** hardware deployments.

---

## 1. Portal Roles Overview

| Role | Portal URL | Primary Responsibilities |
| --- | --- | --- |
| **Administrator** | `/admin` | Manage user accounts, register/configure Relay & Receiver nodes, tune LoRa radio & D2D parameters, start/stop Local Sim nodes, monitor all logs, and inspect broadcast history. |
| **Source (Transmitter)** | `/source` | Select an online, LoRa-ready target receiver, upload firmware/binary payloads (up to 4 MB), start/stop owned broadcast sessions, and monitor ACKs and TX logs. |
| **Receiver (Target Node)** | `/receiver` | Monitor incoming Raptor-coded transmissions, superslots, decoded batches, D2D/ACK telemetry, 8-byte SHA-256 integrity status, and download verified files. |
| **Guest Preview** | `/guest` | Read-only system architecture overview and simulated portal previews (`/guest/admin`, `/guest/source`, `/guest/receiver`). |

---

## 2. First-Time Setup & Signing In

### Option A: Local Setup (Interactive CLI)
1. Apply database migrations:
   ```bash
   flask --app app db upgrade
   ```
2. Create the initial admin account:
   ```bash
   python create_admin.py
   ```
3. Start the server:
   ```bash
   python app.py --host 0.0.0.0 --port 5000
   ```

### Option B: Cloud / Render Setup (Environment Variables)
If you do not have interactive shell access (for example, on Render Free tier), set these in your **Environment** tab before starting:
- `LORA_ADMIN_USERNAME` and `LORA_ADMIN_PASSWORD`
- Optional: `LORA_SOURCE_USERNAME` / `LORA_SOURCE_PASSWORD`
- Optional: `LORA_RECEIVER_USERNAME` / `LORA_RECEIVER_PASSWORD`

*(Usernames must be at least 3 characters and passwords at least 8 characters.)*

### Signing In
1. Open `/` in your browser to see the **Portal Selection** page.
2. Click **Admin Login**, **Source Login**, or **Receiver Login**.
3. Enter your username and password (use the **Show/Hide** button to verify typing) and click **Sign In**.

---

## 3. Admin Portal Guide (`/admin`)

The Admin Portal is organized into sections in the left sidebar:

### 3.1 Overview
- Shows live cards for **Fleet Readiness** (`X / Y Ready`), **Portal Accounts**, active **Radio Profile**, and **Broadcast State**.

### 3.2 User Management
- **Create Account**: Add `source` or `receiver` accounts (usernames min 3 chars, passwords min 8 chars).
- **Manage Existing Users**: Activate/deactivate accounts or reset passwords. The last active admin account is protected from deactivation.

### 3.3 Node Management
- Add, edit, enable/disable, or remove **Relay** and **Receiver** nodes.
- Each node has:
  - **ID**: Unique integer node ID.
  - **Role**: `relay` or `receiver`.
  - **Label**: Human-readable name (e.g., `Relay H1`, `Receiver ED2`).
  - **Host & Port**: LAN IP/hostname and `node_agent.py` port (default `5001`, range `1024–65535`).
  - **Drop Rates (`drop_dl`, `drop_d2d`)**: Simulated downlink and D2D packet drop probabilities (`0.0` to `1.0`) used in **Local Sim** mode.

### 3.4 LoRa Configuration
Configure radio and protocol parameters (automatically synced to `runtime_config.json` across all nodes so `Schedule.digest()` matches):
- **Frequency Band**: `IN865` (866.125 MHz), `EU868` (868.125 MHz), or `US915` (915.125 MHz).
- **Air Data Rate**: `0.3k` to `62.5k`.
- **TX Power**: `10`, `13`, `17`, or `22` dBm.
- **Duty Cycle (%)**: Controls airtime budget per superslot (for Local Sim tests, `5%` or `10%` provides ample D2D slots; very high duty cycles may yield `S_D2D = 0`).
- **Driver Mode**:
  - `Local Sim` (`sim`): Runs simulated radio nodes locally without hardware.
  - `E22 Hardware` (`e22`): Communicates over UART/GPIO with physical E22-900T22D modules.

### 3.5 Broadcast Control, Local Sim & Logs
1. In **Local Sim** mode, click **Start Local Sim Nodes** before starting a broadcast.
2. Upload a file or let a Source user start a broadcast from `/source`.
3. Watch real-time **TX**, **Relay**, and **Receiver** logs in the **Logs** tab.
4. Inspect past sessions and per-node telemetry in **Broadcast History**.

### 3.6 Profile
- Change your own password at any time (invalidates other active sessions for security).

---

## 4. Source Portal Guide (`/source`)

1. Sign in as a `source` user at `/login?next=/source`.
2. **Select Target Receiver**: Choose an online, LoRa-ready receiver from the dropdown.
3. **Upload Payload**: Select a binary/firmware file (up to **4 MB**).
4. **Start Broadcast**: Click **Start Broadcast**. LoRaMesh runs RFC 5053 validation, syncs `runtime_config.json`, and launches the transmission (`SETUP → DL → D2D → ACK`).
5. **Monitor Progress**: Track the live phase pill, progress percentage, ACK count, TX logs, and your **Broadcast History**.
6. You can click **Stop Broadcast** at any time to abort an active session you own.

---

## 5. Receiver Portal Guide (`/receiver`)

1. Sign in as a `receiver` user at `/login?next=/receiver`.
2. **Readiness Status**: Confirm the receiver node is online and LoRa-ready.
3. **Live Reception Telemetry**:
   - **Current Superslot** & **Decoded Batches**
   - **Symbols Received / Total K**
   - **D2D Heard** & **ACKs Sent**
4. **Integrity & Download**:
   - Once decoding completes, LoRaMesh checks the **8-byte SHA-256 prefix**.
   - When `SHA-256 check OK` appears, click **Download Received File** to save the payload with its original filename.

---

## 6. Hardware Deployment (Raspberry Pi + E22-900T22D)

1. Install dependencies on all Raspberry Pis:
   ```bash
   pip install -r requirements.txt
   sudo apt install -y python3-serial python3-gpiozero python3-lgpio
   ```
2. Start `node_agent.py` on each **Relay** and **Receiver** Pi:
   ```bash
   # Relay Pi 1
   python3 node_agent.py --role relay --id 0 --port 5001

   # Receiver Pi
   python3 node_agent.py --role receiver --id 2 --port 5001
   ```
3. Start `app.py` on the **TX Gateway Pi**:
   ```bash
   python3 app.py --host 0.0.0.0 --port 5000
   ```
4. In **Admin Portal → Node Management**, enter each Pi's LAN IP and port `5001`.
5. In **Admin Portal → LoRa Configuration**, set Driver Mode to **E22 Hardware**, pick your regional band (`IN865`, `EU868`, or `US915`), and save.

---

## 7. Troubleshooting

| Symptom | Cause & Solution |
| --- | --- |
| **"No administrator account exists yet"** on `/login` | Run `python create_admin.py` on the host, or set `LORA_ADMIN_USERNAME` and `LORA_ADMIN_PASSWORD` environment variables and restart. |
| **HTTP 503 — Service Temporarily Unavailable** | Database is unreachable. Verify PostgreSQL is running and `DATABASE_URL` is correct. |
| **Target receiver shows Offline / Not Ready** | In Local Sim, click **Start Local Sim Nodes** in `/admin`. On hardware, confirm `node_agent.py` is running on port `5001` and reachable over LAN. |
| **`S_D2D = 0` or slow D2D recovery** | Adjust Duty Cycle to `5%` or `10%` in **LoRa Configuration** so D2D superslots are allocated. |
| **Download button disabled on Receiver** | Wait until all batches decode and the 8-byte SHA-256 prefix check passes. |
