# LoRaMesh — D2D-Aided LoRa Update Broadcast System

Web control dashboard and Flask orchestration bridge wrapping `source_pi.py`, `relay_pi.py`, and `receiver_pi.py` without modifying the original protocol scripts.

## Files Added
- `app.py` — TX Gateway Flask server (Port `5000`): serves the dashboard UI, polls Relay/Receiver agents, syncs shared `runtime_config.json` before `SETUP`, launches `source_pi.py`, streams live logs, and proxies file downloads.
- `node_agent.py` — Lightweight Flask agent (Port `5001` default) for Relay and Receiver Pis: exposes `/ping`, `/config`, `/received_file`, `/logs`, and `/stop`.
- `lora_config.py` — Translates UI controls (`freq_band`, `tx_power`, `air_rate`, `duty_cycle`, `chunk_size`, `mode`, `driver`) into the nested `config.json` schema so `Schedule.digest()` matches across all nodes.
- `templates/lora_d2d_dashboard.html` — Control UI supporting 3-node (`TX-H-RX`) and 4-node (`TX-H-H-RX`) topologies, editable node IPs (`nodes.json`), and Hardware (`E22`) vs. `Local Sim` mode.

## Raspberry Pi Deployment
Install dependencies on all Pis:
```bash
pip install -r requirements.txt
sudo apt install -y python3-serial python3-gpiozero python3-lgpio
```

1. **Relay Pi 1:**
   ```bash
   python3 node_agent.py --role relay --id 0 --port 5001
   ```
2. **Relay Pi 2 (optional, for 4-node `TX-H-H-RX`):**
   ```bash
   python3 node_agent.py --role relay --id 1 --port 5001
   ```
3. **Receiver Pi:**
   ```bash
   python3 node_agent.py --role receiver --id 2 --port 5001
   ```
4. **TX Gateway Pi:**
   ```bash
   python3 app.py --port 5000
   ```
5. Open `http://<TX_PI_IP>:5000` in a browser, click **Edit Node IPs** to enter your Relay/Receiver Pi LAN IPs, switch mode to **E22 Hardware**, upload a file, and click **Dump to TX Pi & Start Broadcast**.

## Local Simulation Testing (No LoRa Hardware Needed)
1. Run `python app.py` on your computer.
2. Open `http://127.0.0.1:5000`.
3. Ensure **Local Sim** is selected and click **Start Local Sim Nodes**.
4. Upload any test file (e.g., 1 KB–10 KB), set Duty Cycle to `5%` or `10%` (note: high duty cycles may yield `S_D2D = 0` slots), and click **Dump to TX Pi & Start Broadcast**.
5. Watch live logs across TX, Relay, and Receiver tabs, then click **Download Received File**.
