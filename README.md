# AI-Based Network Firewall

Hybrid **C + Python** Linux network firewall MVP combining `libpcap` packet capture, a 6-layer hybrid detection engine, `nftables` IP enforcement, SQLite security logging, a Streamlit monitoring dashboard, and adaptive feedback-driven learning.

## Architecture

- **C Packet Engine (`src/c_engine/`)**: Captures IPv4 packets via `libpcap`, parses Ethernet/IPv4/TCP/UDP/ICMP headers, aggregates flow windows (`packet_count`, `bytes`, `syn_count`, `ack_count`, `unique_dst_ports`, traffic rates), and streams JSONL events over a Unix Domain Socket (`/tmp/ai_firewall.sock`).
- **6-Layer Hybrid Detection Engine (`src/python/detection.py`, `src/python/anomaly_detector.py`)**:
  1. **Signature detection**: Python rules for port scans, SYN floods, ICMP floods, and high-rate UDP volumetric traffic.
  2. **Statistical detection**: Rate thresholds and rolling z-score outlier checks.
  3. **Anomaly detection**: `scikit-learn` `IsolationForest` (suspiciousness signal, never standalone auto-block proof).
  4. **Classification**: `RandomForestClassifier` / `XGBClassifier` categorizing `Benign`, `PortScan`, `SYNFlood`, `VolumetricFlood`, and `Anomalous`.
  5. **Reputation analysis**: Threat intelligence IP/CIDR feed matching (`config/threat_intel.json` + `config/config.json`).
  6. **Behavioural analysis**: Per-source sliding time-series analysis for sustained suspicious activity and rate spikes.
- **Adaptive Learning (`src/python/database.py`, `src/python/anomaly_detector.py`)**: Administrators review alerts in the Streamlit dashboard, mark them as `malicious` or `legitimate` (false positive), persist feedback to SQLite, and retrain the Isolation Forest and Classification models to reduce false positives over time.
- **Firewall Enforcement (`src/python/firewall.py`)**: Manages temporary `nftables` blocks with TTL expiration, strict allowlist/loopback protection, and default `alert_only: true` safe mode.

## Setup

### System dependencies (Ubuntu/Debian)
```bash
sudo apt-get update && sudo apt-get install -y build-essential cmake libpcap-dev nftables
```

### Python dependencies
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### Build C Engine
```bash
cmake -S src/c_engine -B src/c_engine/build
cmake --build src/c_engine/build
```

## Running

```bash
# Run controlled synthetic demo through the full detection + SQLite + firewall pipeline
.venv/bin/python src/python/main.py --demo

# Start backend + Streamlit dashboard
bash scripts/start.sh

# In another terminal, capture IPv4 traffic across all Linux interfaces (requires root/CAP_NET_RAW).
# Use `-i any` for LAN traffic; the packet engine otherwise defaults to loopback (`lo`).
sudo ./src/c_engine/build/ai_firewall_engine -i any -s /tmp/ai_firewall.sock -w 1

# Run C packet engine against loopback (requires CAP_NET_RAW / root) or offline pcap
sudo ./src/c_engine/build/ai_firewall_engine -i lo -s /tmp/ai_firewall.sock -w 5
```

The C engine supports Linux cooked capture formats used by `-i any`; IPv6 packet parsing is not currently supported.

## Tests
```bash
.venv/bin/pytest tests/
```
