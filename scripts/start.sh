#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="/usr/bin/python3"
if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
  PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
fi

if [[ -d "$ROOT_DIR/.pydeps" ]]; then
  export PYTHONPATH="$ROOT_DIR/.pydeps:${PYTHONPATH:-}"
  export PATH="$ROOT_DIR/.pydeps/bin:$PATH"
fi

STREAMLIT_BIN="streamlit"
if [[ -x "$ROOT_DIR/.venv/bin/streamlit" ]]; then
  STREAMLIT_BIN="$ROOT_DIR/.venv/bin/streamlit"
fi

# 1. Build C packet engine if cmake and libpcap headers are present
if command -v cmake >/dev/null 2>&1 && [[ -f /usr/include/pcap.h || -f /usr/include/pcap/pcap.h ]]; then
  echo "[start.sh] Building C packet engine..."
  mkdir -p src/c_engine/build
  cmake -S src/c_engine -B src/c_engine/build
  cmake --build src/c_engine/build
else
  echo "[start.sh] Skipping CMake build (cmake or libpcap-dev headers not found)."
fi

# 2. Ensure baseline ML models exist
"$PYTHON_BIN" -c "import sys; sys.path.insert(0, 'src/python'); from anomaly_detector import HybridMLModels; HybridMLModels()"

# 3. Launch Python intelligence engine
echo "[start.sh] Starting Python TrafficProcessor..."
"$PYTHON_BIN" src/python/main.py --config config/config.json &
ENGINE_PID=$!

cleanup() {
  echo "[start.sh] Stopping services..."
  kill "$ENGINE_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# 4. Launch Streamlit dashboard
echo "[start.sh] Starting Streamlit dashboard on http://localhost:8501 ..."
exec "$STREAMLIT_BIN" run src/python/dashboard.py --global.developmentMode false --server.headless true --server.port 8501 --server.address 127.0.0.1
