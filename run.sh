#!/usr/bin/env bash
# CyberShield launcher for Linux/macOS/WSL. Binds to 127.0.0.1 only.
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
PORT=${CYBERSHIELD_PORT:-8000}
if [ ! -x venv/bin/python ]; then
  echo "[*] Creating virtual environment..."
  "$PY" -m venv venv
fi
echo "[*] Installing / checking Python dependencies..."
venv/bin/python -m pip install --disable-pip-version-check -q -r requirements.txt
# Accelerators from CyberShield 4.0.0's uvicorn[standard] are not needed; remove leftovers.
venv/bin/python -m pip uninstall -y -q httptools uvloop watchfiles websockets >/dev/null 2>&1 || true
echo "[*] Installing optional YARA support (a failure here is not fatal)..."
venv/bin/python -m pip install --disable-pip-version-check -q -r requirements-optional.txt >/dev/null 2>&1 || true
echo "[*] Preflight: checking that every library can be loaded..."
if ! venv/bin/python scripts/preflight.py; then
  echo "[ERROR] CyberShield was not started because a required component failed the preflight check."
  exit 1
fi
echo "[*] Starting CyberShield at http://127.0.0.1:${PORT}"
exec venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port "$PORT" --http h11 --ws none --loop asyncio
