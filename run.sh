#!/usr/bin/env bash
# Cyber Resilience Authority launcher for Linux/macOS/WSL. Binds to 127.0.0.1 only.
# Quick start: when nothing changed since the last successful full check, the install and the
# preflight are skipped. "./run.sh --check" forces the full check.
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
PORT=${CYBERSHIELD_PORT:-8000}
if [ ! -x venv/bin/python ]; then
  echo "[*] Creating virtual environment..."
  "$PY" -m venv venv
fi
if [ "${1:-}" != "--check" ] && venv/bin/python scripts/deps_stamp.py check >/dev/null 2>&1; then
  echo "[*] Libraries unchanged since the last full check: install and preflight skipped."
  echo "    Run ./run.sh --check to repeat the full check."
else
  echo "[*] Installing / checking Python dependencies..."
  venv/bin/python -m pip install --disable-pip-version-check -q -r requirements.txt
  # Accelerators from version 4.0.0's uvicorn[standard] are not needed; remove leftovers.
  venv/bin/python -m pip uninstall -y -q httptools uvloop watchfiles websockets >/dev/null 2>&1 || true
  echo "[*] Installing optional YARA support (a failure here is not fatal)..."
  venv/bin/python -m pip install --disable-pip-version-check -q -r requirements-optional.txt >/dev/null 2>&1 || true
  echo "[*] Preflight: checking that every library can be loaded..."
  if ! venv/bin/python scripts/preflight.py; then
    echo "[ERROR] Cyber Resilience Authority was not started because a required component failed the preflight check."
    exit 1
  fi
  venv/bin/python scripts/deps_stamp.py write >/dev/null 2>&1 || true
fi
echo "[*] Starting Cyber Resilience Authority at http://127.0.0.1:${PORT}"
if ! venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port "$PORT" --http h11 --ws none --loop asyncio; then
  # The next start runs the full check again, which names the library and the reason.
  venv/bin/python scripts/deps_stamp.py clear >/dev/null 2>&1 || true
  echo "[ERROR] Cyber Resilience Authority stopped with an error. The next start runs the full check again."
  exit 1
fi
