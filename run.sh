#!/usr/bin/env bash
# CyberShield launcher for Linux/macOS. Binds to 127.0.0.1 only.
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
if [ ! -x venv/bin/python ]; then
  echo "[*] Creating virtual environment..."
  "$PY" -m venv venv
fi
echo "[*] Installing / checking Python dependencies..."
venv/bin/python -m pip install --disable-pip-version-check -q -r requirements.txt
if venv/bin/python -m pip install --disable-pip-version-check -q -r requirements-optional.txt >/dev/null 2>&1; then
  echo "[OK] YARA support available."
else
  echo "[INFO] yara-python not installed; YARA checks will be reported as not performed."
fi
if venv/bin/python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:11434/api/tags', timeout=2)" >/dev/null 2>&1; then
  echo "[OK] Ollama API is responding."
else
  echo "[WARNING] Ollama is not responding; analyses will run in degraded heuristic mode (ollama pull gemma3:4b)."
fi
echo "[*] Starting CyberShield at http://127.0.0.1:8000"
exec venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
