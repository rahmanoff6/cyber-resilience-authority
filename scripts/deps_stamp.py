"""Launcher helper: skip the dependency install and the preflight when nothing has changed.

    python scripts/deps_stamp.py check    exit 0: unchanged since the last full check, exit 1: run it
    python scripts/deps_stamp.py write    record the current state after a successful full check
    python scripts/deps_stamp.py clear    forget it, so the next start runs the full check

run.bat and run.sh use it so that a normal start goes straight to the server. The full check
(pip install, optional YARA, preflight) runs again after any change to the requirements, the
preflight script, the Cyber Resilience Authority version or the Python interpreter, after a failed start, and
whenever the launcher is started with --check. The stamp lives inside the virtual environment,
so a fresh venv always gets the full check. Standard library only.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STAMP = Path(sys.prefix) / ".cybershield-deps"
WATCHED = ("requirements.txt", "requirements-optional.txt", "scripts/preflight.py", "backend/version.py")


def fingerprint() -> str:
    digest = hashlib.sha256(f"{sys.executable}|{sys.version}".encode())
    for name in WATCHED:
        path = ROOT / name
        digest.update(f"|{name}|".encode())
        digest.update(path.read_bytes() if path.is_file() else b"missing")
    return digest.hexdigest()


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) > 1 else "check"
    if command == "write":
        STAMP.write_text(fingerprint(), encoding="ascii")
        return 0
    if command == "clear":
        STAMP.unlink(missing_ok=True)
        return 0
    try:
        return 0 if STAMP.read_text(encoding="ascii").strip() == fingerprint() else 1
    except OSError:
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
