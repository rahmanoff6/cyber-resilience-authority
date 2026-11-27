"""Cyber Resilience Authority preflight: verify that every library can actually be loaded before starting.

    python scripts/preflight.py            (run.bat / run.sh call this automatically)

Each library is imported in its own subprocess, so a library that the operating system
refuses to load (for example Windows Smart App Control: "An Application Control policy
has blocked this file") is reported precisely instead of crashing the server at start-up.

Exit code 0: Cyber Resilience Authority can start (optional features may be unavailable).
Exit code 1: a required library is missing or blocked; the server would not start.
Standard library only.
"""
from __future__ import annotations

import importlib.metadata
import json
import os
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# English wording of Windows error 4551 (ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION) and its code forms.
# On non-English Windows the text is translated; such failures still get the "DLL load failed" hint.
POLICY_MARKERS = ("application control policy", "smart app control", "0x800711c7", "4551")

# (import name(s) separated by "|", package as shown, what it is for)
REQUIRED = [
    ("sqlite3", "sqlite3 (part of Python)", "SQLite database driver"),
    ("fastapi", "fastapi", "web framework"),
    ("pydantic_core", "pydantic-core", "request validation (native library)"),
    ("sqlalchemy", "sqlalchemy", "database (runs in pure-Python mode)"),
    ("uvicorn", "uvicorn", "web server"),
    ("h11", "h11", "HTTP/1.1 protocol for the web server"),
    ("httpx", "httpx", "HTTP client for Ollama and threat intelligence"),
    ("python_multipart|multipart", "python-multipart", "file uploads"),
    ("pefile", "pefile", "Windows executable parser"),
    ("publicsuffixlist", "publicsuffixlist", "registered-domain extraction"),
]
OPTIONAL = [
    ("numpy", "numpy", "deepfake image and video analysis"),
    ("PIL.Image", "pillow", "deepfake image analysis"),
    ("cv2", "opencv-python-headless", "deepfake video analysis and face detection for DeepEye"),
    ("yara", "yara-python", "YARA scanning in static file triage"),
    ("psutil", "psutil", "live host monitor on the Command Center"),
]

# The probe reports the *root* cause on a single line. NumPy, for example, wraps a failed
# compiled-module load in a multi-line ImportError ("IMPORTANT: PLEASE READ THIS ...
# Original error was: DLL load failed ..."), and OpenCV prints its own lines first.
_PROBE = r"""
import importlib, sys
error = None
for name in sys.argv[1].split("|"):
    try:
        module = importlib.import_module(name)
    except Exception as exc:
        root = exc
        while root.__cause__ is not None:
            root = root.__cause__
        text = str(root)
        if "Original error was:" in text:
            text = text.split("Original error was:", 1)[1]
        error = " ".join(f"{type(root).__name__}: {text}".split())
        continue
    print("OK " + str(getattr(module, "__version__", "") or ""))
    sys.exit(0)
print("FAIL " + (error or "unknown error"))
sys.exit(3)
"""


def _child_env() -> dict[str, str]:
    env = dict(os.environ)
    env["DISABLE_SQLALCHEMY_CEXT_RUNTIME"] = env.get("DISABLE_SQLALCHEMY_CEXT_RUNTIME") or "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def classify(returncode: int, stdout: str, stderr: str) -> tuple[str, str]:
    lines = (stdout or "").strip().splitlines()
    status_line = next((line for line in reversed(lines) if line == "OK" or line.startswith(("OK ", "FAIL "))), "")
    if returncode == 0 and status_line.startswith("OK"):
        return "OK", status_line[3:].strip()
    if status_line.startswith("FAIL "):
        detail = status_line[5:].strip()
    else:
        detail = " ".join((stderr or "").split())[-300:] or f"exit code {returncode}"
    everything = f"{stdout}\n{stderr}\n{detail}".lower()
    if any(marker in everything for marker in POLICY_MARKERS):
        return "BLOCKED", detail
    if detail.startswith("ModuleNotFoundError"):
        return "MISSING", detail
    if "dll load failed" in everything:
        return "ERROR", detail + "  [hint: if this is not a missing Microsoft Visual C++ runtime, " \
                                 "Windows Application Control may have blocked the file]"
    return "ERROR", detail


def probe(import_names: str) -> tuple[str, str]:
    try:
        done = subprocess.run([sys.executable, "-c", _PROBE, import_names], capture_output=True, cwd=ROOT,
                              env=_child_env(), timeout=180, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return "ERROR", "import timed out"
    return classify(done.returncode, done.stdout, done.stderr)


def probe_application() -> tuple[str, str]:
    """Import the real application exactly as the server will."""
    return probe("backend.main")


def _env_value(name: str, default: str) -> str:
    if os.environ.get(name):
        return os.environ[name]
    env_file = ROOT / ".env"
    if env_file.is_file():
        for line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            key, _, value = line.strip().partition("=")
            if key.strip() == name and value.strip():
                return value.strip().strip("\"'")
    return default


def check_ollama() -> tuple[str, str]:
    base = _env_value("CYBERSHIELD_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    model = _env_value("CYBERSHIELD_OLLAMA_MODEL", "gemma3:4b")
    try:
        with urllib.request.urlopen(f"{base}/api/tags", timeout=3) as response:
            names = [m.get("name", "") for m in json.loads(response.read().decode("utf-8")).get("models", [])]
    except Exception:  # noqa: BLE001
        return "WARN", f"Ollama is not responding at {base}; analyses will run in degraded heuristic mode."
    if any(n == model or n.startswith(model + ":") for n in names):
        return "OK", f"Ollama responding; model {model} installed."
    return "WARN", f"Ollama responding, but model {model} is not installed (run: ollama pull {model})."


def _line(status: str, label: str, detail: str) -> str:
    return f"  [{status:<7}] {label:<32} {detail}"


def _minor_cap(distribution: str) -> str | None:
    """'2.14.3' -> '2.14', used to suggest '<2.14' (the previous minor series)."""
    try:
        major, minor = importlib.metadata.version(distribution).split(".")[:2]
        return f"{major}.{minor}"
    except Exception:  # noqa: BLE001
        return None


def required_advice(package: str) -> str:
    pip = "venv\\Scripts\\python.exe -m pip install"
    if package.startswith("sqlite3"):
        return ("sqlite3 is part of Python itself, so pip cannot replace it. Use WSL2 (see above) or ask "
                "your administrator to allow the file.")
    if package == "pydantic-core":
        cap = _minor_cap("pydantic") or "X.Y"
        return (f"do not downgrade pydantic-core on its own (pydantic requires an exact match). Downgrade "
                f"pydantic, which brings its matching pydantic-core:\n          {pip} \"pydantic<{cap}\"\n"
                f"        To keep it in new environments too, add the line  pydantic<{cap}  to requirements.txt.")
    cap = _minor_cap(package)
    target = f"{package}<{cap}" if cap else f"{package}<VERSION"
    return (f"install an older, widely used release, which Smart App Control is more likely (not certain) "
            f"to accept:\n          {pip} \"{target}\"")


GUIDANCE = """
  Windows Application Control refused to load the library marked BLOCKED. Smart App Control
  does this for compiled files that have no trusted signature and no established reputation
  with Microsoft's cloud service; an organisation's App Control for Business policy blocks
  whatever its rules do not allow. Cyber Resilience Authority does not require you to turn either off.
    * Optional library blocked: nothing to do. Cyber Resilience Authority starts; only the listed feature
      reports itself as unavailable.
    * Organisation-managed PC: ask your administrator to allow the file.
    * Alternative for any block: run Cyber Resilience Authority inside WSL2 (Ubuntu). Copy the project into
      the Linux file system (without the Windows venv folder), install python3-venv, then run
      ./run.sh there. See README.md, section "Windows: blocked native libraries".
"""


def main() -> int:
    print(f"  Python {sys.version.split()[0]} at {sys.executable}")
    if sys.version_info < (3, 10):
        print(_line("ERROR", "Python version", "Cyber Resilience Authority needs Python 3.10 or newer."))
        return 1
    entries = [(names, pkg, why, True) for names, pkg, why in REQUIRED] + \
              [(names, pkg, why, False) for names, pkg, why in OPTIONAL]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda e: probe(e[0]), entries))
    required_failed = optional_failed = blocked = False
    blocked_required: list[str] = []
    print("  Required libraries:")
    for (names, pkg, why, required), (status, detail) in zip(entries, results):
        if not required:
            continue
        required_failed |= status != "OK"
        blocked |= status == "BLOCKED"
        if status == "BLOCKED":
            blocked_required.append(pkg)
        print(_line(status, pkg, detail if status != "OK" else f"{detail} - {why}".strip(" -")))
    print("  Optional libraries:")
    for (names, pkg, why, required), (status, detail) in zip(entries, results):
        if required:
            continue
        optional_failed |= status != "OK"
        blocked |= status == "BLOCKED"
        shown = f"{detail} - {why}".strip(" -") if status == "OK" else f"{why} UNAVAILABLE: {detail}"
        print(_line(status, pkg, shown))
    app_status, app_detail = ("SKIPPED", "required libraries failed") if required_failed else probe_application()
    print("  Application:")
    print(_line(app_status, "import backend.main", "ready" if app_status == "OK" else app_detail))
    ollama_status, ollama_detail = check_ollama()
    print("  Local AI:")
    print(_line(ollama_status, "Ollama", ollama_detail))
    if blocked:
        print(GUIDANCE)
        for pkg in blocked_required:
            print(f"    * {pkg} (required) is blocked: {required_advice(pkg)}")
        if blocked_required:
            print("      Then run run.bat again.\n")
    if required_failed or app_status != "OK":
        print("  RESULT: Cyber Resilience Authority cannot start until the items above are fixed.")
        return 1
    print("  RESULT: ready" + (" (some optional features unavailable)" if optional_failed else "") + ".")
    return 0


if __name__ == "__main__":
    sys.exit(main())
