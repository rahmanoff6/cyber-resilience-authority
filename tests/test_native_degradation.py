"""A blocked native library must disable one feature, never the whole application.

Each scenario runs the real app in a fresh interpreter in which selected modules fail to
import with Windows' "An Application Control policy has blocked this file" error.
"""
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BLOCKER_DIR = Path(__file__).resolve().parent / "blocker"

DRIVER = r"""
import io, json, warnings
warnings.simplefilter("ignore")
from fastapi.testclient import TestClient
from backend.main import app

def jpeg():
    from PIL import Image
    buf = io.BytesIO(); Image.new("RGB", (32, 32), (90, 120, 150)).save(buf, "JPEG"); return buf.getvalue()

def mp4_bytes():
    return b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 64

out = {}
with TestClient(app) as c:
    health = c.get("/api/health").json()
    out["native"] = {k: [v["available"], v["blocked_by_policy"]] for k, v in health["capabilities"]["native"].items()}
    out["url"] = c.post("/api/url/check", json={"url": "https://paypal.com.evil.top/"}).status_code
    out["text"] = c.post("/api/text/check", json={"text": "URGENT: verify your password now or lose access"}).status_code
    triage = c.post("/api/ransomware/file-check", files={"file": ("a.bin", b"MZ" + b"\x00" * 200, "application/octet-stream")})
    out["triage"] = triage.status_code
    out["yara_check"] = next((ch["status"] for ch in triage.json().get("checks", []) if "yara" in ch["id"].lower()), None)
    out["yara_detail"] = next((ch["detail"] for ch in triage.json().get("checks", []) if "yara" in ch["id"].lower()), None)
    try:
        image = jpeg()
    except Exception:
        image = b"\xff\xd8\xff\xe0" + b"\x00" * 64  # Pillow blocked: send JPEG-looking bytes
    r = c.post("/api/deepfake/check", files={"file": ("a.jpg", image, "image/jpeg")})
    out["image"] = [r.status_code, r.json().get("detail", "")[:200] if r.status_code != 200 else r.json()["risk_level"]]
    r = c.post("/api/deepfake/check", files={"file": ("a.mp4", mp4_bytes(), "video/mp4")})
    out["video"] = [r.status_code, r.json().get("detail", "")[:200]]
    r = c.get("/api/system/live")
    out["system"] = [r.status_code, r.json().get("detail", "")[:200] if r.status_code != 200 else r.json()["resource_pressure"]]
    out["ml_models"] = c.get("/api/ml/models").status_code
    out["feeds"] = c.get("/api/threat-intel/feeds").status_code
print("RESULT " + json.dumps(out))
"""


def run_app(block: str, extra_env: dict | None = None) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(BLOCKER_DIR), str(ROOT)])
    env["CS_SIMULATE_BLOCK"] = block
    env.update(extra_env or {})
    done = subprocess.run([sys.executable, "-c", DRIVER], cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
    line = next((l for l in done.stdout.splitlines() if l.startswith("RESULT ")), None)
    assert line, f"app failed to run with {block!r} blocked:\n{done.stdout[-2000:]}\n{done.stderr[-3000:]}"
    return json.loads(line[7:])


def test_baseline_nothing_blocked():
    out = run_app("")
    assert all(available for available, _ in out["native"].values())
    assert out["url"] == out["text"] == out["triage"] == 200
    assert out["image"][0] == 200 and out["system"][0] == 200 and out["ml_models"] == out["feeds"] == 200


def test_opencv_blocked_disables_only_video():
    out = run_app("cv2")
    assert out["native"]["media_video"] == [False, True] and out["native"]["media_image"] == [True, False]
    assert out["url"] == out["text"] == out["triage"] == 200
    assert out["image"] == [200, "unknown"]
    assert out["video"][0] == 503 and "Application Control" in out["video"][1]


def test_numpy_blocked_disables_media_but_triage_still_works():
    out = run_app("numpy")
    assert out["native"]["media_image"][0] is False and out["native"]["media_video"][0] is False
    assert out["url"] == out["text"] == out["triage"] == 200
    assert out["image"][0] == 503 and "Application Control" in out["image"][1]


def test_pillow_blocked_disables_image_analysis():
    out = run_app("PIL")
    assert out["native"]["media_image"] == [False, True]
    assert out["image"][0] == 503 and out["url"] == 200


def test_yara_blocked_is_reported_accurately():
    out = run_app("yara")
    assert out["native"]["yara"] == [False, True]
    assert out["triage"] == 200 and out["yara_check"] == "not_performed"
    assert "Application Control" in out["yara_detail"]


def test_sqlalchemy_extension_blocked_falls_back_to_pure_python():
    # Reproduces the reported start-up crash: let SQLAlchemy try its compiled extension and block it.
    out = run_app("sqlalchemy.cyextension", {"DISABLE_SQLALCHEMY_CEXT_RUNTIME": ""})
    assert out["url"] == out["text"] == 200


def test_everything_optional_blocked_at_once():
    out = run_app("numpy,PIL,cv2,yara,psutil")
    assert not any(available for available, _ in out["native"].values())
    assert out["url"] == out["text"] == out["triage"] == 200
    assert out["image"][0] == 503 and out["video"][0] == 503
    assert out["system"][0] == 503 and out["ml_models"] == out["feeds"] == 200


def test_psutil_blocked_disables_only_the_host_monitor():
    out = run_app("psutil")
    assert out["native"]["system_monitor"] == [False, True]
    assert out["system"][0] == 503 and "Application Control" in out["system"][1]
    assert out["url"] == out["text"] == out["triage"] == out["ml_models"] == 200 and out["image"][0] == 200


def test_ml_extras_blocked_never_break_text_analysis():
    out = run_app("torch,sentence_transformers")
    assert out["text"] == out["ml_models"] == 200


# ── Preflight script ───────────────────────────────────────────────────────────
def run_preflight(block: str):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(BLOCKER_DIR)
    env["CS_SIMULATE_BLOCK"] = block
    return subprocess.run([sys.executable, str(ROOT / "scripts" / "preflight.py")], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=300)


def test_preflight_ok_when_only_optional_library_blocked():
    done = run_preflight("cv2")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "[BLOCKED] opencv-python-headless" in done.stdout
    assert "[OK     ] import backend.main" in done.stdout
    assert "Application Control refused" in done.stdout


def test_preflight_fails_when_required_library_blocked():
    done = run_preflight("sqlalchemy")
    assert done.returncode == 1
    assert "[BLOCKED] sqlalchemy" in done.stdout and "cannot start" in done.stdout


def test_preflight_classifies_messages():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import preflight
    finally:
        sys.path.pop(0)
    assert preflight.classify(3, "FAIL ImportError: DLL load failed while importing x: An Application Control policy "
                                 "has blocked this file.", "")[0] == "BLOCKED"
    assert preflight.classify(3, "FAIL ModuleNotFoundError: No module named 'yara'", "")[0] == "MISSING"
    assert preflight.classify(0, "OK 1.2.3", "") == ("OK", "1.2.3")
    assert preflight.classify(-11, "", "Segmentation fault")[0] == "ERROR"
    vc = preflight.classify(3, "FAIL ImportError: DLL load failed while importing x: The specified module could not be found.", "")
    assert vc[0] == "ERROR" and "Visual C++" in vc[1]


# ── Regressions from the adversarial review ───────────────────────────────────
NUMPY_CORE = "numpy._core._multiarray_umath"  # the compiled file Windows would actually refuse (NumPy 2.x)


def test_preflight_reports_blocked_numpy_core_as_blocked_with_cause():
    done = run_preflight(NUMPY_CORE)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "[BLOCKED] numpy" in done.stdout and "[BLOCKED] opencv-python-headless" in done.stdout
    assert "DLL load failed while importing _multiarray_umath" in done.stdout
    assert "exit code 3" not in done.stdout and "IMPORTANT: PLEASE READ" not in done.stdout
    assert "Application Control refused" in done.stdout


def test_app_reports_numpy_root_cause_not_banner():
    out = run_app(NUMPY_CORE)
    assert out["native"]["media_image"] == [False, True] and out["native"]["media_video"] == [False, True]
    assert out["image"][0] == 503 and out["url"] == out["triage"] == 200


def test_preflight_pydantic_core_advice_downgrades_pydantic_not_core():
    done = run_preflight("pydantic_core")
    assert done.returncode == 1
    assert "[BLOCKED] pydantic-core" in done.stdout
    assert 'pip install "pydantic<' in done.stdout and "do not downgrade pydantic-core on its own" in done.stdout


def test_preflight_sqlite_advice():
    done = run_preflight("sqlite3,_sqlite3")
    assert done.returncode == 1 and "[BLOCKED] sqlite3 (part of Python)" in done.stdout
    assert "pip cannot replace it" in done.stdout


def test_classify_handles_stray_output_and_multiline():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import preflight
    finally:
        sys.path.pop(0)
    stdout = 'OpenCV bindings requires "numpy" package.\nFAIL ImportError: DLL load failed while importing x: ' \
             "An Application Control policy has blocked this file.\n"
    assert preflight.classify(3, stdout, "")[0] == "BLOCKED"


def test_probe_survives_non_import_errors(tmp_path, monkeypatch):
    from backend import native
    (tmp_path / "cs_broken_module.py").write_text("raise RuntimeError('broken at import time')")
    monkeypatch.syspath_prepend(str(tmp_path))
    result = native.probe("cs_broken_module")
    assert result["available"] is False and "RuntimeError: broken at import time" in result["error"]
