"""Test isolation: never touch the real database, results directory, Ollama or provider keys.

Environment variables are set before any ``backend`` module is imported (conftest is
loaded first), because configuration is read at import time.
"""
import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="cybershield-tests-"))
os.environ["CYBERSHIELD_DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["CYBERSHIELD_EVALUATION_DIR"] = str(_TMP / "evaluation")
os.environ["CYBERSHIELD_DATA_DIR"] = str(_TMP / "data")  # downloaded reference data (GeoIP) stays out of the tree
# Port 9 (discard) refuses connections immediately: AI paths deterministically degrade.
os.environ["CYBERSHIELD_OLLAMA_URL"] = "http://127.0.0.1:9"
os.environ["CYBERSHIELD_RATE_LIMIT_PER_MINUTE"] = "0"
# Pin HTTP-surface settings so a developer's .env cannot change test behaviour.
os.environ["CYBERSHIELD_ALLOWED_HOSTS"] = "localhost,127.0.0.1,[::1],testserver"
os.environ["CYBERSHIELD_CORS_ORIGINS"] = "http://localhost:8000,http://127.0.0.1:8000"
os.environ["CYBERSHIELD_ALLOW_REMOTE"] = "0"
os.environ["CYBERSHIELD_EXTRA_HOSTS"] = ""
for key in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "ABUSECH_AUTH_KEY"):
    os.environ[key] = ""

import pytest  # noqa: E402


@pytest.fixture(scope="session")
def tmp_root() -> Path:
    return _TMP


@pytest.fixture()
def client():
    """The app as the signed-in owner (tests/test_auth.py covers signing in itself)."""
    from fastapi.testclient import TestClient

    from backend import auth
    from backend.main import app
    with TestClient(app) as test_client:
        test_client.cookies.set(auth.COOKIE, auth.sessions.create("tester"))
        yield test_client


def fake_ollama(payload: dict):
    """Return an async stand-in for analyze_text_with_ollama / analyze_image_with_ollama."""
    async def _fake(*args, **kwargs):
        return {**payload, "_attempts": 1}
    return _fake
