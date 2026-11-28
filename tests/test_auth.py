"""The single owner account: who can create it, who gets in, and what stays closed."""
import json

import pytest
from fastapi.testclient import TestClient

from backend import auth, security
from backend.main import app

LOCAL = "http://127.0.0.1:8000"
OWNER = {"username": "owner", "password": "a long test password 42"}


@pytest.fixture(autouse=True)
def fresh_account(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "ACCOUNT_FILE", tmp_path / "owner_account.json")
    monkeypatch.setattr(auth, "ITERATIONS", 1000)  # fast hashing; the real value is checked below
    auth.sessions.clear()
    auth.throttle.clear()
    yield
    auth.sessions.clear()
    auth.throttle.clear()


def browser(base_url: str = LOCAL, address: str = "127.0.0.1", **headers) -> TestClient:
    return TestClient(app, base_url=base_url, client=(address, 50000), headers=headers)


def test_password_hashing_uses_a_slow_salted_hash():
    source = (auth.Path(auth.__file__)).read_text(encoding="utf-8")
    assert "ITERATIONS = 600_000" in source and 'pbkdf2_hmac("sha256"' in source
    auth.create_account("owner", OWNER["password"])
    record = json.loads(auth.ACCOUNT_FILE.read_text(encoding="utf-8"))
    assert OWNER["password"] not in json.dumps(record) and len(bytes.fromhex(record["salt"])) == 16


def test_everything_but_signing_in_is_closed_without_a_session():
    with browser() as client:
        for path in ("/api/health", "/api/history", "/api/system/live", "/api/ml/models"):
            assert client.get(path).status_code == 401, path
        assert client.post("/api/url/check", json={"url": "https://example.com"}).status_code == 401
        assert client.get("/openapi.json").status_code == 401
        for path in ("/docs", "/redoc", "//api/health"):
            response = client.get(path, follow_redirects=False)
            assert response.status_code == 303 and response.headers["location"] == "/", path
        page = client.get("/")
        assert page.status_code == 200 and 'id="login-form"' in page.text and "module-pill" not in page.text
        assert client.get("/static/js/login.js").status_code == 200


def test_owner_is_created_once_on_this_computer_and_signs_in():
    with browser() as client:
        assert client.get("/api/auth/status").json() == {
            "registered": False, "authenticated": False, "username": None, "can_register": True}
        assert client.post("/api/auth/register", json={**OWNER, "password": "short"}).status_code == 422
        created = client.post("/api/auth/register", json=OWNER)
        assert created.status_code == 201
        cookie = created.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie
        assert client.get("/api/health").status_code == 200 and "module-pill" in client.get("/").text
        second = client.post("/api/auth/register", json={"username": "other", "password": "another long password"})
        assert second.status_code == 403
        assert client.post("/api/auth/logout", json={}).status_code == 200
        assert client.get("/api/health").status_code == 401
        assert client.post("/api/auth/login", json={**OWNER, "password": "wrong password 000"}).status_code == 401
        assert client.post("/api/auth/login", json=OWNER).status_code == 200
        assert client.get("/api/health").status_code == 200


@pytest.mark.parametrize("make", [
    lambda: browser(address="192.168.1.50", base_url="http://192.168.1.20:8000"),   # same Wi-Fi
    lambda: browser(base_url="http://abc-def.trycloudflare.com", **{"cf-connecting-ip": "203.0.113.9"}),  # public link
    lambda: browser(**{"x-forwarded-for": "203.0.113.9"}),                        # any proxy in front
])
def test_nobody_elsewhere_can_create_the_owner(make, monkeypatch):
    monkeypatch.setattr(security, "settings", security.settings.__class__(
        allow_remote_clients=True, allowed_hosts=("127.0.0.1", "192.168.1.20", "abc-def.trycloudflare.com")))
    with make() as client:
        assert client.get("/api/auth/status").json()["can_register"] is False
        refused = client.post("/api/auth/register", json=OWNER)
        assert refused.status_code == 403 and not auth.account_exists()


def test_public_link_signs_in_with_a_secure_cookie(monkeypatch):
    auth.create_account(OWNER["username"], OWNER["password"])
    monkeypatch.setattr(security, "EXTRA_HOSTS", {"abc-def.trycloudflare.com"})
    with browser(base_url="http://abc-def.trycloudflare.com",
                 **{"cf-connecting-ip": "203.0.113.9", "x-forwarded-proto": "https"}) as client:
        response = client.post("/api/auth/login", json=OWNER, headers={"origin": "https://abc-def.trycloudflare.com"})
        assert response.status_code == 200 and "secure" in response.headers["set-cookie"].lower()
    with browser(base_url="http://other.trycloudflare.com") as client:
        assert client.get("/").status_code == 400  # only the opened link's name is accepted


def test_guessing_is_slowed_down_without_locking_out_the_computer():
    auth.create_account(OWNER["username"], OWNER["password"])
    wrong = {**OWNER, "password": "not the password"}
    with browser(**{"cf-connecting-ip": "203.0.113.9"}) as stranger:
        codes = [stranger.post("/api/auth/login", json=wrong).status_code for _ in range(6)]
        assert codes == [401] * 5 + [429]
        assert stranger.post("/api/auth/login", json=OWNER).status_code == 429  # even the right password waits
    for number in range(30):  # many addresses: all remote sign-ins pause
        auth.throttle.failed(f"198.51.100.{number}", local=False)
    with browser(**{"cf-connecting-ip": "198.51.100.200"}) as remote:
        assert remote.post("/api/auth/login", json=OWNER).status_code == 429
    with browser() as at_the_computer:
        assert at_the_computer.post("/api/auth/login", json=OWNER).status_code == 200


def test_removing_the_account_ends_every_session():
    with browser() as client:
        assert client.post("/api/auth/register", json=OWNER).status_code == 201
        auth.ACCOUNT_FILE.unlink()  # what scripts/reset_owner.py does
        assert client.get("/api/health").status_code == 401
        assert client.get("/api/auth/status").json()["can_register"] is True
