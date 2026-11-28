"""Single-owner sign-in.

Cyber Resilience Authority has exactly one account: the owner's. It can be created only once, and only
from the computer that runs the platform (a direct connection to localhost with no proxy or tunnel
headers), so nobody reaching it over Wi-Fi or a public link can claim it. Everything except the
sign-in page needs a session.

The account file holds a salted PBKDF2-SHA256 hash, never the password. Sessions live in memory:
restarting the server signs everyone out. A forgotten password is reset on the computer with
``python scripts/reset_owner.py``.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import deque
from pathlib import Path

from starlette.requests import Request

from backend.config import settings

COOKIE = "cra_session"
ITERATIONS = 600_000                      # OWASP recommendation for PBKDF2-HMAC-SHA256
MIN_PASSWORD, MIN_LOGIN = 10, 3
SESSION_IDLE_SECONDS = 3 * 24 * 3600
SESSION_MAX_SECONDS = 14 * 24 * 3600
FAILURE_WINDOW = 15 * 60
MAX_FAILURES_PER_CLIENT = 5               # then that address waits
MAX_FAILURES_REMOTE = 30                  # all remote addresses together; never blocks the computer itself
LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]")
PROXY_HEADERS = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
                 "cf-connecting-ip", "cf-ray", "true-client-ip")
# Reachable without a session: the sign-in page, its files and the sign-in calls.
PUBLIC_PATHS = ("/", "/favicon.ico")
PUBLIC_PREFIXES = ("/static/", "/api/auth/")

ACCOUNT_FILE: Path = settings.data_dir / "owner_account.json"


class AccountExists(Exception):
    """The one owner account has already been created."""


def account_exists() -> bool:
    return ACCOUNT_FILE.is_file()


def account_stamp() -> int | None:
    """Changes whenever the account file is replaced or removed, which ends older sessions."""
    try:
        return ACCOUNT_FILE.stat().st_mtime_ns
    except OSError:
        return None


def _hash(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def create_account(username: str, password: str) -> None:
    salt = secrets.token_bytes(16)
    record = {"username": username, "salt": salt.hex(), "hash": _hash(password, salt, ITERATIONS).hex(),
              "iterations": ITERATIONS, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    ACCOUNT_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:  # O_EXCL: two registrations at the same moment cannot both succeed
        handle = os.open(ACCOUNT_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise AccountExists from None
    with os.fdopen(handle, "w", encoding="utf-8") as file:
        json.dump(record, file)


def check_password(username: str, password: str) -> str | None:
    """The owner's login name when both match, else None (the same work is done either way)."""
    try:
        record = json.loads(ACCOUNT_FILE.read_text(encoding="utf-8"))
        salt, expected = bytes.fromhex(record["salt"]), bytes.fromhex(record["hash"])
        iterations, owner = int(record["iterations"]), str(record["username"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    password_ok = hmac.compare_digest(_hash(password, salt, iterations), expected)
    name_ok = hmac.compare_digest(username.strip().casefold().encode(), owner.casefold().encode())
    return owner if password_ok and name_ok else None


class SessionStore:
    """Random tokens kept in memory; only their hashes are stored."""

    def __init__(self) -> None:
        self._items: dict[str, list] = {}  # token hash -> [login, created, last seen, account stamp]
        self._lock = threading.Lock()

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def create(self, username: str) -> str:
        token, now = secrets.token_urlsafe(32), time.time()
        with self._lock:
            self._items[self._key(token)] = [username, now, now, account_stamp()]
        return token

    def get(self, token: str | None) -> str | None:
        if not token:
            return None
        now, key = time.time(), self._key(token)
        with self._lock:
            item = self._items.get(key)
            if item is None:
                return None
            username, created, seen, stamp = item
            if now - seen > SESSION_IDLE_SECONDS or now - created > SESSION_MAX_SECONDS or stamp != account_stamp():
                del self._items[key]
                return None
            item[2] = now
            return username

    def drop(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._items.pop(self._key(token), None)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


class Throttle:
    """Slows password guessing: a few wrong attempts and the address waits."""

    def __init__(self) -> None:
        self._clients: dict[str, deque[float]] = {}
        self._remote: deque[float] = deque()
        self._lock = threading.Lock()

    @staticmethod
    def _wait(times: deque[float], limit: int, now: float) -> float:
        while times and now - times[0] > FAILURE_WINDOW:
            times.popleft()
        return FAILURE_WINDOW - (now - times[0]) if len(times) >= limit else 0

    def retry_after(self, client: str, local: bool) -> float:
        now = time.monotonic()
        with self._lock:
            wait = self._wait(self._clients.get(client, deque()), MAX_FAILURES_PER_CLIENT, now)
            if not local:
                wait = max(wait, self._wait(self._remote, MAX_FAILURES_REMOTE, now))
            return wait

    def failed(self, client: str, local: bool) -> None:
        now = time.monotonic()
        with self._lock:
            self._clients.setdefault(client, deque()).append(now)
            if not local:
                self._remote.append(now)

    def succeeded(self, client: str) -> None:
        with self._lock:
            self._clients.pop(client, None)

    def clear(self) -> None:
        with self._lock:
            self._clients.clear()
            self._remote.clear()


sessions = SessionStore()
throttle = Throttle()


def _direct_client(request: Request) -> str | None:
    return request.client.host if request.client else None


def is_local_request(request: Request) -> bool:
    """True only for a browser on this computer opening localhost directly (no proxy, no tunnel)."""
    from backend.security import _host_only, _is_loopback
    return (_is_loopback(_direct_client(request))
            and _host_only(request.headers.get("host", "")) in LOCAL_HOSTS
            and not any(name in request.headers for name in PROXY_HEADERS))


def client_key(request: Request) -> str:
    """The visitor's address: behind a tunnel on this computer, the one the tunnel reports."""
    from backend.security import _is_loopback
    direct = _direct_client(request)
    if _is_loopback(direct):
        forwarded = request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return direct or "local"


def is_https(request: Request) -> bool:
    from backend.security import _is_loopback
    return request.url.scheme == "https" or (
        _is_loopback(_direct_client(request)) and request.headers.get("x-forwarded-proto") == "https")


class AuthMiddleware:
    """Default deny: every path that is not part of signing in needs a session."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        public = path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES)
        if scope["type"] != "http":  # the platform has no websockets
            return await send({"type": "websocket.close", "code": 1008})
        if public or sessions.get(Request(scope).cookies.get(COOKIE)) is not None:
            return await self.app(scope, receive, send)
        if path.startswith("/api/") or path == "/openapi.json":
            body = b'{"detail": "Sign in to continue."}'
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"cache-control", b"no-store"),
                                    (b"content-length", str(len(body)).encode())]})
        else:
            body = b""
            await send({"type": "http.response.start", "status": 303,
                        "headers": [(b"location", b"/"), (b"content-length", b"0")]})
        await send({"type": "http.response.body", "body": body})
