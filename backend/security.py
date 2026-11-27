"""HTTP-layer protections for a local-first service.

Cyber Resilience Authority binds to 127.0.0.1 and has no user accounts. The realistic attacks against
such a service come from *web pages the user visits*, not from the network:

* DNS rebinding: a hostile page rebinds its hostname to 127.0.0.1 and then reads the
  API as same-origin. Mitigated by a strict Host-header allowlist.
* Cross-site request forgery: multipart uploads are "simple" requests that skip CORS
  preflight. Mitigated by rejecting state-changing requests whose Origin /
  Sec-Fetch-Site show they came from another site.
* Accidental exposure: if someone starts Uvicorn on 0.0.0.0, requests from non-loopback
  clients are refused unless CYBERSHIELD_ALLOW_REMOTE=1 is set deliberately.
* Resource exhaustion: request bodies are capped before multipart parsing spools them
  to disk, and analysis endpoints are rate-limited per client.

All middleware here is pure ASGI so it also covers streaming bodies.
"""
from __future__ import annotations

import ipaddress
import json
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from backend.config import settings

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
STRICT_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
              "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
              "form-action 'self'")
# FastAPI's interactive docs load Swagger UI from jsDelivr with an inline bootstrap script.
DOCS_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
            "connect-src 'self'; frame-ancestors 'none'")


class BodyTooLarge(Exception):
    """Raised from the wrapped receive() when a streamed body exceeds the cap."""


def _header(scope, name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key == name:
            return value.decode("latin-1")
    return None


def _host_only(host_header: str) -> str:
    host_header = host_header.strip().lower()
    if host_header.startswith("["):
        return host_header.split("]", 1)[0] + "]"
    return host_header.rsplit(":", 1)[0] if host_header.count(":") == 1 else host_header


def _is_loopback(client_host: str | None) -> bool:
    if client_host in (None, "testclient"):  # Starlette's in-process TestClient
        return True
    try:
        address = ipaddress.ip_address(client_host)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return address.is_loopback or bool(mapped and mapped.is_loopback)


async def _send_json(send, status: int, detail: str, headers: list[tuple[bytes, bytes]] | None = None):
    body = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
                + (headers or [])})
    await send({"type": "http.response.body", "body": body})


class SecurityMiddleware:
    def __init__(self, app, *, max_body_bytes: int, rate_limit_per_minute: int | None = None):
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.rate_limit = settings.rate_limit_per_minute if rate_limit_per_minute is None else rate_limit_per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def _origin_allowed(self, scope) -> bool:
        if _header(scope, b"sec-fetch-site") == "cross-site":
            return False
        origin = _header(scope, b"origin")
        if not origin or origin == "null":
            return origin is None  # "null" origins (sandboxed frames, file://) are refused
        if origin in settings.cors_origins:
            return True
        host = _header(scope, b"host") or ""
        return urlsplit(origin).netloc.lower() == host.lower()

    def _rate_limited(self, client: str) -> float | None:
        if self.rate_limit <= 0:
            return None
        now = time.monotonic()
        window = self._hits[client]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= self.rate_limit:
            return 60 - (now - window[0])
        window.append(now)
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        client = (scope.get("client") or (None, None))[0]
        if not settings.allow_remote_clients and not _is_loopback(client):
            return await _send_json(send, 403, "Remote clients are disabled (local-only deployment).")
        host = _host_only(_header(scope, b"host") or "")
        if host not in settings.allowed_hosts:
            return await _send_json(send, 400, "Invalid Host header.")
        path, method = scope.get("path", ""), scope.get("method", "GET")
        if path.startswith("/api/") and method in UNSAFE_METHODS:
            if not self._origin_allowed(scope):
                return await _send_json(send, 403, "Cross-site request refused.")
            retry = self._rate_limited(client or "local") if method == "POST" else None
            if retry is not None:
                return await _send_json(send, 429, "Too many analysis requests; slow down.",
                                        [(b"retry-after", str(int(retry) + 1).encode())])
        declared = _header(scope, b"content-length")
        if declared and declared.isdigit() and int(declared) > self.max_body_bytes:
            return await _send_json(send, 413, "Request body too large.")

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    raise BodyTooLarge()
            return message

        csp = DOCS_CSP if path in ("/docs", "/redoc") else STRICT_CSP

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {k.lower() for k, _ in headers}
                extra = {
                    b"x-content-type-options": b"nosniff", b"x-frame-options": b"DENY",
                    b"referrer-policy": b"no-referrer", b"content-security-policy": csp.encode(),
                    b"permissions-policy": b"camera=(), microphone=(), geolocation=(self), interest-cohort=()",
                    b"cross-origin-opener-policy": b"same-origin", b"cross-origin-resource-policy": b"same-origin",
                }
                if path.startswith("/api/"):
                    extra[b"cache-control"] = b"no-store"
                headers += [(k, v) for k, v in extra.items() if k not in existing]
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, limited_receive, send_with_headers)
        except BodyTooLarge:
            await _send_json(send, 413, "Request body too large.")
