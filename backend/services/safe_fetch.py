"""Opt-in, SSRF-safe page fetching for the URL deep scan.

The URL engine never contacts a submitted URL on its own. Only when the user enables
"Deep scan" does PhishGuard download the page once, under these rules:

* http/https only; at most ``MAX_REDIRECTS`` redirects, each hop re-validated;
* the host must resolve only to public, globally routable addresses (loopback, private,
  link-local, multicast and reserved ranges are refused), and local-only names such as
  ``localhost`` or ``*.internal`` are never contacted, following the same privacy rule as threat
  intelligence lookups;
* no cookies, no JavaScript, no sub-resources: only the HTML text is read, capped at
  ``MAX_BYTES``, with a short timeout;
* a generic User-Agent; nothing about the user is sent.

Residual risk: a hostile DNS server can answer differently between our check and the HTTP
client's own resolution (DNS rebinding). Responses are only parsed as text, so the worst
case is reading a page from a private address that was never sent anywhere.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from backend.http_client import async_client
from backend.services.threat_intel.indicators import ip_not_applicable_reason, local_name_reason

MAX_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5
TIMEOUT_SECONDS = 8.0
USER_AGENT = "Mozilla/5.0 (compatible; CyberShield-DeepScan/4.1; +local analysis)"


class FetchRefused(ValueError):
    """The destination may not be contacted (non-public address, local name, bad scheme)."""


@dataclass
class FetchResult:
    requested_url: str
    final_url: str | None = None
    status_code: int | None = None
    redirects: list[str] = field(default_factory=list)
    content_type: str | None = None
    text: str = ""
    bytes_read: int = 0
    truncated: bool = False
    resolved_addresses: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status_code is not None

    def summary(self) -> dict:
        return {"requested_url": self.requested_url, "final_url": self.final_url, "status_code": self.status_code,
                "redirect_count": len(self.redirects), "redirects": self.redirects[:MAX_REDIRECTS],
                "content_type": self.content_type, "bytes_read": self.bytes_read, "truncated": self.truncated,
                "resolved_addresses": self.resolved_addresses[:6], "error": self.error}


def _resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0].split("%", 1)[0] for info in infos})


async def check_destination(url: str) -> list[str]:
    """Raise FetchRefused unless ``url`` points to a public host; return its addresses."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"}:
        raise FetchRefused("Only http and https pages can be fetched")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise FetchRefused("URL has no host")
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is None:
        reason = local_name_reason(host)
        if reason:
            raise FetchRefused(reason)
        try:
            addresses = await asyncio.to_thread(_resolve, host)
        except (socket.gaierror, UnicodeError) as exc:
            raise FetchRefused(f"Host {host} does not resolve ({type(exc).__name__})") from exc
    else:
        addresses = [str(literal)]
    for address in addresses:
        reason = ip_not_applicable_reason(ipaddress.ip_address(address))
        if reason:
            raise FetchRefused(f"{host} resolves to a non-public address ({address}); it is never contacted.")
    return addresses


def _charset(content_type: str | None) -> str:
    for part in (content_type or "").split(";"):
        key, _, value = part.strip().partition("=")
        if key.lower() == "charset" and value:
            return value.strip("\"' ")
    return "utf-8"


async def fetch_page(url: str, *, client: httpx.AsyncClient | None = None, timeout: float = TIMEOUT_SECONDS,
                     max_bytes: int = MAX_BYTES) -> FetchResult:
    """Download one HTML page under the rules in the module docstring. Never raises for network errors."""
    result = FetchResult(requested_url=url)
    own = client is None
    http = client or async_client(timeout=httpx.Timeout(timeout), follow_redirects=False,
                                       headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"})
    current = url
    try:
        for hop in range(MAX_REDIRECTS + 1):
            addresses = await check_destination(current)
            result.resolved_addresses = addresses
            async with http.stream("GET", current) as response:
                if response.is_redirect and response.headers.get("location"):
                    if hop == MAX_REDIRECTS:
                        result.error = f"More than {MAX_REDIRECTS} redirects"
                        result.status_code = response.status_code
                        break
                    current = urljoin(current, response.headers["location"])
                    result.redirects.append(current)
                    continue
                result.status_code = response.status_code
                result.final_url = str(response.url)
                result.content_type = response.headers.get("content-type")
                chunks, size = [], 0
                async for chunk in response.aiter_bytes():
                    room = max_bytes - size
                    if room <= 0:
                        result.truncated = True
                        break
                    chunks.append(chunk[:room])
                    size += min(len(chunk), room)
                    if len(chunk) > room:
                        result.truncated = True
                        break
                result.bytes_read = size
                result.text = b"".join(chunks).decode(_charset(result.content_type), errors="replace")
                break
    except FetchRefused as exc:
        result.error = str(exc)
    except httpx.TimeoutException:
        result.error = "The site did not respond in time"
    except httpx.HTTPError as exc:
        result.error = f"Network error ({type(exc).__name__})"
    except LookupError:  # unknown charset name
        result.error = "The page declared an unknown character set"
    finally:
        if own:
            await http.aclose()
    return result
