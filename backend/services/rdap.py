"""Domain registration data over RDAP (the IETF successor of WHOIS, RFC 9082/9083).

Used only by the opt-in URL deep scan. The registry's RDAP server is found through IANA's
official bootstrap file (https://data.iana.org/rdap/dns.json, cached for a day). Only the
registered domain name is sent, and never for local-only names. Some country-code
registries publish no RDAP service; the result then says so instead of guessing.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

import httpx

from backend.http_client import async_client
from backend.services.threat_intel.indicators import local_name_reason

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL = 24 * 3600
TIMEOUT_SECONDS = 8.0
MAX_BYTES = 512 * 1024
USER_AGENT = "CyberShield-RDAP/4.1"
_bootstrap: dict[str, Any] = {"loaded_at": 0.0, "services": {}}


def _parse_bootstrap(document: dict) -> dict[str, str]:
    services: dict[str, str] = {}
    for tlds, urls in document.get("services", []):
        base = next((u for u in urls if u.startswith("https://")), urls[0] if urls else None)
        for tld in tlds:
            if base:
                services[tld.lower()] = base.rstrip("/") + "/"
    return services


async def _server_for(tld: str, client: httpx.AsyncClient) -> str | None:
    if time.monotonic() - _bootstrap["loaded_at"] > BOOTSTRAP_TTL or not _bootstrap["services"]:
        response = await client.get(BOOTSTRAP_URL)
        response.raise_for_status()
        _bootstrap.update(services=_parse_bootstrap(response.json()), loaded_at=time.monotonic())
    return _bootstrap["services"].get(tld.lower())


def _date(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def summarize(domain: str, body: dict, *, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    events = {e.get("eventAction"): _date(e.get("eventDate")) for e in body.get("events", []) if isinstance(e, dict)}
    registered, expires = events.get("registration"), events.get("expiration")
    registrar = None
    for entity in body.get("entities", []) or []:
        if "registrar" in (entity.get("roles") or []):
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                registrar = next((item[3] for item in vcard[1] if isinstance(item, list) and item[:1] == ["fn"]), None)
    return {
        "status": "completed", "domain": domain, "ldh_name": str(body.get("ldhName") or "").lower() or None,
        "registered": registered.isoformat() if registered else None,
        "expires": expires.isoformat() if expires else None,
        "age_days": (now - registered).days if registered else None,
        "days_until_expiry": (expires - now).days if expires else None,
        "registrar": str(registrar)[:120] if registrar else None,
        "statuses": [str(s)[:60] for s in (body.get("status") or [])][:8],
    }


async def lookup_domain(domain: str, *, client: httpx.AsyncClient | None = None) -> dict:
    """Return a summary dict; ``status`` is completed, not_found, unsupported, refused or error."""
    domain = domain.lower().rstrip(".")
    if local_name_reason(domain):
        return {"status": "refused", "domain": domain, "error": "Local-only names are never sent to RDAP servers."}
    tld = domain.rsplit(".", 1)[-1]
    own = client is None
    http = client or async_client(timeout=httpx.Timeout(TIMEOUT_SECONDS), follow_redirects=True,
                                       headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
    try:
        server = await _server_for(tld, http)
        if not server:
            return {"status": "unsupported", "domain": domain,
                    "error": f"The .{tld} registry publishes no RDAP service in the IANA bootstrap."}
        response = await http.get(f"{server}domain/{domain}")
        if response.status_code == 404:
            return {"status": "not_found", "domain": domain, "error": "The registry has no record of this domain."}
        response.raise_for_status()
        if len(response.content) > MAX_BYTES:
            return {"status": "error", "domain": domain, "error": "RDAP response too large"}
        body = response.json()
        if not isinstance(body, dict):
            return {"status": "error", "domain": domain, "error": "Unexpected RDAP response"}
        return summarize(domain, body)
    except httpx.TimeoutException:
        return {"status": "error", "domain": domain, "error": "RDAP server did not respond in time"}
    except (httpx.HTTPError, ValueError) as exc:
        return {"status": "error", "domain": domain, "error": f"RDAP lookup failed ({type(exc).__name__})"}
    finally:
        if own:
            await http.aclose()
