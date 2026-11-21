"""Public threat feeds for the Global Security Map and Command Center (real data, refreshed on request).

Sources (no API keys; downloads only, nothing about the user or their scans is sent):

* SANS Internet Storm Center / DShield: the top attack-source IPs reported by DShield's
  worldwide sensors (https://isc.sans.edu/api/). Data licence CC BY-NC-SA. Countries come from
  the offline DB-IP database (``geoip``).
* Spamhaus ASN-DROP: autonomous systems controlled by spammers or cyber-criminals, with their
  registered country (https://www.spamhaus.org/drop/). Free to use under the Spamhaus DROP terms.
* CISA Known Exploited Vulnerabilities catalog: vulnerabilities exploited in the wild
  (https://www.cisa.gov/known-exploited-vulnerabilities-catalog). US government work, public domain.

Each refresh stores one summary per source in ``feed_snapshots``. A snapshot taken when this
version was built is bundled (``backend/feeds/seed.json``) so the map has data before the first
refresh; the UI always shows each source's retrieval date.
"""
from __future__ import annotations

import asyncio
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from backend.config import settings
from backend.http_client import async_client
from backend.services import geoip

logger = logging.getLogger("cybershield.feeds")
SEED_PATH = Path(__file__).resolve().parent.parent / "feeds" / "seed.json"
USER_AGENT = "CyberShield-Feeds/4.1 (local analysis tool)"
TIMEOUT = 45.0
DSHIELD_URL = "https://isc.sans.edu/api/sources/attacks/500?json"
SPAMHAUS_URL = "https://www.spamhaus.org/drop/asndrop.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SOURCES = {
    "dshield": {"name": "SANS ISC DShield: top attack sources", "url": "https://isc.sans.edu/",
                "licence": "CC BY-NC-SA (SANS Internet Storm Center)"},
    "spamhaus_asndrop": {"name": "Spamhaus ASN-DROP: criminal networks", "url": "https://www.spamhaus.org/drop/",
                         "licence": "Spamhaus DROP terms (free use)"},
    "cisa_kev": {"name": "CISA Known Exploited Vulnerabilities", "url":
                 "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "licence": "Public domain (US Government)"},
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def summarize_dshield(rows: list[dict], country_of) -> dict:
    per_country: dict[str, dict[str, int]] = defaultdict(lambda: {"sources": 0, "attacks": 0, "reports": 0})
    top = []
    located = 0
    for row in rows:
        ip = str(row.get("ip") or "").strip()
        country = country_of(ip) if ip else None
        attacks, reports = int(row.get("attacks") or 0), int(row.get("count") or 0)
        if country:
            located += 1
            bucket = per_country[country]
            bucket["sources"] += 1
            bucket["attacks"] += attacks
            bucket["reports"] += reports
        top.append({"ip": ip, "country": country, "attacks": attacks, "reports": reports,
                    "first_seen": row.get("firstseen"), "last_seen": row.get("lastseen")})
    top.sort(key=lambda item: -item["attacks"])
    return {"records": len(rows), "located": located, "countries": dict(per_country), "top": top[:40],
            "total_attacks": sum(item["attacks"] for item in top), "geolocation": geoip.ATTRIBUTION,
            "basis": "Attack sources reported by DShield sensors (firewall and honeypot logs). 'attacks' is the number "
                     "of distinct targets DShield saw each source attack."}


def summarize_spamhaus(lines: list[str]) -> dict:
    entries, meta = [], {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if item.get("type") == "metadata":
            meta = item
        elif "asn" in item:
            entries.append({"asn": item.get("asn"), "name": str(item.get("asname") or "")[:60],
                            "country": str(item.get("cc") or "").upper()[:2] or None,
                            "domain": str(item.get("domain") or "")[:80], "rir": item.get("rir")})
    counts = Counter(e["country"] for e in entries if e["country"])
    return {"records": len(entries), "countries": {cc: {"asns": n} for cc, n in counts.items()},
            "entries": entries[:60], "list_timestamp": meta.get("timestamp"),
            "basis": "Networks (ASNs) that Spamhaus lists as controlled by spammers or cyber-criminals, by registered "
                     "country. A listing describes the network operator, not every user in that country."}


def summarize_kev(document: dict, *, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    vulns = document.get("vulnerabilities") or []
    recent_cutoff = (now - timedelta(days=30)).date().isoformat()
    items = sorted(vulns, key=lambda v: (v.get("dateAdded") or "", v.get("cveID") or ""), reverse=True)
    vendors = Counter(str(v.get("vendorProject") or "?") for v in vulns)
    return {"records": len(vulns), "catalog_version": document.get("catalogVersion"),
            "released": document.get("dateReleased"),
            "added_last_30_days": sum(1 for v in vulns if (v.get("dateAdded") or "") >= recent_cutoff),
            "ransomware_known": sum(1 for v in vulns if str(v.get("knownRansomwareCampaignUse")).lower() == "known"),
            "top_vendors": vendors.most_common(8),
            "latest": [{"cve": v.get("cveID"), "vendor": v.get("vendorProject"), "product": v.get("product"),
                        "name": str(v.get("vulnerabilityName") or "")[:140], "added": v.get("dateAdded"),
                        "due": v.get("dueDate"), "ransomware": v.get("knownRansomwareCampaignUse")}
                       for v in items[:30]],
            "basis": "Vulnerabilities that CISA confirms are exploited in the wild."}


async def _fetch_dshield(client: httpx.AsyncClient) -> dict:
    rows = (await client.get(DSHIELD_URL)).raise_for_status().json()
    if not isinstance(rows, list):
        raise ValueError("unexpected DShield response")
    path = await geoip.ensure_database(settings.data_dir / "geoip", client)
    await asyncio.to_thread(geoip.load, path)
    return summarize_dshield(rows, geoip.country_of)


async def _fetch_spamhaus(client: httpx.AsyncClient) -> dict:
    response = (await client.get(SPAMHAUS_URL)).raise_for_status()
    return summarize_spamhaus(response.text.splitlines())


async def _fetch_kev(client: httpx.AsyncClient) -> dict:
    return summarize_kev((await client.get(KEV_URL)).raise_for_status().json())


FETCHERS = {"dshield": _fetch_dshield, "spamhaus_asndrop": _fetch_spamhaus, "cisa_kev": _fetch_kev}


async def refresh(client: httpx.AsyncClient | None = None) -> dict[str, dict]:
    """Download every source (isolated: one failure does not stop the others)."""
    own = client is None
    http = client or async_client(timeout=httpx.Timeout(TIMEOUT), follow_redirects=True,
                                       headers={"User-Agent": USER_AGENT})
    try:
        async def one(key):
            try:
                summary = await FETCHERS[key](http)
                return key, {"status": "completed", "fetched_at": _now(), "summary": summary, "error": None}
            except Exception as exc:  # noqa: BLE001 - isolate each feed
                logger.warning("Feed %s failed: %s", key, type(exc).__name__)
                return key, {"status": "error", "fetched_at": _now(), "summary": None,
                             "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
        results = await asyncio.gather(*(one(key) for key in FETCHERS))
    finally:
        if own:
            await http.aclose()
    return dict(results)


def load_seed() -> dict[str, dict]:
    try:
        return json.loads(SEED_PATH.read_text(encoding="utf-8")).get("sources", {})
    except (OSError, ValueError):
        return {}


def map_layer(snapshots: dict[str, dict]) -> dict[str, dict[str, Any]]:
    """Per-country metrics combined from the latest snapshots (only what the sources state)."""
    countries: dict[str, dict[str, Any]] = defaultdict(dict)
    dshield = (snapshots.get("dshield") or {}).get("summary") or {}
    for cc, values in (dshield.get("countries") or {}).items():
        countries[cc].update(attack_sources=values.get("sources", 0), attacks=values.get("attacks", 0))
    spamhaus = (snapshots.get("spamhaus_asndrop") or {}).get("summary") or {}
    for cc, values in (spamhaus.get("countries") or {}).items():
        countries[cc]["criminal_asns"] = values.get("asns", 0)
    return dict(countries)
