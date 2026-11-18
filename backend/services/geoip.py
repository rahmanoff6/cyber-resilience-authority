"""Offline IPv4 → country lookup with the free DB-IP "IP to Country Lite" database.

Used only to place public attack-source IPs from threat feeds on the map. The monthly CSV
(about 4.6 MB, CC BY 4.0, attribution: "IP Geolocation by DB-IP", https://db-ip.com) is
downloaded during an explicit feed refresh, cached under the data directory, and parsed into
sorted range tables. IP addresses are never sent to any geolocation service.
"""
from __future__ import annotations

import bisect
import gzip
import ipaddress
import threading
from datetime import datetime, timezone
from pathlib import Path

import httpx

ATTRIBUTION = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
URL_TEMPLATE = "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz"
_lock = threading.Lock()
_table: dict = {"path": None, "starts": [], "ends": [], "countries": []}


def _candidates(now: datetime) -> list[str]:
    year, month = now.year, now.month
    previous = (year - 1, 12) if month == 1 else (year, month - 1)
    return [f"{year:04d}-{month:02d}", f"{previous[0]:04d}-{previous[1]:02d}"]


def cached_file(directory: Path) -> Path | None:
    files = sorted(directory.glob("dbip-country-lite-*.csv.gz"))
    return files[-1] if files else None


async def ensure_database(directory: Path, client: httpx.AsyncClient) -> Path:
    """Return the newest cached database, downloading this (or last) month's file if needed."""
    directory.mkdir(parents=True, exist_ok=True)
    wanted = _candidates(datetime.now(timezone.utc))
    for month in wanted:
        path = directory / f"dbip-country-lite-{month}.csv.gz"
        if path.is_file() and path.stat().st_size > 1_000_000:
            return path
    for month in wanted:
        response = await client.get(URL_TEMPLATE.format(month=month))
        if response.status_code == 200 and len(response.content) > 1_000_000:
            path = directory / f"dbip-country-lite-{month}.csv.gz"
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(response.content)
            tmp.replace(path)
            for old in directory.glob("dbip-country-lite-*.csv.gz"):
                if old != path:
                    old.unlink(missing_ok=True)
            return path
    existing = cached_file(directory)
    if existing:
        return existing
    raise RuntimeError("DB-IP country database could not be downloaded")


def load(path: Path) -> None:
    with _lock:
        if _table["path"] == path:
            return
        starts, ends, countries = [], [], []
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            for line in handle:
                first, last, country = line.rstrip("\n").split(",")[:3]
                if ":" in first:
                    continue  # IPv6 rows are not needed for the IPv4 feeds
                starts.append(int(ipaddress.IPv4Address(first)))
                ends.append(int(ipaddress.IPv4Address(last)))
                countries.append(country.strip().upper())
        _table.update(path=path, starts=starts, ends=ends, countries=countries)


def country_of(ip: str) -> str | None:
    text = ip.strip()
    parts = text.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        text = ".".join(str(int(p)) for p in parts)  # some feeds zero-pad octets ("089.248.163.200")
    try:
        value = int(ipaddress.IPv4Address(text))
    except ValueError:
        return None
    starts = _table["starts"]
    index = bisect.bisect_right(starts, value) - 1
    if index < 0 or value > _table["ends"][index]:
        return None
    code = _table["countries"][index]
    return code if len(code) == 2 and code != "ZZ" else None
