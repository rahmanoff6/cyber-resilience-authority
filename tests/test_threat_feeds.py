"""Public threat feeds, offline GeoIP, the live host monitor and the ML model registry. No real network traffic."""
import asyncio
import gzip
from datetime import datetime, timezone

import httpx
import pytest

from backend import native
from backend.services import geoip, threat_feeds


# ── Feed summaries ────────────────────────────────────────────────────────────
def test_dshield_summary_groups_by_country():
    rows = [{"ip": "1.1.1.1", "attacks": 50, "count": 900, "firstseen": "2026-11-01", "lastseen": "2026-11-18"},
            {"ip": "2.2.2.2", "attacks": 10, "count": 100},
            {"ip": "3.3.3.3", "attacks": 5, "count": 7},
            {"ip": "", "attacks": 99}]
    lookup = {"1.1.1.1": "US", "2.2.2.2": "US", "3.3.3.3": "DE"}.get
    summary = threat_feeds.summarize_dshield(rows, lookup)
    assert summary["records"] == 4 and summary["located"] == 3
    assert summary["countries"]["US"] == {"sources": 2, "attacks": 60, "reports": 1000}
    assert [t["attacks"] for t in summary["top"]] == [99, 50, 10, 5]
    assert summary["total_attacks"] == 164 and "DB-IP" in summary["geolocation"]


def test_spamhaus_summary_reads_ndjson_and_skips_junk():
    lines = ['{"asn":1,"asname":"BAD-AS","cc":"ru","domain":"bad.example","rir":"ripencc"}',
             "not json", "", '{"asn":2,"asname":"X","cc":"RU"}', '{"asn":3,"cc":""}',
             '{"type":"metadata","timestamp":1763452800,"size":3}']
    summary = threat_feeds.summarize_spamhaus(lines)
    assert summary["records"] == 3 and summary["countries"] == {"RU": {"asns": 2}}
    assert summary["list_timestamp"] == 1763452800 and summary["entries"][0]["country"] == "RU"


def test_kev_summary_counts_recent_and_ransomware():
    doc = {"catalogVersion": "2026.11.18", "dateReleased": "2026-11-18", "vulnerabilities": [
        {"cveID": "CVE-2026-1", "vendorProject": "A", "product": "P", "dateAdded": "2026-11-17",
         "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2026-2", "vendorProject": "A", "product": "Q", "dateAdded": "2026-10-01",
         "knownRansomwareCampaignUse": "Unknown"},
        {"cveID": "CVE-2021-3", "vendorProject": "B", "product": "R", "dateAdded": "2021-11-03"}]}
    summary = threat_feeds.summarize_kev(doc, now=datetime(2026, 11, 18, tzinfo=timezone.utc))
    assert summary["records"] == 3 and summary["added_last_30_days"] == 1 and summary["ransomware_known"] == 1
    assert [v["cve"] for v in summary["latest"]] == ["CVE-2026-1", "CVE-2026-2", "CVE-2021-3"]
    assert summary["top_vendors"][0] == ("A", 2)


def test_map_layer_merges_sources():
    layer = threat_feeds.map_layer({
        "dshield": {"summary": {"countries": {"US": {"sources": 3, "attacks": 40}}}},
        "spamhaus_asndrop": {"summary": {"countries": {"US": {"asns": 2}, "RU": {"asns": 5}}}},
        "cisa_kev": {"summary": {}}})
    assert layer == {"US": {"attack_sources": 3, "attacks": 40, "criminal_asns": 2}, "RU": {"criminal_asns": 5}}


def test_bundled_seed_is_complete_and_dated():
    seed = threat_feeds.load_seed()
    assert set(seed) == set(threat_feeds.SOURCES)
    for source in seed.values():
        assert source["status"] == "completed" and source["summary"] and source["fetched_at"].startswith("20")


def test_refresh_isolates_failures(monkeypatch):
    async def ok(client):
        return {"records": 1}

    async def broken(client):
        raise httpx.ConnectError("down")
    monkeypatch.setitem(threat_feeds.FETCHERS, "dshield", ok)
    monkeypatch.setitem(threat_feeds.FETCHERS, "spamhaus_asndrop", broken)
    monkeypatch.setitem(threat_feeds.FETCHERS, "cisa_kev", ok)
    async def run():
        async with httpx.AsyncClient() as client:
            return await threat_feeds.refresh(client=client)
    results = asyncio.run(run())
    assert results["dshield"]["status"] == results["cisa_kev"]["status"] == "completed"
    assert results["spamhaus_asndrop"]["status"] == "error" and "ConnectError" in results["spamhaus_asndrop"]["error"]


# ── Offline GeoIP ─────────────────────────────────────────────────────────────
@pytest.fixture()
def tiny_geoip(tmp_path, monkeypatch):
    path = tmp_path / "dbip-country-lite-2026-11.csv.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write("1.0.0.0,1.0.0.255,AU\n8.8.8.0,8.8.8.255,US\n10.0.0.0,10.255.255.255,ZZ\n"
                     "89.248.160.0,89.248.175.255,NL\n2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\n")
    monkeypatch.setattr(geoip, "_table", {"path": None, "starts": [], "ends": [], "countries": []})
    geoip.load(path)
    return path


def test_geoip_lookups(tiny_geoip):
    assert geoip.country_of("8.8.8.8") == "US" and geoip.country_of("1.0.0.1") == "AU"
    assert geoip.country_of("089.248.163.200") == "NL"  # zero-padded octets, as some feeds publish them
    assert geoip.country_of("10.1.1.1") is None  # ZZ = unassigned/private
    assert geoip.country_of("9.9.9.9") is None and geoip.country_of("not an ip") is None
    assert geoip.country_of("2001:200::1") is None  # IPv6 rows are skipped


def test_geoip_uses_cache_and_reports_download_failure(tmp_path):
    month = geoip._candidates(datetime.now(timezone.utc))[0]
    cached = tmp_path / f"dbip-country-lite-{month}.csv.gz"
    cached.write_bytes(b"x" * 1_000_001)

    def no_network(request):
        raise AssertionError("cached database must be reused")
    client = httpx.AsyncClient(transport=httpx.MockTransport(no_network))
    assert asyncio.run(geoip.ensure_database(tmp_path, client)) == cached

    empty = tmp_path / "empty"
    failing = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    with pytest.raises(RuntimeError):
        asyncio.run(geoip.ensure_database(empty, failing))


# ── Feed endpoints ────────────────────────────────────────────────────────────
def test_feeds_endpoint_serves_bundled_snapshot(client):
    body = client.get("/api/threat-intel/feeds").json()
    assert set(body["sources"]) == set(threat_feeds.SOURCES)
    assert body["countries"] and "DB-IP" in body["data_basis"] and body["privacy"]
    for source in body["sources"].values():
        assert source["fetched_at"] and source["origin"] in {"bundled snapshot", "refresh"}


def test_feeds_refresh_stores_snapshots_and_errors(client, monkeypatch):
    async def fake_refresh():
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return {"dshield": {"status": "completed", "fetched_at": now, "error": None,
                            "summary": {"countries": {"FR": {"sources": 1, "attacks": 7}}, "records": 1}},
                "spamhaus_asndrop": {"status": "error", "fetched_at": now, "error": "ConnectError: down", "summary": None},
                "cisa_kev": {"status": "completed", "fetched_at": now, "error": None, "summary": {"records": 0}}}
    monkeypatch.setattr(threat_feeds, "refresh", fake_refresh)
    for _ in range(12):
        body = client.post("/api/threat-intel/feeds/refresh").json()
    assert body["refresh"]["spamhaus_asndrop"]["status"] == "error"
    assert body["sources"]["dshield"]["origin"] == "refresh" and body["countries"]["FR"]["attacks"] == 7
    assert body["sources"]["spamhaus_asndrop"]["last_error"]["error"] == "ConnectError: down"
    assert body["sources"]["spamhaus_asndrop"]["origin"] == "bundled snapshot"  # last good data is kept

    from backend.database import SessionLocal
    from backend.models import FeedSnapshot
    with SessionLocal() as db:
        assert db.query(FeedSnapshot).filter(FeedSnapshot.source == "dshield").count() <= 10


def test_feeds_refresh_rejects_cross_site_requests(client):
    assert client.post("/api/threat-intel/feeds/refresh", headers={"Origin": "https://evil.example"}).status_code == 403


# ── Live host monitor ─────────────────────────────────────────────────────────
def test_system_live_reports_real_figures(client):
    body = client.get("/api/system/live").json()
    assert 0 <= body["cpu_percent"] <= 100 and 0 < body["memory"]["percent"] <= 100
    assert body["process_count"] > 0 and len(body["top_processes"]) <= 8
    assert body["resource_pressure"] in {"normal", "elevated", "high"} and "not malware detection" in body["data_basis"]


def test_system_live_without_psutil_is_503(client, monkeypatch):
    def unavailable(name):
        raise native.NativeComponentUnavailable({
            "feature": "Live CPU, memory and process monitor", "failed_modules": ["psutil"],
            "blocked_by_policy": True, "error": "blocked"})
    monkeypatch.setattr(native, "require", unavailable)
    response = client.get("/api/system/live")
    assert response.status_code == 503 and "psutil" in response.json()["detail"]


# ── ML model registry ─────────────────────────────────────────────────────────
def test_ml_models_endpoint(client):
    body = client.get("/api/ml/models").json()
    models = {m["id"]: m for m in body["models"]}
    assert set(models) == {"phishguard", "textshield", "deepeye", "memguard"}
    assert models["phishguard"]["status"]["available"] and models["phishguard"]["status"]["trees"] == 347
    assert models["phishguard"]["feature_importance"][0]["feature"] == "HTTPS"
    assert models["memguard"]["feature_importance"] and models["deepeye"]["spot_checks"]
    assert models["textshield"]["status"]["available"] or models["textshield"]["status"]["reason"]
    assert "training notebook" in body["note"]
