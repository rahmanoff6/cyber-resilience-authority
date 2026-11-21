"""Threat-intelligence layer tests.

All provider behaviour is exercised against ``httpx.MockTransport`` responses modelled
on the documented provider APIs; no real provider is contacted.
"""
import asyncio
import json
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker

from backend.database import Base, get_db
from backend.models import IntelObservation, ScanHistory
from backend.routers import threat_intel_router as ti_router
from backend.services.threat_intel import providers as providers_pkg
from backend.services.threat_intel import service
from backend.services.threat_intel.cache import TTLCache
from backend.services.threat_intel.correlation import correlate
from backend.services.threat_intel.indicators import InvalidIndicator, normalize_indicator, refang
from backend.services.threat_intel.providers import (
    AbuseIPDBProvider, MalwareBazaarProvider, ProviderResult, ThreatIntelProvider, URLhausProvider,
    VirusTotalProvider,
)
from backend.services.threat_intel.providers.virustotal import url_identifier, verdict_from_stats

VT_KEY = "vt-SECRET-key-0001"
ABUSEIPDB_KEY = "abuseipdb-SECRET-key-0002"
ABUSECH_KEY = "abusech-SECRET-key-0003"
ALL_KEYS = (VT_KEY, ABUSEIPDB_KEY, ABUSECH_KEY)

IP_DE = "185.220.101.5"      # public addresses (never contacted: transport is mocked)
IP_NL = "45.83.64.10"
MD5 = "44d88612fea8a8f36de82e1278abb02f"
SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def run(coro):
    return asyncio.run(coro)


async def provider_lookup(provider, raw, handler):
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await provider.lookup(normalize_indicator(raw), client)
    return result.to_dict()


def form(request: httpx.Request) -> dict[str, str]:
    return {key: values[0] for key, values in parse_qs(request.content.decode()).items()}


def vt_object(stats, object_id="x", **attributes):
    return {"data": {"id": object_id, "type": "object",
                     "attributes": {"last_analysis_stats": stats, **attributes}}}


@pytest.fixture(autouse=True)
def _clear_cache():
    service.clear_cache()
    yield
    service.clear_cache()


# ── Indicator normalization ────────────────────────────────────────────────────
@pytest.mark.parametrize("raw, value, kind, subtype", [
    ("https://Example.COM/Path?q=1", "https://example.com/Path?q=1", "url", None),
    ("Example.COM", "example.com", "domain", None),
    ("bücher.de", "xn--bcher-kva.de", "domain", None),
    ("8.8.8.8", "8.8.8.8", "ip_address", "ipv4"),
    ("2606:4700:4700:0::1111", "2606:4700:4700::1111", "ip_address", "ipv6"),
    (MD5.upper(), MD5, "file_hash", "md5"),
    (SHA1, SHA1, "file_hash", "sha1"),
    (SHA256, SHA256, "file_hash", "sha256"),
])
def test_classification(raw, value, kind, subtype):
    indicator = normalize_indicator(raw)
    assert (indicator.value, indicator.type, indicator.subtype) == (value, kind, subtype)
    assert indicator.applicable and not indicator.defanged_input


@pytest.mark.parametrize("raw, value, kind", [
    ("hxxp://evil[.]example[.]net/payload.exe", "http://evil.example.net/payload.exe", "url"),
    ("hXXps[:]//evil(.)example(.)net/x", "https://evil.example.net/x", "url"),
    ("evil[.]example[.]net", "evil.example.net", "domain"),
    ("185[.]220[.]101[.]5", IP_DE, "ip_address"),
])
def test_defanged_input_is_refanged(raw, value, kind):
    indicator = normalize_indicator(raw)
    assert indicator.value == value and indicator.type == kind
    assert indicator.defanged_input is True
    assert refang("hxxps://a[.]b") == "https://a.b"


@pytest.mark.parametrize("raw", [
    "10.0.0.1", "192.168.1.10", "127.0.0.1", "::1", "169.254.1.1", "fe80::1", "224.0.0.251",
    "0.0.0.0", "100.64.0.1", "240.0.0.1", "localhost", "nas.local", "git.corp.internal",
    "http://192.168.1.1/admin", "https://intranet.local/login", "http://[::1]:8080/",
])
def test_private_and_local_indicators_are_not_applicable(raw):
    indicator = normalize_indicator(raw)
    assert indicator.applicable is False
    assert "not sent to external" in indicator.reason


@pytest.mark.parametrize("raw", ["ftp://example.com/file", "javascript:alert(1)", "example.com/path",
                                 "not an indicator", "abc", "http:///nohost", "1234"])
def test_invalid_indicators_raise(raw):
    with pytest.raises(InvalidIndicator):
        normalize_indicator(raw)


def test_url_fragment_is_dropped():
    assert normalize_indicator("https://example.com/a#access_token=x").value == "https://example.com/a"


def test_private_ip_lookup_sends_nothing():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            registry = {"virustotal": VirusTotalProvider(api_key=VT_KEY),
                        "abuseipdb": AbuseIPDBProvider(api_key=ABUSEIPDB_KEY)}
            return await service.lookup_indicator("192.168.0.5", client=client, registry=registry)

    result = run(go())
    assert result["lookup_status"] == "not_applicable"
    assert result["providers"] == [] and result["providers_contacted"] == []
    assert result["correlation"]["risk_level"] == "unknown"
    assert calls == []


# ── VirusTotal ─────────────────────────────────────────────────────────────────
def test_virustotal_verdict_thresholds():
    assert verdict_from_stats({"malicious": 3, "harmless": 50}) == "malicious"
    assert verdict_from_stats({"malicious": 2, "harmless": 50}) == "suspicious"
    assert verdict_from_stats({"malicious": 0, "suspicious": 1}) == "suspicious"
    assert verdict_from_stats({"harmless": 0, "undetected": 70}) == "harmless"
    assert verdict_from_stats({}) == "unknown"


def test_virustotal_ip_malicious():
    def handler(request):
        assert request.url.path == f"/api/v3/ip_addresses/{IP_DE}"
        assert request.headers["x-apikey"] == VT_KEY
        return httpx.Response(200, json=vt_object(
            {"malicious": 7, "suspicious": 2, "harmless": 55, "undetected": 30, "timeout": 0}, IP_DE,
            country="DE", as_owner="Example Hosting GmbH", asn=64500, reputation=-42,
            tags=["tor"], last_analysis_date=1700000000))

    result = run(provider_lookup(VirusTotalProvider(api_key=VT_KEY), IP_DE, handler))
    assert result["status"] == "completed" and result["verdict"] == "malicious"
    assert (result["malicious_count"], result["suspicious_count"], result["harmless_count"],
            result["undetected_count"]) == (7, 2, 55, 30)
    assert result["country_code"] == "DE"
    assert result["details"]["as_owner"] == "Example Hosting GmbH" and result["details"]["asn"] == 64500
    assert result["score"] == -42 and result["tags"] == ["tor"]
    assert result["last_seen"] == "2023-11-14T22:13:20+00:00"
    assert result["reference_url"] == f"https://www.virustotal.com/gui/ip-address/{IP_DE}"


def test_virustotal_url_harmless_uses_base64_identifier():
    url = "https://example.org/download?id=1"
    url_id = "a" * 64

    def handler(request):
        assert request.url.path == f"/api/v3/urls/{url_identifier(url)}"
        assert "=" not in url_identifier(url)
        return httpx.Response(200, json=vt_object({"malicious": 0, "suspicious": 0, "harmless": 68,
                                                   "undetected": 22}, url_id, title="Example"))

    result = run(provider_lookup(VirusTotalProvider(api_key=VT_KEY), url, handler))
    assert result["verdict"] == "harmless" and result["country_code"] is None
    assert result["reference_url"] == f"https://www.virustotal.com/gui/url/{url_id}"


def test_virustotal_file_details():
    def handler(request):
        assert request.url.path == f"/api/v3/files/{SHA256}"
        return httpx.Response(200, json=vt_object(
            {"malicious": 60, "suspicious": 0, "harmless": 0, "undetected": 10}, SHA256,
            meaningful_name="invoice.exe", type_description="Win32 EXE",
            popular_threat_classification={"suggested_threat_label": "trojan.emotet/heodo"}))

    result = run(provider_lookup(VirusTotalProvider(api_key=VT_KEY), SHA256, handler))
    assert result["verdict"] == "malicious"
    assert result["details"]["meaningful_name"] == "invoice.exe"
    assert result["details"]["type_description"] == "Win32 EXE"
    assert result["details"]["suggested_threat_label"] == "trojan.emotet/heodo"


def test_virustotal_not_found_and_rate_limited():
    provider = VirusTotalProvider(api_key=VT_KEY)
    not_found = run(provider_lookup(provider, "example.com",
                                    lambda r: httpx.Response(404, json={"error": {"code": "NotFoundError"}})))
    assert not_found["status"] == "not_found" and not_found["verdict"] == "unknown"
    limited = run(provider_lookup(provider, "example.com",
                                  lambda r: httpx.Response(429, json={"error": {"code": "QuotaExceededError"}})))
    assert limited["status"] == "rate_limited"


def test_virustotal_errors_do_not_leak_key_or_body():
    def handler(request):
        return httpx.Response(401, text=f"WrongCredentialsError: key {request.headers['x-apikey']} invalid")

    result = run(provider_lookup(VirusTotalProvider(api_key=VT_KEY), "example.com", handler))
    assert result["status"] == "error"
    assert VT_KEY not in json.dumps(result) and "WrongCredentialsError" not in json.dumps(result)


def test_unconfigured_provider_does_not_send():
    calls = []
    result = run(provider_lookup(VirusTotalProvider(api_key=""), "example.com",
                                 lambda r: calls.append(r) or httpx.Response(200)))
    assert result["status"] == "not_configured" and calls == []


# ── AbuseIPDB ──────────────────────────────────────────────────────────────────
def abuseipdb_handler(score, reports, country="CN", whitelisted=False, tor=False):
    def handler(request):
        assert request.url.host == "api.abuseipdb.com" and request.url.path == "/api/v2/check"
        assert request.headers["Key"] == ABUSEIPDB_KEY
        assert request.headers["Accept"] == "application/json"
        assert request.url.params["maxAgeInDays"] == "90"
        return httpx.Response(200, json={"data": {
            "ipAddress": request.url.params["ipAddress"], "isPublic": True, "ipVersion": 4,
            "isWhitelisted": whitelisted, "abuseConfidenceScore": score, "countryCode": country,
            "usageType": "Data Center/Web Hosting/Transit", "isp": "Example ISP", "domain": "example.net",
            "hostnames": [], "isTor": tor, "totalReports": reports, "numDistinctUsers": min(reports, 9),
            "lastReportedAt": "2026-11-01T10:00:00+00:00" if reports else None}})
    return handler


@pytest.mark.parametrize("score, reports, whitelisted, verdict", [
    (100, 250, False, "malicious"),
    (75, 30, False, "malicious"),
    (74, 30, False, "suspicious"),
    (25, 3, False, "suspicious"),
    (10, 2, False, "unknown"),
    (0, 0, False, "unknown"),
    (0, 0, True, "harmless"),
])
def test_abuseipdb_thresholds(score, reports, whitelisted, verdict):
    result = run(provider_lookup(AbuseIPDBProvider(api_key=ABUSEIPDB_KEY), IP_DE,
                                 abuseipdb_handler(score, reports, whitelisted=whitelisted)))
    assert result["status"] == "completed" and result["verdict"] == verdict
    assert result["score"] == score


def test_abuseipdb_fields_and_country():
    result = run(provider_lookup(AbuseIPDBProvider(api_key=ABUSEIPDB_KEY), IP_DE,
                                 abuseipdb_handler(90, 120, country="ru", tor=True)))
    assert result["country_code"] == "RU"
    details = result["details"]
    assert details["isp"] == "Example ISP" and details["usage_type"].startswith("Data Center")
    assert details["total_reports"] == 120 and details["num_distinct_users"] == 9
    assert details["is_tor"] is True and details["is_whitelisted"] is False
    assert details["last_reported_at"] == "2026-11-01T10:00:00+00:00"
    assert result["tags"] == ["tor"]
    assert result["reference_url"] == f"https://www.abuseipdb.com/check/{IP_DE}"


def test_abuseipdb_unsupported_types_and_bad_country():
    provider = AbuseIPDBProvider(api_key=ABUSEIPDB_KEY)
    assert run(provider_lookup(provider, "example.com", lambda r: httpx.Response(500)))["status"] == "unsupported"
    result = run(provider_lookup(provider, IP_DE, abuseipdb_handler(0, 0, country="ZZZ")))
    assert result["country_code"] is None


def test_abuseipdb_rate_limit():
    result = run(provider_lookup(AbuseIPDBProvider(api_key=ABUSEIPDB_KEY), IP_DE,
                                 lambda r: httpx.Response(429, json={"errors": [{"detail": "Daily limit"}]})))
    assert result["status"] == "rate_limited"


# ── URLhaus / MalwareBazaar ─────────────────────────────────────────────────────
def test_urlhaus_listed_url():
    url = "http://malware.example.net/bins/mirai.arm7"

    def handler(request):
        assert request.method == "POST" and str(request.url) == "https://urlhaus-api.abuse.ch/v1/url/"
        assert request.headers["Auth-Key"] == ABUSECH_KEY
        assert form(request) == {"url": url}
        return httpx.Response(200, json={
            "query_status": "ok", "id": "123", "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
            "url": url, "url_status": "online", "host": "malware.example.net",
            "date_added": "2026-10-30 06:58:07 UTC", "last_online": "2026-11-16 12:00:00 UTC",
            "threat": "malware_download", "blacklists": {"spamhaus_dbl": "not listed", "surbl": "not listed"},
            "tags": ["elf", "mirai"], "payloads": [{"signature": "Mirai", "file_type": "elf"}]})

    result = run(provider_lookup(URLhausProvider(api_key=ABUSECH_KEY), url, handler))
    assert result["status"] == "completed" and result["verdict"] == "malicious"
    assert result["details"]["url_status"] == "online" and result["details"]["threat"] == "malware_download"
    assert result["tags"] == ["elf", "mirai", "Mirai"]
    assert result["first_seen"] == "2026-10-30T06:58:07+00:00"
    assert result["reference_url"] == "https://urlhaus.abuse.ch/url/123/"


def test_urlhaus_no_results_and_host_and_payload():
    provider = URLhausProvider(api_key=ABUSECH_KEY)
    assert run(provider_lookup(provider, "https://example.org/",
                               lambda r: httpx.Response(200, json={"query_status": "no_results"})))["status"] == "not_found"

    def host_handler(request):
        assert request.url.path == "/v1/host/" and form(request) == {"host": "files.example.com"}
        return httpx.Response(200, json={
            "query_status": "ok", "urlhaus_reference": "https://urlhaus.abuse.ch/host/files.example.com/",
            "host": "files.example.com", "firstseen": "2026-01-02 03:04:05 UTC", "url_count": "2",
            "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"},
            "urls": [{"url_status": "offline", "threat": "malware_download", "tags": ["exe"]},
                     {"url_status": "online", "threat": "malware_download", "tags": ["AgentTesla"]}]})

    host = run(provider_lookup(provider, "files.example.com", host_handler))
    assert host["verdict"] == "suspicious" and host["details"]["online_url_count"] == 1
    assert host["details"]["abused_legitimate_host"] is True

    def payload_handler(request):
        assert request.url.path == "/v1/payload/" and form(request) == {"md5_hash": MD5}
        return httpx.Response(200, json={"query_status": "ok", "md5_hash": MD5, "sha256_hash": SHA256,
                                         "file_type": "exe", "signature": "AgentTesla",
                                         "firstseen": "2026-02-02 01:01:01", "url_count": "4"})

    payload = run(provider_lookup(provider, MD5, payload_handler))
    assert payload["verdict"] == "malicious" and payload["details"]["signature"] == "AgentTesla"
    assert run(provider_lookup(provider, SHA1, lambda r: httpx.Response(500)))["status"] == "unsupported"


def test_malwarebazaar_hit_and_not_found():
    provider = MalwareBazaarProvider(api_key=ABUSECH_KEY)

    def hit(request):
        assert str(request.url) == "https://mb-api.abuse.ch/api/v1/"
        assert request.headers["Auth-Key"] == ABUSECH_KEY
        assert form(request) == {"query": "get_info", "hash": SHA1}
        return httpx.Response(200, json={"query_status": "ok", "data": [{
            "sha256_hash": SHA256, "sha1_hash": SHA1, "md5_hash": MD5, "first_seen": "2026-03-04 05:06:07",
            "last_seen": None, "file_name": "invoice.exe", "file_type": "exe", "signature": "Emotet",
            "tags": ["Emotet", "exe"], "origin_country": "NL", "intelligence": {"clamav": ["Win.Trojan.Emotet"]}}]})

    result = run(provider_lookup(provider, SHA1, hit))
    assert result["status"] == "completed" and result["verdict"] == "malicious"
    assert result["details"]["signature"] == "Emotet" and result["tags"] == ["Emotet", "exe"]
    assert result["details"]["origin_country"] == "NL" and result["country_code"] is None
    assert result["reference_url"] == f"https://bazaar.abuse.ch/sample/{SHA256}/"
    assert result["first_seen"] == "2026-03-04T05:06:07+00:00"

    missing = run(provider_lookup(provider, SHA256, lambda r: httpx.Response(200, json={"query_status": "hash_not_found"})))
    assert missing["status"] == "not_found"
    illegal = run(provider_lookup(provider, SHA256, lambda r: httpx.Response(200, json={"query_status": "illegal_hash"})))
    assert illegal["status"] == "error" and "illegal_hash" in illegal["error"]
    assert run(provider_lookup(provider, "example.com", lambda r: httpx.Response(500)))["status"] == "unsupported"


def test_abusech_untrusted_reference_links_are_dropped():
    def handler(request):
        return httpx.Response(200, json={"query_status": "ok", "urlhaus_reference": "https://evil.example/phish",
                                         "url_status": "online", "threat": "malware_download"})

    result = run(provider_lookup(URLhausProvider(api_key=ABUSECH_KEY), "https://x.example.com/a", handler))
    assert result["reference_url"] is None


# ── Service: isolation, correlation, cache ─────────────────────────────────────
class ExplodingProvider(ThreatIntelProvider):
    name = "exploding"
    display_name = "Exploding"
    supported_types = frozenset({"ip_address", "domain", "url", "file_hash"})

    def __init__(self):
        super().__init__(api_key="exploding-key")

    async def lookup(self, indicator, client):  # bypasses the base-class safety net on purpose
        raise RuntimeError("boom with exploding-key")


class SlowProvider(ExplodingProvider):
    name = "slow"
    display_name = "Slow"

    async def lookup(self, indicator, client):
        await asyncio.sleep(5)
        return self.result("completed", verdict="malicious")


def ip_upstream(vt_stats, vt_country, abuse_score, abuse_reports, abuse_country, calls=None):
    def handler(request):
        if calls is not None:
            calls.append(str(request.url))
        if request.url.host == "www.virustotal.com":
            return httpx.Response(200, json=vt_object(vt_stats, "id", country=vt_country))
        if request.url.host == "api.abuseipdb.com":
            return abuseipdb_handler(abuse_score, abuse_reports, country=abuse_country)(request)
        if request.url.host == "urlhaus-api.abuse.ch":
            return httpx.Response(200, json={"query_status": "no_results"})
        return httpx.Response(500)
    return handler


def test_provider_exception_and_timeout_isolation():
    registry = {"virustotal": VirusTotalProvider(api_key=VT_KEY), "exploding": ExplodingProvider(),
                "slow": SlowProvider()}
    handler = ip_upstream({"malicious": 0, "harmless": 80, "undetected": 5}, "DE", 0, 0, "DE")

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await service.lookup_indicator(IP_DE, client=client, registry=registry,
                                                  cache=TTLCache(), timeout=0.2)

    result = run(go())
    statuses = {p["provider"]: p["status"] for p in result["providers"]}
    assert statuses == {"virustotal": "completed", "exploding": "error", "slow": "error"}
    errors = {p["provider"]: p["error"] for p in result["providers"]}
    assert "RuntimeError" in errors["exploding"] and "exploding-key" not in errors["exploding"]
    assert "Timed out" in errors["slow"]
    assert result["lookup_status"] == "completed"
    assert result["correlation"]["verdict"] == "harmless"


def test_all_providers_failing_gives_error_status():
    registry = {"exploding": ExplodingProvider()}
    result = run(service.lookup_indicator(IP_DE, registry=registry, cache=TTLCache()))
    assert result["lookup_status"] == "error"
    assert "Exploding" in result["message"]


def test_correlation_of_disagreeing_providers():
    registry = {"virustotal": VirusTotalProvider(api_key=VT_KEY), "abuseipdb": AbuseIPDBProvider(api_key=ABUSEIPDB_KEY),
                "urlhaus": URLhausProvider(api_key=ABUSECH_KEY)}
    handler = ip_upstream({"malicious": 0, "suspicious": 0, "harmless": 80, "undetected": 5}, "NL", 92, 300, "DE")

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await service.lookup_indicator(IP_DE, client=client, registry=registry, cache=TTLCache())

    result = run(go())
    corr = result["correlation"]
    assert result["lookup_status"] == "completed"
    assert corr["verdict"] == "malicious" and corr["risk_level"] == "high"
    assert corr["agreement"] == "1 of 3 providers report malicious"
    assert corr["conflict"] is True
    assert corr["countries"] == ["DE", "NL"]
    assert corr["verdict_counts"] == {"malicious": 1, "suspicious": 0, "harmless": 1, "unknown": 0, "not_found": 1}
    assert "disagree" in corr["summary"] and "URLhaus" in corr["summary"]
    findings = {f["id"]: f for f in corr["findings"]}
    assert set(findings) == {"threat_intel_abuseipdb", "threat_intel_virustotal"}
    assert findings["threat_intel_abuseipdb"]["severity"] == "high"
    assert findings["threat_intel_virustotal"]["severity"] == "info"
    assert all(f["source"] == "threat_intel" for f in corr["findings"])


def test_correlation_agreement_and_unknown():
    results = [
        ProviderResult(provider="a", status="completed", verdict="malicious").to_dict(),
        ProviderResult(provider="b", status="completed", verdict="malicious").to_dict(),
        ProviderResult(provider="c", status="completed", verdict="suspicious").to_dict(),
        ProviderResult(provider="d", status="error", error="x").to_dict(),
    ]
    corr = correlate(results, "domain")
    assert corr["agreement"] == "2 of 3 providers report malicious" and corr["conflict"] is False
    empty = correlate([ProviderResult(provider="a", status="not_found").to_dict()], "domain")
    assert empty["verdict"] == "unknown" and empty["risk_level"] == "unknown" and empty["findings"] == []


def test_cache_hit_avoids_second_request():
    calls = []
    registry = {"virustotal": VirusTotalProvider(api_key=VT_KEY)}
    handler = ip_upstream({"malicious": 4, "harmless": 10}, "DE", 0, 0, "DE", calls)
    now = [1000.0]
    cache = TTLCache(ttl_seconds=600, clock=lambda: now[0])

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            first = await service.lookup_indicator(IP_DE, client=client, registry=registry, cache=cache)
            second = await service.lookup_indicator(IP_DE, client=client, registry=registry, cache=cache)
            now[0] += 601
            third = await service.lookup_indicator(IP_DE, client=client, registry=registry, cache=cache)
            return first, second, third

    first, second, third = run(go())
    assert first["providers"][0]["cached"] is False and first["providers_contacted"] == ["virustotal"]
    assert second["providers"][0]["cached"] is True and second["providers_contacted"] == []
    assert second["providers"][0]["verdict"] == "malicious"
    assert third["providers"][0]["cached"] is False
    assert len(calls) == 2


def test_errors_are_not_cached():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(429)

    registry = {"virustotal": VirusTotalProvider(api_key=VT_KEY)}
    cache = TTLCache()

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            await service.lookup_indicator("example.com", client=client, registry=registry, cache=cache)
            return await service.lookup_indicator("example.com", client=client, registry=registry, cache=cache)

    assert run(go())["lookup_status"] == "error"
    assert len(calls) == 2


def test_not_configured_and_unknown_or_unsupported_providers():
    registry = {"virustotal": VirusTotalProvider(api_key=""), "abuseipdb": AbuseIPDBProvider(api_key="")}
    result = run(service.lookup_indicator(IP_DE, registry=registry, cache=TTLCache()))
    assert result["lookup_status"] == "not_configured"
    assert "VIRUSTOTAL_API_KEY" in result["message"]
    with pytest.raises(service.UnknownProvider):
        run(service.lookup_indicator(IP_DE, providers=["nope"], registry=registry))
    configured = {"abuseipdb": AbuseIPDBProvider(api_key=ABUSEIPDB_KEY)}
    unsupported = run(service.lookup_indicator("example.com", providers=["abuseipdb"], registry=configured))
    assert unsupported["lookup_status"] == "unsupported"
    assert unsupported["providers"][0]["status"] == "unsupported"


# ── Router ─────────────────────────────────────────────────────────────────────
class Upstream:
    """Mock of all provider APIs keyed by indicator."""

    def __init__(self):
        self.calls: list[httpx.Request] = []
        self.vt = {IP_DE: ({"malicious": 9, "suspicious": 1, "harmless": 50, "undetected": 20}, "DE"),
                   IP_NL: ({"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 15}, "NL")}
        self.abuse = {IP_DE: (88, 140, "DE"), IP_NL: (0, 0, "NL")}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if request.url.host == "www.virustotal.com":
            target = request.url.path.rsplit("/", 1)[-1]
            if target == "leaky.example.com":  # upstream error echoing the key back
                return httpx.Response(500, text=f"internal error for key {request.headers['x-apikey']}")
            if target not in self.vt:
                return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
            stats, country = self.vt[target]
            return httpx.Response(200, json=vt_object(stats, target, country=country))
        if request.url.host == "api.abuseipdb.com":
            score, reports, country = self.abuse[request.url.params["ipAddress"]]
            return abuseipdb_handler(score, reports, country=country)(request)
        if request.url.host in ("urlhaus-api.abuse.ch", "mb-api.abuse.ch"):
            return httpx.Response(200, json={"query_status": "no_results"})
        return httpx.Response(500)


@pytest.fixture
def api(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{(tmp_path / 'ti.db').as_posix()}", connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(bind=engine)
    TestSession = sessionmaker(bind=engine, autoflush=False)

    def override_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    upstream = Upstream()

    async def override_client():
        async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
            yield client

    for name, provider in (("virustotal", VirusTotalProvider(api_key=VT_KEY)),
                           ("abuseipdb", AbuseIPDBProvider(api_key=ABUSEIPDB_KEY)),
                           ("urlhaus", URLhausProvider(api_key=ABUSECH_KEY)),
                           ("malwarebazaar", MalwareBazaarProvider(api_key=ABUSECH_KEY))):
        monkeypatch.setitem(providers_pkg.REGISTRY, name, provider)

    app = FastAPI()
    app.include_router(ti_router.router, prefix="/api/threat-intel")
    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[ti_router.get_http_client] = override_client
    with TestClient(app) as client:
        client.upstream = upstream
        client.Session = TestSession
        client.bodies = []
        original = client.request

        def recording_request(*args, **kwargs):
            response = original(*args, **kwargs)
            client.bodies.append(response.text)
            return response

        client.request = recording_request
        yield client
        assert client.bodies, "no API responses were recorded"
        for body in client.bodies:
            for key in ALL_KEYS:
                assert key not in body
    engine.dispose()


def unconfigure(monkeypatch):
    for name, cls in (("virustotal", VirusTotalProvider), ("abuseipdb", AbuseIPDBProvider),
                      ("urlhaus", URLhausProvider), ("malwarebazaar", MalwareBazaarProvider)):
        monkeypatch.setitem(providers_pkg.REGISTRY, name, cls(api_key=lambda: ""))


def test_status_endpoint(api):
    body = api.get("/api/threat-intel/status").json()
    names = [p["name"] for p in body["providers"]]
    assert names == ["virustotal", "abuseipdb", "urlhaus", "malwarebazaar"]
    for provider in body["providers"]:
        assert provider["configured"] is True
        assert provider["supported_types"] and provider["privacy_note"]
    assert "only when you explicitly run" in body["privacy"]


def test_lookup_persists_scan_and_observations(api):
    response = api.post("/api/threat-intel/lookup", json={"indicator": "185[.]220[.]101[.]5"})
    assert response.status_code == 200
    body = response.json()
    assert body["lookup_status"] == "completed" and body["defanged_input"] is True
    assert body["indicator"] == IP_DE and body["correlation"]["risk_level"] == "high"
    assert body["correlation"]["agreement"] == "2 of 3 providers report malicious"
    assert body["scan_id"] is not None
    with api.Session() as db:
        scan = db.get(ScanHistory, body["scan_id"])
        assert scan.scan_type == "ioc" and scan.input_data == IP_DE and scan.risk_level == "high"
        assert json.loads(scan.result)["correlation"]["verdict"] == "malicious"
        rows = db.execute(select(IntelObservation).order_by(IntelObservation.provider)).scalars().all()
        assert [(r.provider, r.lookup_status, r.verdict, r.country_code) for r in rows] == [
            ("abuseipdb", "completed", "malicious", "DE"),
            ("urlhaus", "not_found", "unknown", None),
            ("virustotal", "completed", "malicious", "DE"),
        ]
        assert all(r.scan_id == scan.id and r.indicator_type == "ip_address" for r in rows)
        vt_row = next(r for r in rows if r.provider == "virustotal")
        assert (vt_row.malicious_count, vt_row.suspicious_count) == (9, 1)
        assert json.loads(vt_row.summary)["verdict"] == "malicious"


def test_lookup_not_configured_persists_nothing(api, monkeypatch):
    unconfigure(monkeypatch)
    body = api.post("/api/threat-intel/lookup", json={"indicator": "example.com"}).json()
    assert body["lookup_status"] == "not_configured" and body["scan_id"] is None
    assert api.upstream.calls == []
    with api.Session() as db:
        assert db.execute(select(ScanHistory)).first() is None
        assert db.execute(select(IntelObservation)).first() is None


def test_lookup_not_applicable_persists_nothing(api):
    body = api.post("/api/threat-intel/lookup", json={"indicator": "http://localhost:8080/admin"}).json()
    assert body["lookup_status"] == "not_applicable" and body["scan_id"] is None
    assert "local-only" in body["reason"]
    assert api.upstream.calls == []
    with api.Session() as db:
        assert db.execute(select(ScanHistory)).first() is None


def test_lookup_validation_errors(api):
    assert api.post("/api/threat-intel/lookup", json={"indicator": "ab"}).status_code == 422
    assert api.post("/api/threat-intel/lookup", json={"indicator": "ftp://example.com/x"}).status_code == 422
    assert api.post("/api/threat-intel/lookup", json={"indicator": "not a thing"}).status_code == 422
    bad = api.post("/api/threat-intel/lookup", json={"indicator": "example.com", "providers": ["shodan"]})
    assert bad.status_code == 422
    selected = api.post("/api/threat-intel/lookup",
                        json={"indicator": IP_DE, "providers": ["VirusTotal"]}).json()
    assert [p["provider"] for p in selected["providers"]] == ["virustotal"]


def test_upstream_error_never_leaks_key(api):
    body = api.post("/api/threat-intel/lookup", json={"indicator": "leaky.example.com",
                                                      "providers": ["virustotal"]})
    data = body.json()
    assert data["lookup_status"] == "error" and data["scan_id"] is not None
    assert "internal error" not in body.text
    with api.Session() as db:
        stored = db.get(ScanHistory, data["scan_id"])
        assert VT_KEY not in stored.result and stored.risk_level == "unknown"
        assert db.execute(select(IntelObservation)).first() is None


def test_geo_aggregation_and_observations(api):
    for indicator in (IP_DE, IP_NL, IP_DE, "example.com"):
        assert api.post("/api/threat-intel/lookup", json={"indicator": indicator}).status_code == 200

    geo = api.get("/api/threat-intel/geo").json()
    by_code = {c["country_code"]: c for c in geo["countries"]}
    assert [c["country_code"] for c in geo["countries"]] == ["DE", "NL"]
    de, nl = by_code["DE"], by_code["NL"]
    assert (de["observations"], de["indicators"], de["malicious"], de["suspicious"], de["harmless"]) == (4, 1, 4, 0, 0)
    assert de["max_verdict"] == "malicious" and de["providers"] == ["abuseipdb", "virustotal"]
    assert (nl["observations"], nl["indicators"], nl["malicious"], nl["harmless"]) == (2, 1, 0, 1)
    assert nl["max_verdict"] == "harmless"
    assert de["last_seen"].endswith("+00:00")
    # 3 IP lookups x 3 providers (VT, AbuseIPDB, URLhaus) + domain: VT not_found, URLhaus not_found
    assert geo["total_observations"] == 11 and geo["geolocated_observations"] == 6
    assert "Not global attack telemetry" in geo["data_basis"]

    everything = api.get("/api/threat-intel/observations").json()
    assert len(everything) == 11
    assert everything[0]["indicator"] == "example.com"  # newest first
    de_rows = api.get("/api/threat-intel/observations", params={"country": "de", "limit": 3}).json()
    assert len(de_rows) == 3 and all(r["country_code"] == "DE" for r in de_rows)
    assert set(de_rows[0]) == {"id", "scan_id", "indicator", "indicator_type", "provider", "verdict",
                               "malicious_count", "suspicious_count", "country_code", "created_at"}
    assert api.get("/api/threat-intel/observations", params={"country": "D1"}).status_code == 422
    assert api.get("/api/threat-intel/observations", params={"country": "DEU"}).status_code == 422


def test_geo_empty(api):
    geo = api.get("/api/threat-intel/geo").json()
    assert geo["countries"] == [] and geo["total_observations"] == 0 and geo["geolocated_observations"] == 0
