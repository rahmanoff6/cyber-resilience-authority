"""Opt-in URL deep scan: SSRF-safe page fetching, RDAP registration data and their use in URL results.

No real network traffic: DNS is monkeypatched and HTTP goes through httpx.MockTransport.
"""
import asyncio
import socket
from datetime import datetime, timezone

import httpx
import pytest

from backend.services import rdap, safe_fetch, url_service

PUBLIC = ["93.184.215.14"]


@pytest.fixture()
def public_dns(monkeypatch):
    monkeypatch.setattr(safe_fetch, "_resolve", lambda host: PUBLIC)


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)


def _fetch(url, handler, **kwargs):
    async def run():
        async with _client(handler) as client:
            return await safe_fetch.fetch_page(url, client=client, **kwargs)
    return asyncio.run(run())


# ── Destination rules ─────────────────────────────────────────────────────────
@pytest.mark.parametrize("url", [
    "ftp://example.com/", "file:///etc/passwd", "http://localhost/", "http://127.0.0.1/", "http://10.1.2.3/",
    "http://[::1]/", "http://169.254.169.254/latest/meta-data/", "http://printer.local/", "http://db.internal/",
    "http://0.0.0.0/", "http://192.168.1.1:8080/admin"])
def test_non_public_destinations_are_refused(url):
    with pytest.raises(safe_fetch.FetchRefused):
        asyncio.run(safe_fetch.check_destination(url))


def test_names_resolving_to_private_addresses_are_refused(monkeypatch):
    monkeypatch.setattr(safe_fetch, "_resolve", lambda host: ["93.184.215.14", "10.0.0.7"])
    with pytest.raises(safe_fetch.FetchRefused, match="non-public"):
        asyncio.run(safe_fetch.check_destination("https://rebind-test.com/"))


def test_unresolvable_host_is_refused(monkeypatch):
    def fail(host):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(safe_fetch, "_resolve", fail)
    with pytest.raises(safe_fetch.FetchRefused, match="does not resolve"):
        asyncio.run(safe_fetch.check_destination("https://no-such-host-cybershield.com/"))


# ── Fetching ──────────────────────────────────────────────────────────────────
def test_fetch_reads_html_with_declared_charset(public_dns):
    def handler(request):
        assert "cookie" not in request.headers
        return httpx.Response(200, headers={"content-type": "text/html; charset=windows-1251"},
                              content="<p>Привет</p>".encode("cp1251"))
    result = _fetch("https://example.com/", handler)
    assert result.ok and result.text == "<p>Привет</p>" and result.resolved_addresses == PUBLIC
    assert result.summary()["redirect_count"] == 0


def test_redirect_to_private_address_is_never_followed(public_dns, monkeypatch):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://127.0.0.1:8000/api/history/"})
    result = _fetch("https://example.com/start", handler)
    assert not result.ok and "non-public" in result.error
    assert seen == ["https://example.com/start"]  # the private hop was refused before any request
    assert result.redirects == ["http://127.0.0.1:8000/api/history/"]


def test_redirect_chain_is_followed_and_capped(public_dns):
    def handler(request):
        step = int(request.url.params.get("n", "0"))
        return httpx.Response(301, headers={"location": f"https://example.com/?n={step + 1}"})
    result = _fetch("https://example.com/?n=0", handler)
    assert result.error.startswith("More than") and len(result.redirects) == safe_fetch.MAX_REDIRECTS

    def two_hops(request):
        n = int(request.url.params.get("n", "0"))
        if n < 2:
            return httpx.Response(302, headers={"location": f"/next?n={n + 1}"})
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>done</p>")
    done = _fetch("https://example.com/?n=0", two_hops)
    assert done.ok and done.final_url == "https://example.com/next?n=2" and len(done.redirects) == 2


def test_body_is_capped(public_dns):
    result = _fetch("https://example.com/", lambda r: httpx.Response(200, headers={"content-type": "text/html"},
                                                                    content=b"a" * 5000), max_bytes=1000)
    assert result.truncated and result.bytes_read == 1000 and len(result.text) == 1000


def test_network_errors_never_raise(public_dns):
    def handler(request):
        raise httpx.ConnectError("refused")
    result = _fetch("https://example.com/", handler)
    assert not result.ok and "Network error" in result.error

    def slow(request):
        raise httpx.ReadTimeout("slow")
    assert "did not respond" in _fetch("https://example.com/", slow).error


# ── RDAP ──────────────────────────────────────────────────────────────────────
RDAP_BODY = {
    "ldhName": "EXAMPLE.COM", "status": ["client transfer prohibited"],
    "events": [{"eventAction": "registration", "eventDate": "2026-11-10T08:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2027-11-10T08:00:00Z"}],
    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                                   ["fn", {}, "text", "Example Registrar, Inc."]]]}],
}


def test_rdap_summary():
    now = datetime(2026, 11, 18, 8, 0, tzinfo=timezone.utc)
    summary = rdap.summarize("example.com", RDAP_BODY, now=now)
    assert summary["age_days"] == 8 and summary["days_until_expiry"] == 357
    assert summary["registrar"] == "Example Registrar, Inc." and summary["ldh_name"] == "example.com"
    assert rdap.summarize("x.com", {"events": [{"eventAction": "registration", "eventDate": "garbage"}]})["age_days"] is None


def _rdap(domain, handler, monkeypatch):
    monkeypatch.setitem(rdap._bootstrap, "loaded_at", 0.0)
    monkeypatch.setitem(rdap._bootstrap, "services", {})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await rdap.lookup_domain(domain, client=client)
    return asyncio.run(run())


def _registry(request):
    if request.url.host == "data.iana.org":
        return httpx.Response(200, json={"services": [[["com", "net"], ["https://rdap.verisign.com/com/v1/"]]]})
    if request.url.path.endswith("/domain/example.com"):
        return httpx.Response(200, json=RDAP_BODY)
    return httpx.Response(404, json={"errorCode": 404})


def test_rdap_lookup_paths(monkeypatch):
    assert _rdap("example.com", _registry, monkeypatch)["status"] == "completed"
    assert _rdap("missing.com", _registry, monkeypatch)["status"] == "not_found"
    assert _rdap("example.zz", _registry, monkeypatch)["status"] == "unsupported"
    assert _rdap("router.local", _registry, monkeypatch)["status"] == "refused"

    def down(request):
        raise httpx.ConnectError("down")
    assert _rdap("example.com", down, monkeypatch)["status"] == "error"


# ── Deep scan inside the URL analysis ─────────────────────────────────────────
PHISH_PAGE = """<html><body><form action=""><input type=password></form><iframe src="https://t.evil.net/"></iframe>
<a href="#">Sign in</a><script>alert('Session expired')</script></body></html>"""


def _fake_fetch(text, content_type="text/html", status=200):
    async def fetch(url, **kwargs):
        return safe_fetch.FetchResult(requested_url=url, final_url=url, status_code=status, content_type=content_type,
                                      text=text, bytes_read=len(text), resolved_addresses=PUBLIC)
    return fetch


def _fake_rdap(age_days=None, status="completed"):
    async def lookup(domain, **kwargs):
        if status != "completed":
            return {"status": status, "domain": domain, "error": "x"}
        return {"status": "completed", "domain": domain, "ldh_name": domain, "age_days": age_days,
                "days_until_expiry": 300, "registered": "2026-11-13T00:00:00+00:00", "registrar": "R"}
    return lookup


def test_deep_scan_adds_page_and_registration_evidence(monkeypatch):
    monkeypatch.setattr(url_service.safe_fetch, "fetch_page", _fake_fetch(PHISH_PAGE))
    monkeypatch.setattr(url_service.rdap, "lookup_domain", _fake_rdap(age_days=5))
    result = asyncio.run(url_service.analyze_url("https://account-check.example.net/login", use_ai=False,
                                                 deep_scan_enabled=True))
    assert result["analysis_method"].endswith("+phishguard+deep-scan")
    assert result["ml"]["mode"] == "deep_scan" and result["ml"]["features_known"] >= 24
    assert any(f["id"] == "url.new_domain" and f["severity"] == "medium" for f in result["findings"])
    checks = {c["id"]: c for c in result["checks"]}
    assert checks["whois"]["status"] == "flag" and checks["dns"]["status"] == "info"
    assert result["deep_scan"]["fetch"]["html_available"] is True


def test_deep_scan_registration_outcomes(monkeypatch):
    monkeypatch.setattr(url_service.safe_fetch, "fetch_page", _fake_fetch("<p>ok</p>"))
    monkeypatch.setattr(url_service.rdap, "lookup_domain", _fake_rdap(status="not_found"))
    gone = asyncio.run(url_service.analyze_url("https://ghost-domain.com/", use_ai=False, deep_scan_enabled=True))
    assert any(f["id"] == "url.no_registration" for f in gone["findings"])
    monkeypatch.setattr(url_service.rdap, "lookup_domain", _fake_rdap(age_days=100))
    young = asyncio.run(url_service.analyze_url("https://young-domain.com/", use_ai=False, deep_scan_enabled=True))
    assert any(f["id"] == "url.young_domain" and f["severity"] == "low" for f in young["findings"])


def test_non_html_page_is_not_parsed(monkeypatch):
    monkeypatch.setattr(url_service.safe_fetch, "fetch_page", _fake_fetch("%PDF-1.7", content_type="application/pdf"))
    monkeypatch.setattr(url_service.rdap, "lookup_domain", _fake_rdap(age_days=4000))
    result = asyncio.run(url_service.analyze_url("https://example.com/file.pdf", use_ai=False, deep_scan_enabled=True))
    assert result["deep_scan"]["fetch"]["html_available"] is False
    assert {row["feature"]: row["value"] for row in result["ml"]["features"]}["AnchorURL"] is None


def test_without_deep_scan_nothing_is_contacted(monkeypatch):
    async def forbidden(*args, **kwargs):
        raise AssertionError("network used without consent")
    monkeypatch.setattr(url_service.safe_fetch, "fetch_page", forbidden)
    monkeypatch.setattr(url_service.rdap, "lookup_domain", forbidden)
    result = asyncio.run(url_service.analyze_url("https://example.com/", use_ai=False))
    assert "deep_scan" not in result and result["ml"]["mode"] == "url_only"


def test_deep_scan_api_flag(client, monkeypatch):
    monkeypatch.setattr(url_service.safe_fetch, "fetch_page", _fake_fetch("<p>hi</p>"))
    monkeypatch.setattr(url_service.rdap, "lookup_domain", _fake_rdap(age_days=9000))
    body = client.post("/api/url/check", json={"url": "https://example.org/", "use_ai": False, "deep_scan": True}).json()
    assert body["deep_scan"]["rdap"]["status"] == "completed" and body["risk_level"] == "low"
