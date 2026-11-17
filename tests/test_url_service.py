import asyncio
import json

import pytest

from backend.services import url_service
from backend.services.url_intel import lookalike_brand, osa_distance, skeleton, split_host
from backend.services.url_service import analyze_url, parse_url, run_heuristics
from tests.conftest import fake_ollama


def ids(url):
    return {f["id"] for f in run_heuristics(url)["findings"]}


# ── False-positive regressions (each was flagged by the previous engine or is a known trap) ──
@pytest.mark.parametrize("url", [
    "https://www.pineapple.com", "https://purchase.com", "https://stream.com", "https://apply.example.org",
    "https://medium.com/@someone/post", "https://www.google.co.uk/", "https://login.live.com",
    "https://accounts.google.com/signin/v2", "https://login.microsoftonline.com/common/oauth2",
    "https://amazon.co.uk/gp", "https://github.com/login", "https://paypal-community.com/t5",
])
def test_legitimate_urls_are_low_risk(url):
    result = run_heuristics(url)
    assert result["risk_level"] == "low", (url, result["findings"])
    assert result["is_phishing"] is False


# ── True positives ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("url,expected", [
    ("https://paypal.com.secure-login.xyz/webscr", "url.embedded_official_domain"),
    ("https://paypa1-login.xyz/verify", "url.typosquatting"),
    ("https://micr0soft-support.com/", "url.typosquatting"),
    ("http://3232235777/login", "url.obfuscated_ip"),
    ("http://0xC0A80101/", "url.obfuscated_ip"),
    ("http://user@evil.com", "url.userinfo"),
    ("https://xn--pypal-4ve.com/", "url.homograph_brand"),
    ("https://аррӏе.com", "url.homograph_brand"),
    ("https://paypal-login.s3.amazonaws.com/index.html", "url.brand_impersonation"),
    ("https://amazon-verify.top/account", "url.brand_impersonation"),
    ("https://bit.ly/3abc", "url.shortener"),
    ("https://evil.example/r?url=https%3A%2F%2Fphish.tk", "url.embedded_redirect"),
    ("https://example.com/invoice.pdf.exe", "url.executable_download"),
    ("https://foo.github.io/paypal.com/login", "url.brand_in_path"),
])
def test_known_phishing_patterns_are_detected(url, expected):
    assert expected in ids(url)


def test_decisive_findings_force_high_risk():
    assert run_heuristics("https://аррӏе.com")["risk_level"] == "high"
    assert run_heuristics("https://paypal.com.evil.top/")["risk_level"] == "high"


def test_mixed_script_label_detected():
    assert "url.mixed_script" in ids("https://xn--pypal-4ve.com/")


# ── Normalization ──────────────────────────────────────────────────────────────
def test_defanged_input_is_refanged():
    parsed = parse_url("hxxps://bad[.]example[.]com/x")
    assert parsed.normalized == "https://bad.example.com/x"
    assert any("defanged" in note for note in parsed.notes)


def test_backslash_is_treated_like_browsers_do():
    result = run_heuristics("https://paypal.com\\@evil.com/")
    assert result["url"]["hostname"] == "paypal.com"
    assert "url.backslash" in {f["id"] for f in result["findings"]}


@pytest.mark.parametrize("bad", ["javascript:alert(1)", "data:text/html,x", "ftp://example.com", "", "http://", "https://a\x00b.com"])
def test_invalid_or_unsupported_urls_rejected(bad):
    with pytest.raises(ValueError):
        parse_url(bad)


def test_host_with_port_without_scheme():
    assert parse_url("example.com:8080/login").normalized == "https://example.com:8080/login"
    assert "url.nonstandard_port" in ids("example.com:8080/login")


def test_registered_domain_uses_public_suffix_list():
    assert split_host("a.b.example.co.uk") == ("a.b", "example.co.uk", "co.uk")
    assert split_host("foo.github.io")[1] == "foo.github.io"


def test_check_breakdown_includes_not_performed_items():
    checks = {c["id"]: c["status"] for c in run_heuristics("https://example.com")["checks"]}
    for item in ("dns", "whois", "redirect_chain", "tls", "reputation"):
        assert checks[item] == "not_performed"


# ── Algorithms ────────────────────────────────────────────────────────────────
def test_osa_distance():
    assert osa_distance("paypal", "paypal") == 0
    assert osa_distance("paypla", "paypal") == 1  # transposition
    assert osa_distance("pyapal", "paypal") == 1
    assert osa_distance("abc", "xyzabc", limit=2) == 3


def test_skeleton_and_lookalike():
    assert skeleton("аррӏе") == "apple"
    assert lookalike_brand("paypa1") == ("paypal", "character substitution")
    assert lookalike_brand("steam") is None and lookalike_brand("stream") is None


# ── AI integration (mocked; never calls a real model) ──────────────────────────
def test_ai_unavailable_degrades_without_lowering_risk():
    result = asyncio.run(analyze_url("https://paypal.com.secure-login.xyz/"))
    assert result["analysis_status"] == "degraded"
    assert result["ai"]["status"] == "unavailable" and result["ai"]["used"] is False
    assert result["risk_level"] == "high"
    json.dumps(result)


def test_ai_grounded_evidence_counts_and_ungrounded_does_not(monkeypatch):
    monkeypatch.setattr(url_service, "analyze_text_with_ollama", fake_ollama({
        "is_phishing": True, "risk_level": "high", "explanation": "Suspicious.",
        "indicators": [
            {"name": "Odd path", "severity": "medium", "evidence": "/promo/x"},
            {"name": "Invented redirect", "severity": "high", "evidence": "redirects to evil.ru"},
        ],
    }))
    result = asyncio.run(analyze_url("https://example.com/promo/x"))
    ai_items = [f for f in result["findings"] if f["source"] == "ai"]
    assert [f["verified"] for f in ai_items] == [True, False]
    assert result["ai"]["status"] == "completed"
    # One grounded medium finding (2 points) => medium; the invented high claim is ignored.
    assert result["risk_level"] == "medium"


def test_ai_cannot_lower_deterministic_risk(monkeypatch):
    monkeypatch.setattr(url_service, "analyze_text_with_ollama", fake_ollama({
        "is_phishing": False, "risk_level": "low", "explanation": "Looks fine.", "indicators": []}))
    result = asyncio.run(analyze_url("https://paypal.com.secure-login.xyz/"))
    assert result["risk_level"] == "high" and result["is_phishing"] is True


def test_ai_invalid_schema_is_degraded(monkeypatch):
    monkeypatch.setattr(url_service, "analyze_text_with_ollama", fake_ollama({"is_phishing": "yes"}))
    result = asyncio.run(analyze_url("https://example.com"))
    assert result["analysis_status"] == "degraded" and result["ai"]["status"] == "invalid_response"
