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


def test_quick_scan_lists_only_checks_it_ran():
    checks = run_heuristics("https://example.com")["checks"]
    assert checks and all(c["status"] != "not_performed" for c in checks)
    # Network checks appear only when the opt-in deep scan actually runs them.
    assert not {c["id"] for c in checks} & {"dns", "whois", "redirect_chain", "tls", "reputation"}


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


# ── 4.0.2 regressions (found in the 2026-11-18 code review) ────────────────────
def test_literal_percent_signs_do_not_crash():
    # Six '%' without a valid %XX escape used to raise AttributeError (HTTP 500).
    result = run_heuristics("https://example.com/100%-50%-20%-10%-5%-1%")
    encoding = next(f for f in result["findings"] if f["id"] == "url.encoding")
    assert encoding["evidence"] == "%"


def test_engine_raises_only_value_error_on_odd_input():
    import random
    corpus = ["%" * 12, "https://%%%%%%%%", "http://[::1", "https://a..b", "https://-a-.com", "http://0x/", "http://1.2.3.4.5/",
              "https://xn--zz.com", "https://example.com:99999", "http://[fe80::1%25eth0]/", "https://ß.de", "http:\\\\\\\\",
              "https://例え.テスト/%E0%A4%A", "hxxps://a[.]b[.]c/%%25%25", "https://a.b/" + "%" * 300, "https://@", "https://:@a.b"]
    rng = random.Random(7)
    alphabet = "abcxyz019.-_:/?#[]@!$&'()*+,;=%\\ ~^`{}|<>\"аерあア中‮"
    corpus += ["https://" + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 40))) for _ in range(1500)]
    for value in corpus:
        try:
            result = run_heuristics(value)
        except ValueError:
            continue
        assert result["risk_level"] in {"low", "medium", "high"}, value
        json.dumps(result)


def test_backslash_directly_after_scheme_is_followed_like_a_browser():
    result = run_heuristics("http:\\\\evil.com\\login")
    assert result["url"]["hostname"] == "evil.com"
    assert "url.backslash" in {f["id"] for f in result["findings"]}


@pytest.mark.parametrize("url", ["https://日本レジストリサービス.jp/", "https://ドメイン名例.jp/", "https://한국인터넷정보센터.한국/"])
def test_cjk_labels_are_not_mixed_script(url):
    result = run_heuristics(url)
    assert "url.mixed_script" not in {f["id"] for f in result["findings"]}
    assert result["risk_level"] == "low", result["findings"]


def test_latin_mixed_with_other_scripts_is_still_mixed():
    assert "url.mixed_script" in ids("https://paypal中国.com/")
    assert "url.mixed_script" in ids("https://xn--pypal-4ve.com/")


@pytest.mark.parametrize("url", ["https://my-cloud.net/", "https://cloud.com/", "https://finance-news.com/",
                                 "https://finance.ua/"])
def test_common_words_near_brands_are_not_typosquats(url):
    assert "url.typosquatting" not in ids(url)
    assert run_heuristics(url)["is_phishing"] is False


@pytest.mark.parametrize("url,brand", [("https://icl0ud-verify.com/", "icloud"), ("https://binanse.com/", "binance")])
def test_real_typosquats_of_those_brands_still_detected(url, brand):
    finding = next(f for f in run_heuristics(url)["findings"] if f["id"] == "url.typosquatting")
    assert brand in finding["title"]


@pytest.mark.parametrize("url", ["https://microsoft.ngrok.io/login", "https://paypal.com.de/webscr"])
def test_brand_named_hosts_on_shared_platforms_are_not_official(url):
    # The country-code rule (google.de) used to accept any suffix ending in two letters.
    result = run_heuristics(url)
    assert "url.brand_impersonation" in {f["id"] for f in result["findings"]}
    assert result["risk_level"] == "high" and result["is_phishing"] is True


@pytest.mark.parametrize("url", ["https://google.co.uk/", "https://amazon.de/", "https://www.amazon.co.jp/",
                                 "https://google.github.io/styleguide/", "https://github.blog/", "https://amazon.jobs/",
                                 "https://outlook.office365.com/mail", "https://www.virustotal.com/gui/domain/example.com",
                                 "https://example.com/img.compressed/logo.png", "https://example.org/about.me",
                                 "https://@example.com/", "https://bücher.de/"])
def test_more_legitimate_urls_are_low_risk(url):
    result = run_heuristics(url)
    assert result["risk_level"] == "low" and result["is_phishing"] is False, (url, result["findings"])


def test_brand_only_in_subdomain_is_medium_evidence():
    result = run_heuristics("https://apple.stackexchange.com/questions")
    finding = next(f for f in result["findings"] if f["id"] == "url.brand_in_subdomain")
    assert finding["severity"] == "medium" and result["is_phishing"] is False
    # Combined with other phishing signals it still reaches high.
    assert run_heuristics("https://paypal.secure-login.top/")["risk_level"] == "high"


def test_dot_com_path_is_executable_only_as_double_extension():
    assert "url.executable_download" not in ids("https://web.archive.org/web/2020/https://example.com")
    double = next(f for f in run_heuristics("https://example.com/invoice.pdf.com")["findings"]
                  if f["id"] == "url.executable_download")
    assert double["severity"] == "high"


def test_brand_domain_in_path_needs_whole_host_name():
    assert "url.brand_in_path" in ids("https://example.org/www.paypal.com/login")
    assert "url.brand_in_path" not in ids("https://example.com/blog/chat.messages")


def test_userinfo_evidence_is_the_userinfo():
    finding = next(f for f in run_heuristics("https://paypal.com@evil.com/")["findings"] if f["id"] == "url.userinfo")
    assert finding["evidence"] == "paypal.com@"


@pytest.mark.parametrize("url,address", [("http://127.1/", "127.0.0.1"), ("http://10.1.257/", "10.1.1.1"),
                                         ("http://3232235777/", "192.168.1.1")])
def test_shorthand_ipv4_hosts_are_recognised(url, address):
    finding = next(f for f in run_heuristics(url)["findings"] if f["id"] == "url.obfuscated_ip")
    assert address in finding["detail"]
    assert "url.obfuscated_ip" not in ids("http://1.2.3.4/")
