"""PhishGuard: the XGBoost phishing-URL model (ported from the CYBER SHIELD hackathon project).

The model was trained on the UCI "Phishing Websites" dataset (Mohammad, Thabtah & McCluskey;
11,055 sites, 30 features encoded 1 = legitimate, 0 = suspicious, -1 = phishing). Features are
computed here according to the dataset's published definitions. Compared with the original
hackathon extractor this module:

* fixes six features whose direction was inverted (RequestURL, LinksInScriptTags,
  StatusBarCust, DisableRightClick, UsingPopupWindow, IframeRedirection);
* sends features it cannot compute as *missing* (XGBoost routes them by each split's learned
  default) instead of constants: WebsiteTraffic (Alexa, retired 2022), PageRank and
  GoogleIndex (no public source), LinksPointingToPage (needs backlink data);
* never contacts a third party for "page rank" and never fetches the page unless the user
  enables the deep scan (see ``safe_fetch``); WHOIS is replaced by RDAP.

The probability is a model score, not a confidence. Its influence on the URL risk level is
capped (see ``finding_for``), and the model card states where its accuracy figures come from.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from backend.ml import CARDS_DIR, MODELS_DIR
from backend.ml.xgb_runtime import load_cached
from backend.services import url_intel as intel
from backend.services.analysis_utils import check, finding

MODEL_PATH = MODELS_DIR / "phishguard_xgb30.json"
CARD_PATH = CARDS_DIR / "phishguard.json"

FEATURES = [
    "UsingIP", "LongURL", "ShortURL", "Symbol@", "Redirecting//", "PrefixSuffix-", "SubDomains", "HTTPS",
    "DomainRegLen", "Favicon", "NonStdPort", "HTTPSDomainURL", "RequestURL", "AnchorURL", "LinksInScriptTags",
    "ServerFormHandler", "InfoEmail", "AbnormalURL", "WebsiteForwarding", "StatusBarCust", "DisableRightClick",
    "UsingPopupWindow", "IframeRedirection", "AgeofDomain", "DNSRecording", "WebsiteTraffic", "PageRank",
    "GoogleIndex", "LinksPointingToPage", "StatsReport",
]
# group, description (what a value of -1 means)
DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "UsingIP": ("url", "Host is an IP address"), "LongURL": ("url", "URL longer than 54 / 75 characters"),
    "ShortURL": ("url", "URL shortening service"), "Symbol@": ("url", "'@' symbol in the URL"),
    "Redirecting//": ("url", "'//' after the scheme (embedded redirect)"),
    "PrefixSuffix-": ("url", "Hyphen in the host name"), "SubDomains": ("url", "Many sub-domain levels"),
    "HTTPS": ("url", "No HTTPS (the dataset predates free TLS; see limitations)"),
    "NonStdPort": ("url", "Explicit non-standard port"), "HTTPSDomainURL": ("url", "'https' token inside the host"),
    "StatsReport": ("url", "Host on the dataset's list of abused free hosts"),
    "Favicon": ("page", "Favicon loaded from another domain"),
    "RequestURL": ("page", "Share of images/media/frames loaded from other domains"),
    "AnchorURL": ("page", "Share of links pointing elsewhere or nowhere ('#', javascript:)"),
    "LinksInScriptTags": ("page", "Share of <script>/<link> resources from other domains"),
    "ServerFormHandler": ("page", "Forms submit to a blank or foreign handler"),
    "InfoEmail": ("page", "Page submits information by e-mail (mailto:, mail())"),
    "WebsiteForwarding": ("page", "Number of redirects before the page"),
    "StatusBarCust": ("page", "onmouseover script rewriting the status bar"),
    "DisableRightClick": ("page", "Right-click disabled by script"),
    "UsingPopupWindow": ("page", "Pop-up/alert windows"), "IframeRedirection": ("page", "Invisible/embedded iframes"),
    "DomainRegLen": ("registration", "Registration expires within a year"),
    "AbnormalURL": ("registration", "Registry record does not match the host"),
    "AgeofDomain": ("registration", "Domain younger than 6 months"),
    "DNSRecording": ("registration", "No registration record"),
    "WebsiteTraffic": ("unavailable", "Alexa traffic rank (service retired in 2022)"),
    "PageRank": ("unavailable", "Google PageRank (no longer published)"),
    "GoogleIndex": ("unavailable", "Indexed by Google (no keyless source)"),
    "LinksPointingToPage": ("unavailable", "External links to the page (needs backlink data)"),
}
# Free hosts listed in the dataset's "statistical report" feature (URL part only; its 2015 IP list is not used).
_STATS_HOSTS = re.compile(r"at\.ua|usa\.cc|baltazarpresentes\.com\.br|pe\.hu|esy\.es|hol\.es|sweddy\.com|"
                          r"myjino\.ru|96\.lt|ow\.ly", re.I)
_SHORTENERS_EXTRA = re.compile(r"(^|\.)(shorte\.st|go2l\.ink|x\.co|tr\.im|cli\.gs|migre\.me|ff\.im|url4\.eu|twit\.ac|"
                               r"su\.pr|twurl\.nl|snipurl\.com|short\.to|budurl\.com|ping\.fm|post\.ly|just\.as|"
                               r"bkite\.com|snipr\.com|fic\.kr|loopt\.us|doiop\.com|short\.ie|kl\.am|wp\.me|"
                               r"rubyurl\.com|om\.ly|to\.ly|bit\.do|adf\.ly|cur\.lv|ity\.im|q\.gs|po\.st|bc\.vc|"
                               r"twitthis\.com|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|qr\.net|1url\.com|"
                               r"tweez\.me|link\.zip\.net)$", re.I)


# ── URL features (always available, no network) ───────────────────────────────
def url_features(normalized: str, host: str, registrable: str, port: int | None, is_ip: bool) -> dict[str, int]:
    length = len(normalized)
    shown = host[4:] if host.startswith("www.") else host
    labels = shown.split(".")
    if len(labels) > 1 and len(labels[-1]) == 2:  # the dataset drops the country-code TLD before counting
        labels = labels[:-1]
    dots = len(labels) - 1
    return {
        "UsingIP": -1 if is_ip else 1,
        "LongURL": 1 if length < 54 else 0 if length <= 75 else -1,
        "ShortURL": -1 if (registrable in intel.URL_SHORTENERS or host in intel.URL_SHORTENERS
                           or _SHORTENERS_EXTRA.search(host)) else 1,
        "Symbol@": -1 if "@" in normalized else 1,
        "Redirecting//": -1 if normalized.rfind("//") > 7 else 1,
        "PrefixSuffix-": -1 if "-" in registrable.split(".", 1)[0] else 1,
        "SubDomains": 1 if dots <= 1 else 0 if dots == 2 else -1,
        "HTTPS": 1 if normalized.lower().startswith("https://") else -1,
        "NonStdPort": -1 if port not in (None, 80, 443) else 1,
        "HTTPSDomainURL": -1 if "https" in host else 1,
        "StatsReport": -1 if _STATS_HOSTS.search(host) else 1,
    }


# ── Page features (deep scan only) ─────────────────────────────────────────────
class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.icons: list[str] = []
        self.media: list[str] = []
        self.anchors: list[str] = []
        self.resources: list[str] = []
        self.forms: list[str] = []
        self.iframes = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "link" and a.get("href"):
            if "icon" in a.get("rel", "").lower():
                self.icons.append(a["href"])
            self.resources.append(a["href"])
        elif tag in {"img", "audio", "video", "embed", "source"} and a.get("src"):
            self.media.append(a["src"])
        elif tag == "iframe":
            self.iframes += 1
            if a.get("src"):
                self.media.append(a["src"])
        elif tag == "a" and "href" in a:
            self.anchors.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.resources.append(a["src"])
        elif tag == "meta" and a.get("content", "").lower().startswith(("http://", "https://")):
            self.resources.append(a["content"])
        elif tag == "form":
            self.forms.append(a.get("action", ""))


def _external(link: str, base: str, registrable: str) -> bool | None:
    """True when ``link`` resolves to another registered domain; None for non-network links."""
    link = link.strip()
    if not link or link.startswith(("data:", "blob:")):
        return None
    target = urlsplit(urljoin(base, link))
    if target.scheme not in {"http", "https"} or not target.hostname:
        return None
    return intel.split_host(target.hostname.lower())[1] != registrable


def _share_level(count: int, total: int, low: float, high: float) -> int | None:
    if total == 0:
        return None
    pct = count / total * 100
    return 1 if pct < low else 0 if pct < high else -1


def page_features(html: str, base_url: str, registrable: str, redirects: int) -> dict[str, int | None]:
    parser = _PageParser()
    try:
        parser.feed(html[:1_000_000])
    except Exception:  # noqa: BLE001 - malformed HTML: keep what was parsed
        pass
    icon_ext = [_external(href, base_url, registrable) for href in parser.icons]
    media_ext = [e for e in (_external(src, base_url, registrable) for src in parser.media) if e is not None]
    res_ext = [e for e in (_external(src, base_url, registrable) for src in parser.resources) if e is not None]
    unsafe = 0
    for href in parser.anchors:
        lowered = href.strip().lower()
        if lowered in {"", "#", "#content", "#skip"} or lowered.startswith(("#", "javascript:", "mailto:")):
            unsafe += 1
        elif _external(href, base_url, registrable):
            unsafe += 1
    sfh = 1
    for action in parser.forms:
        lowered = action.strip().lower()
        if lowered in {"", "about:blank"}:
            sfh = -1
            break
        if _external(action, base_url, registrable):
            sfh = 0
    lowered_html = html.lower()
    return {
        "Favicon": -1 if any(icon_ext) else 1,
        "RequestURL": _share_level(sum(media_ext), len(media_ext), 22.0, 61.0),
        "AnchorURL": _share_level(unsafe, len(parser.anchors), 31.0, 67.0),
        "LinksInScriptTags": _share_level(sum(res_ext), len(res_ext), 17.0, 81.0),
        "ServerFormHandler": sfh,
        "InfoEmail": -1 if re.search(r"mail\(\)|mailto:", lowered_html) else 1,
        "WebsiteForwarding": 1 if redirects <= 1 else 0 if redirects < 4 else -1,
        "StatusBarCust": -1 if re.search(r"onmouseover\s*=\s*[\"'][^\"']*window\.status", lowered_html) else 1,
        "DisableRightClick": -1 if re.search(r"event\.button\s*==\s*2|oncontextmenu\s*=\s*[\"']\s*return\s+false",
                                             lowered_html) else 1,
        "UsingPopupWindow": -1 if re.search(r"\balert\s*\(|window\.open\s*\(", lowered_html) else 1,
        "IframeRedirection": -1 if parser.iframes else 1,
    }


def registration_features(rdap: dict | None, registrable: str) -> dict[str, int | None]:
    if not rdap or rdap.get("status") not in {"completed", "not_found"}:
        return {"DomainRegLen": None, "AbnormalURL": None, "AgeofDomain": None, "DNSRecording": None}
    if rdap["status"] == "not_found":
        return {"DomainRegLen": None, "AbnormalURL": -1, "AgeofDomain": None, "DNSRecording": -1}
    age, remaining = rdap.get("age_days"), rdap.get("days_until_expiry")
    return {
        "DomainRegLen": None if remaining is None else (1 if remaining > 365 else -1),
        "AbnormalURL": 1 if (rdap.get("ldh_name") or registrable) == registrable else -1,
        "AgeofDomain": None if age is None else (1 if age >= 182 else -1),
        "DNSRecording": 1,
    }


# ── Scoring ────────────────────────────────────────────────────────────────────
def model():
    return load_cached(str(MODEL_PATH))


def model_card() -> dict:
    try:
        return json.loads(Path(CARD_PATH).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def score(features: dict[str, int | None]) -> dict[str, Any]:
    m = model()
    row = [features.get(name) for name in m.feature_names]
    probability = m.predict_proba(row)[1]
    bias, contributions = m.contributions(row)
    ranked = sorted(((name, value) for name, value in contributions.items() if abs(value) > 1e-6),
                    key=lambda item: -abs(item[1]))
    return {"probability": probability, "bias": bias,
            "contributions": [{"feature": name, "contribution": round(value, 4),
                               "value": features.get(name), "direction": "phishing" if value > 0 else "legitimate"}
                              for name, value in ranked[:10]]}


def finding_for(probability: float, mode: str, known: int) -> dict | None:
    """Capped influence: a deep-scan score can add at most MEDIUM (2 points), a URL-only score at most LOW."""
    pct = round(probability * 100, 1)
    if mode == "deep_scan":
        severity = "medium" if probability >= 0.8 else "low" if probability >= 0.6 else "info"
    else:
        severity = "low" if probability >= 0.8 else "info"
    title = (f"ML model: {pct}% phishing score (PhishGuard)" if severity != "info"
             else f"ML model: {pct}% phishing score, below the alert threshold")
    return finding(
        "url.ml_phishguard", title, severity, category="ml_model", source="ml",
        evidence=f"score {probability:.3f} from {known}/30 features ({mode.replace('_', ' ')})",
        detail="XGBoost model trained on the UCI Phishing Websites dataset. A model score is not a confidence; "
               + ("its influence is capped at medium." if mode == "deep_scan"
                  else "most page and registration features are unknown without a deep scan, so its influence is "
                       "capped at low."))


def analyze(normalized: str, host: str, registrable: str, port: int | None, is_ip: bool,
            deep: dict | None = None) -> dict[str, Any]:
    """Compute features, score them and return the ML section of the URL result."""
    features: dict[str, int | None] = {name: None for name in FEATURES}
    features.update(url_features(normalized, host, registrable, port, is_ip))
    mode = "url_only"
    if deep:
        mode = "deep_scan"
        fetch = deep.get("fetch") or {}
        if fetch.get("html_available"):
            features.update(page_features(deep.get("html", ""), fetch.get("final_url") or normalized,
                                          registrable, fetch.get("redirect_count", 0)))
        features.update(registration_features(deep.get("rdap"), registrable))
    known = sum(1 for v in features.values() if v is not None)
    scored = score(features)
    rows = [{"feature": name, "group": DESCRIPTIONS[name][0], "meaning": DESCRIPTIONS[name][1],
             "value": features[name],
             "reading": {1: "legitimate", 0: "suspicious", -1: "phishing"}.get(features[name], "unknown")}
            for name in FEATURES]
    card = model_card()
    return {
        "model": "PhishGuard (XGBoost, 347 trees)", "mode": mode, "probability": round(scored["probability"], 4),
        "features_known": known, "features_total": len(FEATURES), "features": rows,
        "top_contributions": scored["contributions"], "bias": round(scored["bias"], 4),
        "finding": finding_for(scored["probability"], mode, known),
        "reported_metrics": card.get("reported_metrics"), "card_source": card.get("source"),
        "scored_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def check_row(section: dict) -> dict:
    pct = round(section["probability"] * 100, 1)
    status = "flag" if section["finding"]["severity"] != "info" else "pass"
    return check("ml_phishguard", "ML model (PhishGuard)", status,
                 f"{pct}% phishing score from {section['features_known']}/30 features "
                 f"({section['mode'].replace('_', ' ')}); model score, not a confidence.")
