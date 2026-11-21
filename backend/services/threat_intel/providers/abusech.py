"""abuse.ch providers: URLhaus and MalwareBazaar (one shared ``Auth-Key``).

API assumptions (from the public abuse.ch API documentation; verified only against
mocked responses in this project, not against the live services):

URLhaus (``https://urlhaus-api.abuse.ch/v1/``), all ``POST`` with form data and header
``Auth-Key: <key>``:

* ``/url/``  form ``url``  -> ``{"query_status": "ok", "urlhaus_reference", "url",
  "url_status" (online|offline|unknown), "host", "date_added", "last_online", "threat",
  "blacklists": {...}, "tags": [...], "payloads": [{"signature", "file_type", ...}]}``
* ``/host/`` form ``host`` (domain or IP) -> ``{"query_status": "ok", "urlhaus_reference",
  "host", "firstseen", "url_count", "blacklists": {"spamhaus_dbl", "surbl"},
  "urls": [{"url_status", "threat", "tags", ...}]}``
* ``/payload/`` form ``md5_hash`` or ``sha256_hash`` -> ``{"query_status": "ok",
  "md5_hash", "sha256_hash", "file_type", "file_size", "signature", "firstseen",
  "lastseen", "url_count", ...}``. URLhaus does not index SHA-1.
* ``query_status: "no_results"`` => not_found; any other non-``ok`` status
  (``invalid_url``, ``invalid_host``, ...) => error.

MalwareBazaar (``POST https://mb-api.abuse.ch/api/v1/`` form ``query=get_info&hash=<md5|
sha1|sha256>``, header ``Auth-Key``):

* hit -> ``{"query_status": "ok", "data": [{"sha256_hash", "sha1_hash", "md5_hash",
  "first_seen", "last_seen", "file_name", "file_type", "signature", "tags",
  "origin_country", "delivery_method", "intelligence": {"clamav": [...]}}]}``
* ``hash_not_found`` / ``no_results`` => not_found; ``illegal_hash`` etc. => error.

Verdicts: both services only list malicious content, so a listed URL, payload or sample
is ``malicious``. A listed *host* is also ``malicious`` unless Spamhaus DBL (as reported
by URLhaus) classifies it as ``abused_legit_*`` (a legitimate site abused to host
malware), which is reported as ``suspicious`` to avoid labelling e.g. a large shared
hosting or code-hosting domain as malicious outright.

``country_code`` is never set by these providers: MalwareBazaar's ``origin_country`` is
the country a sample was reported from, not a location of the indicator, so it is kept
in ``details`` only and does not feed the world map.

HTTP ``401``/``403`` => error (missing/invalid Auth-Key), ``429`` => rate_limited.
"""
from __future__ import annotations

import re
from typing import Any

import httpx

from backend.services.threat_intel.indicators import Indicator
from backend.services.threat_intel.providers.base import (
    ProviderError, ProviderResult, ThreatIntelProvider, as_int, clean_tags, clean_text,
    iso_from_text, safe_reference,
)

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1"
MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"
URLHAUS_SITE = "https://urlhaus.abuse.ch/"
_STATUS_TOKEN = re.compile(r"[a-z0-9_]{1,40}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_PRIVACY = ("The indicator is sent to abuse.ch ({service}), a non-profit run by the Bern "
            "University of Applied Sciences, as a read-only query. Nothing is submitted.")


def _hash(value: Any, length: int) -> str | None:
    text = clean_text(value, length)
    return text.lower() if text else None


def _query_status(body: dict[str, Any]) -> str:
    status = body.get("query_status")
    if isinstance(status, str) and _STATUS_TOKEN.fullmatch(status):
        return status
    return "unexpected"


def _clean_blacklists(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {clean_text(k, 32): clean_text(v, 48) for k, v in value.items()
            if clean_text(k, 32) and clean_text(v, 48)}


class _AbuseChProvider(ThreatIntelProvider):
    key_setting = "abusech_auth_key"
    key_env_var = "ABUSECH_AUTH_KEY"

    async def _post(self, client: httpx.AsyncClient, url: str, form: dict[str, str], api_key: str) -> dict[str, Any]:
        response = await client.post(url, data=form, headers={"Auth-Key": api_key, "Accept": "application/json"})
        if response.status_code == 404:
            raise ProviderError(f"{self.display_name} endpoint returned HTTP 404")
        self.check_http_status(response)
        return self.json_body(response)


class URLhausProvider(_AbuseChProvider):
    name = "urlhaus"
    display_name = "URLhaus (abuse.ch)"
    supported_types = frozenset({"url", "domain", "ip_address", "file_hash"})
    supported_hash_types = frozenset({"md5", "sha256"})
    documentation_url = "https://urlhaus-api.abuse.ch/"
    privacy_note = _PRIVACY.format(service="URLhaus")

    async def _lookup(self, indicator: Indicator, client: httpx.AsyncClient, api_key: str) -> ProviderResult:
        if indicator.type == "url":
            body = await self._post(client, f"{URLHAUS_API}/url/", {"url": indicator.value}, api_key)
        elif indicator.type in ("domain", "ip_address"):
            body = await self._post(client, f"{URLHAUS_API}/host/", {"host": indicator.value}, api_key)
        else:
            field = "md5_hash" if indicator.subtype == "md5" else "sha256_hash"
            body = await self._post(client, f"{URLHAUS_API}/payload/", {field: indicator.value}, api_key)

        status = _query_status(body)
        if status == "no_results":
            return self.result("not_found")
        if status != "ok":
            raise ProviderError(f"URLhaus rejected the query ({status})")
        if indicator.type == "url":
            return self._url_result(body)
        if indicator.type == "file_hash":
            return self._payload_result(body)
        return self._host_result(body)

    def _url_result(self, body: dict[str, Any]) -> ProviderResult:
        payloads = body.get("payloads") if isinstance(body.get("payloads"), list) else []
        signatures = clean_tags([p.get("signature") for p in payloads if isinstance(p, dict)])
        details = {
            "url_status": clean_text(body.get("url_status"), 20),
            "threat": clean_text(body.get("threat"), 64),
            "host": clean_text(body.get("host"), 253),
            "blacklists": _clean_blacklists(body.get("blacklists")),
            "payload_signatures": signatures[:10],
            "payload_count": len(payloads),
        }
        return self.result(
            "completed", verdict="malicious",
            tags=clean_tags(body.get("tags")) + [s for s in signatures if s],
            first_seen=iso_from_text(body.get("date_added")),
            last_seen=iso_from_text(body.get("last_online")),
            reference_url=safe_reference(body.get("urlhaus_reference"), URLHAUS_SITE),
            details={k: v for k, v in details.items() if v not in (None, [], {})},
        )

    def _host_result(self, body: dict[str, Any]) -> ProviderResult:
        urls = [u for u in body.get("urls", []) if isinstance(u, dict)] if isinstance(body.get("urls"), list) else []
        tags: list[Any] = []
        for item in urls:
            if isinstance(item.get("tags"), list):
                tags.extend(item["tags"])
        blacklists = _clean_blacklists(body.get("blacklists"))
        abused_legit = str(blacklists.get("spamhaus_dbl", "")).startswith("abused_legit")
        details = {
            "url_count": as_int(body.get("url_count")),
            "online_url_count": sum(1 for u in urls if u.get("url_status") == "online"),
            "threats": clean_tags([u.get("threat") for u in urls])[:5],
            "blacklists": blacklists,
            "abused_legitimate_host": abused_legit or None,
            "note": "Spamhaus DBL lists this as a legitimate host abused to distribute malware."
            if abused_legit else None,
        }
        return self.result(
            "completed", verdict="suspicious" if abused_legit else "malicious",
            tags=clean_tags(tags),
            first_seen=iso_from_text(body.get("firstseen")),
            reference_url=safe_reference(body.get("urlhaus_reference"), URLHAUS_SITE),
            details={k: v for k, v in details.items() if v not in (None, [], {})},
        )

    def _payload_result(self, body: dict[str, Any]) -> ProviderResult:
        sha256 = _hash(body.get("sha256_hash"), 64)
        signature = clean_text(body.get("signature"), 64)
        file_type = clean_text(body.get("file_type"), 32)
        details = {
            "signature": signature,
            "file_type": file_type,
            "file_size": as_int(body.get("file_size")),
            "url_count": as_int(body.get("url_count")),
            "md5": _hash(body.get("md5_hash"), 32),
            "sha256": sha256,
        }
        reference = (f"{URLHAUS_SITE}browse.php?search={sha256}"
                     if sha256 and _SHA256_RE.fullmatch(sha256) else None)
        return self.result(
            "completed", verdict="malicious",
            tags=clean_tags([signature, file_type]),
            first_seen=iso_from_text(body.get("firstseen")),
            last_seen=iso_from_text(body.get("lastseen")),
            reference_url=reference,
            details={k: v for k, v in details.items() if v is not None},
        )


class MalwareBazaarProvider(_AbuseChProvider):
    name = "malwarebazaar"
    display_name = "MalwareBazaar (abuse.ch)"
    supported_types = frozenset({"file_hash"})
    supported_hash_types = frozenset({"md5", "sha1", "sha256"})
    documentation_url = "https://bazaar.abuse.ch/api/"
    privacy_note = _PRIVACY.format(service="MalwareBazaar") + " Only file hashes are sent, never files."

    async def _lookup(self, indicator: Indicator, client: httpx.AsyncClient, api_key: str) -> ProviderResult:
        body = await self._post(client, MALWAREBAZAAR_API, {"query": "get_info", "hash": indicator.value}, api_key)
        status = _query_status(body)
        if status in ("hash_not_found", "no_results"):
            return self.result("not_found")
        if status != "ok":
            raise ProviderError(f"MalwareBazaar rejected the query ({status})")
        records = body.get("data")
        if not isinstance(records, list) or not records or not isinstance(records[0], dict):
            raise ProviderError("MalwareBazaar response did not contain sample data")
        sample = records[0]
        sha256 = _hash(sample.get("sha256_hash"), 64)
        intelligence = sample.get("intelligence") if isinstance(sample.get("intelligence"), dict) else {}
        details = {
            "signature": clean_text(sample.get("signature"), 64),
            "file_type": clean_text(sample.get("file_type"), 32),
            "file_type_mime": clean_text(sample.get("file_type_mime"), 64),
            "file_name": clean_text(sample.get("file_name"), 120),
            "file_size": as_int(sample.get("file_size")),
            "delivery_method": clean_text(sample.get("delivery_method"), 40),
            "origin_country": clean_text(sample.get("origin_country"), 2),
            "clamav": clean_tags(intelligence.get("clamav"))[:5],
            "md5": _hash(sample.get("md5_hash"), 32),
            "sha1": _hash(sample.get("sha1_hash"), 40),
            "sha256": sha256,
        }
        return self.result(
            "completed", verdict="malicious",
            tags=clean_tags(sample.get("tags")),
            first_seen=iso_from_text(sample.get("first_seen")),
            last_seen=iso_from_text(sample.get("last_seen")),
            reference_url=f"https://bazaar.abuse.ch/sample/{sha256}/" if sha256 and _SHA256_RE.fullmatch(sha256) else None,
            details={k: v for k, v in details.items() if v not in (None, [], {})},
        )
