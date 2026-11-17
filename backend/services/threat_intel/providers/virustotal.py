"""VirusTotal API v3 provider.

API assumptions (from the public v3 documentation; verified only against mocked
responses in this project, not against the live service):

* ``GET https://www.virustotal.com/api/v3/{collection}/{id}`` with header
  ``x-apikey: <key>``; collections ``urls`` (id = unpadded URL-safe base64 of the URL),
  ``domains``, ``ip_addresses`` and ``files`` (MD5, SHA-1 or SHA-256).
* Success body: ``{"data": {"id": ..., "type": ..., "attributes": {...}}}`` where
  ``attributes.last_analysis_stats`` holds ``malicious``, ``suspicious``, ``harmless``,
  ``undetected`` (and ``timeout``) engine counts, ``reputation`` is the community score,
  ``tags`` a list, ``first_submission_date``/``last_analysis_date`` Unix timestamps.
  IP objects carry ``country`` (ISO alpha-2), ``as_owner`` and ``asn``; file objects
  ``meaningful_name``, ``type_description`` and
  ``popular_threat_classification.suggested_threat_label``.
* ``404`` (NotFoundError) => not_found, ``429`` (QuotaExceededError) => rate_limited,
  ``401``/``403`` => error (bad key / forbidden).
* For URL objects ``data.id`` is the SHA-256 identifier used by the web UI
  (``/gui/url/<sha256>``).

Verdict: ``malicious >= 3`` engines => malicious; ``malicious`` 1-2 => suspicious;
``suspicious >= 1`` => suspicious; only harmless/undetected results => harmless;
no engine results at all => unknown.
"""
from __future__ import annotations

import base64
import re
from typing import Any

import httpx

from backend.services.threat_intel.indicators import Indicator
from backend.services.threat_intel.providers.base import (
    ProviderError, ProviderResult, ThreatIntelProvider, as_int, clean_tags, clean_text,
    iso_from_unix,
)

API_BASE = "https://www.virustotal.com/api/v3"
GUI_BASE = "https://www.virustotal.com/gui"
MALICIOUS_ENGINE_THRESHOLD = 3
_SHA256_RE = re.compile(r"[0-9a-f]{64}")

_COLLECTIONS = {"url": "urls", "domain": "domains", "ip_address": "ip_addresses", "file_hash": "files"}
_GUI_PATHS = {"url": "url", "domain": "domain", "ip_address": "ip-address", "file_hash": "file"}


def url_identifier(url: str) -> str:
    """VirusTotal URL id: URL-safe base64 of the URL without '=' padding."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _count(stats: dict[str, Any], key: str) -> int | None:
    """Engine count, or None when VirusTotal returned no analysis statistics at all."""
    return (as_int(stats.get(key)) or 0) if stats else None


def verdict_from_stats(stats: dict[str, Any]) -> str:
    malicious = as_int(stats.get("malicious")) or 0
    suspicious = as_int(stats.get("suspicious")) or 0
    harmless = as_int(stats.get("harmless")) or 0
    undetected = as_int(stats.get("undetected")) or 0
    if malicious >= MALICIOUS_ENGINE_THRESHOLD:
        return "malicious"
    if malicious >= 1 or suspicious >= 1:
        return "suspicious"
    if harmless or undetected:
        return "harmless"
    return "unknown"


class VirusTotalProvider(ThreatIntelProvider):
    name = "virustotal"
    display_name = "VirusTotal"
    supported_types = frozenset({"url", "domain", "ip_address", "file_hash"})
    supported_hash_types = frozenset({"md5", "sha1", "sha256"})
    key_setting = "virustotal_api_key"
    key_env_var = "VIRUSTOTAL_API_KEY"
    documentation_url = "https://docs.virustotal.com/reference/overview"
    privacy_note = ("The indicator is sent to VirusTotal (Google). Lookups are read-only (no file "
                    "or URL submission), but VirusTotal may record the query and premium "
                    "customers can see queried indicators.")

    def resource_path(self, indicator: Indicator) -> str:
        collection = _COLLECTIONS[indicator.type]
        identifier = url_identifier(indicator.value) if indicator.type == "url" else indicator.value
        return f"{API_BASE}/{collection}/{identifier}"

    def gui_link(self, indicator: Indicator, object_id: Any) -> str | None:
        if indicator.type == "url":
            return f"{GUI_BASE}/url/{object_id}" if isinstance(object_id, str) and _SHA256_RE.fullmatch(object_id) else None
        return f"{GUI_BASE}/{_GUI_PATHS[indicator.type]}/{indicator.value}"

    async def _lookup(self, indicator: Indicator, client: httpx.AsyncClient, api_key: str) -> ProviderResult:
        response = await client.get(self.resource_path(indicator),
                                    headers={"x-apikey": api_key, "Accept": "application/json"})
        if response.status_code == 404:
            return self.result("not_found", reference_url=self.gui_link(indicator, None))
        self.check_http_status(response)
        data = self.json_body(response).get("data")
        if not isinstance(data, dict) or not isinstance(data.get("attributes"), dict):
            raise ProviderError("VirusTotal response did not contain an object")
        attributes: dict[str, Any] = data["attributes"]
        stats = attributes.get("last_analysis_stats") if isinstance(attributes.get("last_analysis_stats"), dict) else {}

        details: dict[str, Any] = {"timeout_count": as_int(stats.get("timeout"))}
        votes = attributes.get("total_votes")
        if isinstance(votes, dict):
            details["community_votes"] = {"harmless": as_int(votes.get("harmless")),
                                          "malicious": as_int(votes.get("malicious"))}
        country = None
        if indicator.type == "ip_address":
            country = attributes.get("country")
            details.update({"country": clean_text(country, 2), "as_owner": clean_text(attributes.get("as_owner")),
                            "asn": as_int(attributes.get("asn")), "network": clean_text(attributes.get("network"), 64)})
        elif indicator.type == "file_hash":
            classification = attributes.get("popular_threat_classification")
            label = classification.get("suggested_threat_label") if isinstance(classification, dict) else None
            details.update({"meaningful_name": clean_text(attributes.get("meaningful_name")),
                            "type_description": clean_text(attributes.get("type_description")),
                            "suggested_threat_label": clean_text(label),
                            "size": as_int(attributes.get("size")),
                            "sha256": clean_text(attributes.get("sha256"), 64)})
        elif indicator.type == "domain":
            categories = attributes.get("categories")
            details.update({"registrar": clean_text(attributes.get("registrar")),
                            "categories": clean_tags(list(categories.values()))[:8] if isinstance(categories, dict) else []})
        elif indicator.type == "url":
            details.update({"title": clean_text(attributes.get("title")),
                            "last_final_url": clean_text(attributes.get("last_final_url"), 500),
                            "last_http_response_code": as_int(attributes.get("last_http_response_code"))})

        reputation = as_int(attributes.get("reputation"))
        return self.result(
            "completed",
            verdict=verdict_from_stats(stats),
            malicious_count=_count(stats, "malicious"),
            suspicious_count=_count(stats, "suspicious"),
            harmless_count=_count(stats, "harmless"),
            undetected_count=_count(stats, "undetected"),
            score=reputation,
            score_label="VirusTotal community reputation (negative values mean more users voted malicious)"
            if reputation is not None else None,
            country_code=country,
            tags=clean_tags(attributes.get("tags")),
            first_seen=iso_from_unix(attributes.get("first_submission_date")),
            last_seen=iso_from_unix(attributes.get("last_analysis_date")),
            reference_url=self.gui_link(indicator, data.get("id")),
            details={key: value for key, value in details.items() if value not in (None, [], {})},
        )
