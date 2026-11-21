"""AbuseIPDB API v2 provider (IP addresses only).

API assumptions (from the public v2 documentation; verified only against mocked
responses in this project, not against the live service):

* ``GET https://api.abuseipdb.com/api/v2/check`` with headers ``Key: <key>`` and
  ``Accept: application/json`` and query parameters ``ipAddress`` and
  ``maxAgeInDays=90``.
* Success body: ``{"data": {"ipAddress", "isPublic", "ipVersion", "isWhitelisted",
  "abuseConfidenceScore" (0-100), "countryCode", "usageType", "isp", "domain",
  "hostnames", "isTor", "totalReports", "numDistinctUsers", "lastReportedAt"}}``.
* ``429`` => rate_limited (daily quota), ``401``/``403`` => error, ``422`` => error
  (invalid parameter).

Verdict mapping:

* ``abuseConfidenceScore >= 75`` => malicious; ``>= 25`` => suspicious.
* ``isWhitelisted`` (and score < 25) => harmless: AbuseIPDB's own allow-list of known
  good infrastructure.
* Everything else, including ``totalReports == 0``, => **unknown**. AbuseIPDB is a
  report-driven abuse database: the absence of (or very few) reports in the last 90
  days is not evidence that an address is benign, so it is not counted as a
  "harmless" vote in the correlation. The report count is still returned in
  ``details`` and the ``note`` explains this.
"""
from __future__ import annotations

from typing import Any

import httpx

from backend.services.threat_intel.indicators import Indicator
from backend.services.threat_intel.providers.base import (
    ProviderError, ProviderResult, ThreatIntelProvider, as_bool, as_int, clean_text, iso_from_text,
)

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_AGE_DAYS = 90
MALICIOUS_SCORE = 75
SUSPICIOUS_SCORE = 25


def verdict_from_check(data: dict[str, Any]) -> tuple[str, str | None]:
    score = as_int(data.get("abuseConfidenceScore")) or 0
    reports = as_int(data.get("totalReports")) or 0
    if score >= MALICIOUS_SCORE:
        return "malicious", None
    if score >= SUSPICIOUS_SCORE:
        return "suspicious", None
    if as_bool(data.get("isWhitelisted")):
        return "harmless", "Address is on AbuseIPDB's allow-list of known infrastructure."
    if reports == 0:
        return "unknown", (f"No abuse reports in the last {MAX_AGE_DAYS} days. Absence of reports "
                           "is not evidence that the address is safe.")
    return "unknown", (f"Low abuse confidence ({score}/100) from {reports} report(s); not enough "
                       "to call the address malicious or safe.")


class AbuseIPDBProvider(ThreatIntelProvider):
    name = "abuseipdb"
    display_name = "AbuseIPDB"
    supported_types = frozenset({"ip_address"})
    key_setting = "abuseipdb_api_key"
    key_env_var = "ABUSEIPDB_API_KEY"
    documentation_url = "https://docs.abuseipdb.com/#check-endpoint"
    privacy_note = ("Only public IP addresses are sent to AbuseIPDB, as a read-only check query. "
                    "Nothing is reported to AbuseIPDB.")

    async def _lookup(self, indicator: Indicator, client: httpx.AsyncClient, api_key: str) -> ProviderResult:
        response = await client.get(
            CHECK_URL,
            params={"ipAddress": indicator.value, "maxAgeInDays": str(MAX_AGE_DAYS)},
            headers={"Key": api_key, "Accept": "application/json"},
        )
        self.check_http_status(response)
        data = self.json_body(response).get("data")
        if not isinstance(data, dict):
            raise ProviderError("AbuseIPDB response did not contain check data")
        verdict, note = verdict_from_check(data)
        score = as_int(data.get("abuseConfidenceScore"))
        is_tor = as_bool(data.get("isTor"))
        details = {
            "abuse_confidence_score": score,
            "total_reports": as_int(data.get("totalReports")),
            "num_distinct_users": as_int(data.get("numDistinctUsers")),
            "country_code": clean_text(data.get("countryCode"), 2),
            "isp": clean_text(data.get("isp")),
            "usage_type": clean_text(data.get("usageType")),
            "domain": clean_text(data.get("domain")),
            "is_tor": is_tor,
            "is_whitelisted": as_bool(data.get("isWhitelisted")),
            "last_reported_at": iso_from_text(data.get("lastReportedAt")),
            "max_age_days": MAX_AGE_DAYS,
            "note": note,
        }
        return self.result(
            "completed",
            verdict=verdict,
            score=score,
            score_label="AbuseIPDB abuse confidence score (0-100, last 90 days)",
            country_code=data.get("countryCode"),
            tags=["tor"] if is_tor else [],
            last_seen=details["last_reported_at"],
            reference_url=f"https://www.abuseipdb.com/check/{indicator.value}",
            details={key: value for key, value in details.items() if value is not None},
        )
