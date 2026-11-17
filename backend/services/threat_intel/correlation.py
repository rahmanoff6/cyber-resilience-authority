"""Cross-provider correlation of normalized provider results.

Rules (deterministic and documented):

* Only providers with ``status == "completed"`` contribute a verdict; ``not_found``
  providers count as "answered" but carry no verdict.
* Aggregate verdict = the most severe verdict among completed providers
  (malicious > suspicious > harmless > unknown). A single malicious report is enough,
  because the providers are independent and conservative triage favours the alert;
  ``agreement`` and ``conflict`` show how much support it has.
* risk_level: malicious -> high, suspicious -> medium, harmless -> low, else unknown.
* ``countries`` = sorted unique provider-reported ISO country codes (no local geo-IP).
* One structured finding per completed provider with a non-unknown verdict.
"""
from __future__ import annotations

from typing import Any

from backend.services.analysis_utils import finding
from backend.services.threat_intel.providers.base import VERDICT_RANK

RISK_FOR_VERDICT = {"malicious": "high", "suspicious": "medium", "harmless": "low", "unknown": "unknown"}
SEVERITY_FOR_VERDICT = {"malicious": "high", "suspicious": "medium", "harmless": "info"}
TYPE_LABELS = {"url": "URL", "domain": "domain", "ip_address": "IP address", "file_hash": "file hash"}
ANSWERED = ("completed", "not_found")


def _names(results: list[dict[str, Any]]) -> str:
    names = [r.get("display_name") or r["provider"] for r in results]
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + " and " + names[-1]


def _evidence(result: dict[str, Any]) -> str:
    counts = [result.get(key) for key in ("malicious_count", "suspicious_count", "harmless_count", "undetected_count")]
    if result.get("malicious_count") is not None:
        total = sum(value for value in counts if isinstance(value, int))
        return (f"{result['malicious_count']} malicious and {result.get('suspicious_count') or 0} "
                f"suspicious detections out of {total} engine results")
    details = result.get("details") or {}
    parts = []
    if result.get("score") is not None:
        parts.append(f"{result.get('score_label') or 'Score'}: {result['score']}")
    if details.get("total_reports") is not None:
        parts.append(f"{details['total_reports']} reports")
    for key in ("threat", "signature", "url_status"):
        if details.get(key):
            parts.append(f"{key.replace('_', ' ')}: {details[key]}")
    if result.get("tags"):
        parts.append("tags: " + ", ".join(result["tags"][:6]))
    return "; ".join(parts) or "Listed by the provider"


def build_findings(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items = []
    for result in results:
        verdict = result.get("verdict", "unknown")
        if result.get("status") != "completed" or verdict not in SEVERITY_FOR_VERDICT:
            continue
        name = result.get("display_name") or result["provider"]
        detail = (result.get("details") or {}).get("note") or (
            f"Provider report: {result['reference_url']}" if result.get("reference_url") else None)
        items.append(finding(
            f"threat_intel_{result['provider']}",
            f"{name} reports {verdict}",
            SEVERITY_FOR_VERDICT[verdict],
            category="threat_intelligence",
            source="threat_intel",
            evidence=_evidence(result),
            detail=detail,
        ))
    return items


def correlate(results: list[dict[str, Any]], indicator_type: str | None = None) -> dict[str, Any]:
    answered = [r for r in results if r.get("status") in ANSWERED]
    completed = [r for r in answered if r.get("status") == "completed"]
    not_found = [r for r in answered if r.get("status") == "not_found"]

    verdict_counts = {"malicious": 0, "suspicious": 0, "harmless": 0, "unknown": 0}
    for result in completed:
        verdict_counts[result.get("verdict", "unknown")] = verdict_counts.get(result.get("verdict", "unknown"), 0) + 1
    verdict_counts["not_found"] = len(not_found)

    verdict = max((r.get("verdict", "unknown") for r in completed), key=lambda v: VERDICT_RANK.get(v, 0),
                  default="unknown")
    flagged = [r for r in completed if r.get("verdict") in ("malicious", "suspicious")]
    cleared = [r for r in completed if r.get("verdict") == "harmless"]
    conflict = bool(flagged and cleared)

    total = len(answered)
    noun = "provider" if total == 1 else "providers"
    if not answered:
        agreement = "No provider returned data"
    elif verdict == "unknown":
        agreement = f"0 of {total} {noun} returned a conclusive verdict"
    else:
        agreement = f"{verdict_counts[verdict]} of {total} {noun} report {verdict}"

    label = TYPE_LABELS.get(indicator_type or "", "indicator")
    if not answered:
        summary = "No provider returned data for this indicator."
    elif verdict == "unknown":
        summary = f"No provider returned a conclusive verdict for this {label}."
    else:
        agreeing = [r for r in completed if r.get("verdict") == verdict]
        summary = f"{_names(agreeing)} {'reports' if len(agreeing) == 1 else 'report'} this {label} as {verdict} ({agreement})."
        if verdict == "malicious" and verdict_counts["suspicious"]:
            others = [r for r in completed if r.get("verdict") == "suspicious"]
            summary += f" {_names(others)} {'rates' if len(others) == 1 else 'rate'} it suspicious."
    if conflict:
        summary += f" Providers disagree: {_names(cleared)} {'reports' if len(cleared) == 1 else 'report'} it harmless."
    if not_found:
        summary += f" Not found in {_names(not_found)}."

    countries = sorted({r["country_code"] for r in completed if r.get("country_code")})
    return {
        "verdict": verdict,
        "risk_level": RISK_FOR_VERDICT.get(verdict, "unknown"),
        "agreement": agreement,
        "conflict": conflict,
        "verdict_counts": verdict_counts,
        "providers_answered": total,
        "countries": countries,
        "summary": summary,
        "findings": build_findings(completed),
    }
