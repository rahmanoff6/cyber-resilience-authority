"""Shared result contract, validation and normalization for every analysis engine.

Every analyzer returns a JSON object built from the helpers in this module so the
API, the database and the frontend can rely on one structure:

    findings:  structured evidence items (what was detected, by which method, with
                the exact supporting evidence and whether it was verified against
                the submitted input)
    checks:    the detection breakdown (which checks ran and whether they passed,
                flagged something, or were not performed)
    ai:        whether a language/vision model was used and what happened
    limitations: method-specific caveats shown to the user

Legacy fields (``indicators`` as strings, ``evidence`` as {indicator, evidence}) are
derived from ``findings`` so older history records and clients keep working.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any, Iterable

SCHEMA_VERSION = "4.0"
VALID_RISKS = {"high", "medium", "low", "unknown"}
SEVERITIES = ("info", "low", "medium", "high")
SEVERITY_WEIGHT = {"info": 0, "low": 1, "medium": 2, "high": 4}
SEVERITY_RANK = {"unknown": -1, "info": 0, "low": 1, "medium": 2, "high": 3}
CHECK_STATUSES = {"pass", "flag", "info", "not_performed", "error"}
# "ml": a score from a trained statistical model (PhishGuard, DeepEye, MemGuard, TextShield).
FINDING_SOURCES = {"heuristic", "ai", "provenance", "static", "threat_intel", "yara", "ml"}


# ── Structured building blocks ─────────────────────────────────────────────────
def finding(
    finding_id: str,
    title: str,
    severity: str,
    *,
    category: str,
    source: str = "heuristic",
    evidence: str | None = None,
    detail: str | None = None,
    verified: bool = True,
    span: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Create one evidence item.

    ``verified`` is False only when the evidence could not be confirmed against the
    submitted input (for example an AI claim whose quoted text is absent).
    ``span`` is an optional (start, end) character offset into the submitted text.
    """
    if severity not in SEVERITIES:
        raise ValueError(f"invalid severity {severity!r}")
    if source not in FINDING_SOURCES:
        raise ValueError(f"invalid finding source {source!r}")
    item: dict[str, Any] = {
        "id": finding_id,
        "title": title,
        "severity": severity,
        "category": category,
        "source": source,
        "evidence": (evidence or "")[:300] or None,
        "detail": detail,
        "verified": bool(verified),
    }
    if span is not None:
        item["span"] = [int(span[0]), int(span[1])]
    return item


def check(check_id: str, name: str, status: str, detail: str = "") -> dict[str, Any]:
    """One row of the detection breakdown shown in reports."""
    if status not in CHECK_STATUSES:
        raise ValueError(f"invalid check status {status!r}")
    return {"id": check_id, "name": name, "status": status, "detail": detail}


def ai_meta(*, used: bool, status: str, model: str | None = None, error: str | None = None,
            attempts: int = 0) -> dict[str, Any]:
    """Describe what happened with the AI model for this analysis.

    status: completed | unavailable | invalid_response | not_used | partial
    """
    return {"used": used, "status": status, "model": model, "error": error, "attempts": attempts}


def score_findings(findings: Iterable[dict[str, Any]]) -> int:
    """Sum severity weights of verified findings. Items marked ``scored: False`` (for example an
    AI observation that merely corroborates an existing heuristic finding) are not double-counted."""
    return sum(SEVERITY_WEIGHT.get(item.get("severity", "info"), 0)
               for item in findings if item.get("verified", True) and item.get("scored", True))


def risk_from_findings(findings: list[dict[str, Any]], *, high_score: int = 6, medium_score: int = 2) -> str:
    """Deterministic, documented scoring: high=4, medium=2, low=1, info=0 points.

    Unverified findings (e.g. unsupported AI claims) never contribute to the score.
    """
    score = score_findings(findings)
    if score >= high_score:
        return "high"
    if score >= medium_score:
        return "medium"
    return "low"


def max_risk(*levels: str) -> str:
    return max(levels, key=lambda value: SEVERITY_RANK.get(value, -1))


def indicators_from_findings(findings: list[dict[str, Any]]) -> list[str]:
    """Legacy string list: unique titles of non-informational, verified findings."""
    titles = [item["title"] for item in findings
              if item.get("severity") != "info" and item.get("verified", True)]
    return list(dict.fromkeys(titles))[:20]


def evidence_from_findings(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [{"indicator": item["title"], "evidence": item["evidence"]}
            for item in findings if item.get("evidence") and item.get("verified", True)][:25]


# ── Evidence grounding ─────────────────────────────────────────────────────────
_WS = re.compile(r"\s+")
_QUOTE_MARKS = str.maketrans({"’": "'", "‘": "'", "“": '"', "”": '"'})


def _normalize_char(ch: str) -> str:
    return unicodedata.normalize("NFKC", ch).translate(_QUOTE_MARKS)


def _normalize_for_match(value: str) -> str:
    value = "".join(_normalize_char(ch) for ch in value).casefold()
    return _WS.sub(" ", value).strip()


def _normalized_with_offsets(text: str) -> tuple[str, list[int]]:
    """Character-wise NFKC normalization plus a map from normalized offsets to original offsets.

    NFKC can change the length of the text ("…" becomes "..."), so offsets found in the
    normalized string must be mapped back before they are used as spans of the submitted input.
    """
    chars, offsets = [], []
    for index, ch in enumerate(text):
        for normalized in _normalize_char(ch):
            chars.append(normalized)
            offsets.append(index)
    offsets.append(len(text))
    return "".join(chars), offsets


def locate_evidence(quote: str | None, source_text: str) -> tuple[int, int] | None:
    """Return the span of ``quote`` inside ``source_text`` (case/whitespace-insensitive).

    Used to verify that evidence quoted by an AI model actually exists in the input.
    Quotes shorter than 3 characters are rejected as too weak to ground anything.
    The returned span always indexes the original ``source_text``.
    """
    if not quote or not isinstance(quote, str):
        return None
    cleaned = quote.strip().strip('"\'“”‘’').strip()
    if len(cleaned) < 3:
        return None
    direct = re.search(re.escape(cleaned), source_text, re.IGNORECASE)
    if direct:
        return direct.start(), direct.end()
    # Whitespace/Unicode-insensitive search: build a regex that tolerates any whitespace run.
    tokens = [re.escape(tok) for tok in _normalize_for_match(cleaned).split(" ") if tok]
    if not tokens:
        return None
    normalized, offsets = _normalized_with_offsets(source_text)
    match = re.compile(r"\s+".join(tokens), re.IGNORECASE).search(normalized)
    if not match:
        return None
    return offsets[match.start()], offsets[match.end() - 1] + 1


def merge_ai_indicators(
    existing: list[dict[str, Any]], ai_indicators: list[dict[str, Any]], source_text: str, *,
    id_prefix: str, category: str = "ai_observation",
) -> tuple[list[dict[str, Any]], int]:
    """Turn validated AI indicators into findings, grounded against ``source_text``.

    * Evidence not found in the input → ``verified=False`` (shown, never scored).
    * Evidence overlapping an existing finding → kept as corroboration, ``scored=False``.
    Returns (new_findings, number_of_grounded_indicators).
    """
    spans = [tuple(f["span"]) for f in existing if f.get("span")]
    evidence_strings = [str(f.get("evidence") or "").lower() for f in existing if f.get("evidence")]
    out, grounded = [], 0
    for item in ai_indicators:
        span = locate_evidence(item.get("evidence"), source_text)
        new = finding(f"{id_prefix}.ai", item["name"], item["severity"], category=category, source="ai",
                      evidence=item.get("evidence") or None, verified=bool(span), span=span)
        if not span:
            new["detail"] = "Quoted evidence was not found in the submitted input; excluded from scoring."
        else:
            grounded += 1
            ev = str(item.get("evidence") or "").lower()
            overlaps = any(a < span[1] and span[0] < b for a, b in spans) or \
                any(ev and (ev in other or other in ev) for other in evidence_strings)
            if overlaps:
                new["scored"] = False
                new["detail"] = "Corroborates a deterministic finding (not double-counted)."
        out.append(new)
    return out, grounded


# ── AI output validation ───────────────────────────────────────────────────────
def _validate_common(raw: dict[str, Any], verdict_key: str) -> tuple[bool, str, str]:
    if not isinstance(raw, dict):
        raise ValueError("AI result must be a JSON object")
    if not isinstance(raw.get(verdict_key), bool):
        raise ValueError(f"AI result is missing boolean field '{verdict_key}'")
    risk = str(raw.get("risk_level", "")).lower()
    if risk not in VALID_RISKS - {"unknown"}:
        raise ValueError("AI result contains an invalid risk_level")
    explanation = raw.get("explanation")
    if not isinstance(explanation, str) or not explanation.strip():
        raise ValueError("AI result is missing an explanation")
    return raw[verdict_key], risk, explanation.strip()[:1200]


def validate_ai_result(raw: dict[str, Any], verdict_key: str) -> dict[str, Any]:
    """Validate the legacy AI schema (indicators as a list of strings)."""
    verdict, risk, explanation = _validate_common(raw, verdict_key)
    indicators = raw.get("indicators", [])
    if not isinstance(indicators, list) or any(not isinstance(item, str) for item in indicators):
        raise ValueError("AI result indicators must be a list of strings")
    return {
        verdict_key: verdict,
        "risk_level": risk,
        "indicators": list(dict.fromkeys(item.strip() for item in indicators if item.strip()))[:12],
        "explanation": explanation,
    }


def validate_ai_indicator_objects(raw: dict[str, Any], verdict_key: str) -> dict[str, Any]:
    """Validate the structured AI schema: indicators are {name, severity, evidence} objects.

    Plain strings are tolerated (converted to evidence-less indicators) because smaller
    models occasionally ignore the requested structure.
    """
    verdict, risk, explanation = _validate_common(raw, verdict_key)
    items = raw.get("indicators", [])
    if not isinstance(items, list):
        raise ValueError("AI result indicators must be a list")
    normalized = []
    for item in items[:15]:
        if isinstance(item, str):
            item = {"name": item, "severity": "medium", "evidence": ""}
        if not isinstance(item, dict):
            raise ValueError("AI indicator entries must be objects or strings")
        name = str(item.get("name") or "").strip()[:160]
        if not name:
            continue
        severity = str(item.get("severity") or "medium").lower()
        if severity not in {"low", "medium", "high"}:
            severity = "medium"
        evidence = item.get("evidence")
        normalized.append({"name": name, "severity": severity,
                           "evidence": evidence.strip()[:300] if isinstance(evidence, str) else ""})
    return {verdict_key: verdict, "risk_level": risk, "indicators": normalized, "explanation": explanation}


# ── Final assembly ─────────────────────────────────────────────────────────────
GENERIC_DISCLAIMER = "A low-risk result means no strong indicators were detected; it does not prove the input is safe."
CONFIDENCE_NOTE = "Qualitative assessment, not a statistically calibrated probability."


def finalize_result(
    result: dict[str, Any], *, method: str, model: str | None = None,
    status: str = "completed", confidence: str = "medium", confidence_basis: str = "qualitative",
    ai: dict[str, Any] | None = None, limitations: list[str] | None = None,
) -> dict[str, Any]:
    """Attach the standard metadata. Derives legacy fields from ``findings`` when present."""
    findings = result.get("findings")
    if isinstance(findings, list):
        # Always re-derive so legacy fields stay consistent after AI findings are merged.
        result["indicators"] = indicators_from_findings(findings)
        result["evidence"] = evidence_from_findings(findings)
    result["schema_version"] = SCHEMA_VERSION
    result["analysis_status"] = status
    result["analysis_method"] = method
    result["model"] = model
    result["confidence"] = confidence if confidence in {"low", "medium", "high"} else "low"
    result["confidence_basis"] = confidence_basis
    result["confidence_note"] = CONFIDENCE_NOTE
    result["disclaimer"] = GENERIC_DISCLAIMER
    if ai is not None:
        result["ai"] = ai
    result["limitations"] = list(dict.fromkeys((result.get("limitations") or []) + (limitations or [])))
    return result


def risk_from_indicators(count: int, *, high_threshold: int = 3, medium_threshold: int = 1) -> str:
    """Kept for backward compatibility with older callers."""
    if count >= high_threshold:
        return "high"
    if count >= medium_threshold:
        return "medium"
    return "low"
