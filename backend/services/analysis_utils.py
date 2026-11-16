"""Shared validation and output normalization for every analysis engine."""
from typing import Any

VALID_RISKS = {"high", "medium", "low", "unknown"}


def validate_ai_result(raw: dict[str, Any], verdict_key: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("AI result must be a JSON object")
    if not isinstance(raw.get(verdict_key), bool):
        raise ValueError(f"AI result is missing boolean field '{verdict_key}'")
    risk = str(raw.get("risk_level", "")).lower()
    if risk not in VALID_RISKS - {"unknown"}:
        raise ValueError("AI result contains an invalid risk_level")
    indicators = raw.get("indicators", [])
    if not isinstance(indicators, list) or any(not isinstance(item, str) for item in indicators):
        raise ValueError("AI result indicators must be a list of strings")
    explanation = raw.get("explanation")
    if not isinstance(explanation, str) or not explanation.strip():
        raise ValueError("AI result is missing an explanation")
    return {
        verdict_key: raw[verdict_key],
        "risk_level": risk,
        "indicators": list(dict.fromkeys(item.strip() for item in indicators if item.strip()))[:12],
        "explanation": explanation.strip()[:1200],
    }


def finalize_result(
    result: dict[str, Any], *, method: str, model: str | None = None,
    status: str = "completed", confidence: str = "medium", confidence_basis: str = "qualitative"
) -> dict[str, Any]:
    result["analysis_status"] = status
    result["analysis_method"] = method
    result["model"] = model
    result["confidence"] = confidence if confidence in {"low", "medium", "high"} else "low"
    result["confidence_basis"] = confidence_basis
    result["confidence_note"] = "Qualitative assessment, not a statistically calibrated probability."
    result["disclaimer"] = "A low-risk result means no strong indicators were detected; it does not prove the input is safe."
    return result


def risk_from_indicators(count: int, *, high_threshold: int = 3, medium_threshold: int = 1) -> str:
    if count >= high_threshold:
        return "high"
    if count >= medium_threshold:
        return "medium"
    return "low"
