"""Detector adapters used by the benchmark runner.

Each adapter maps one sample to a Prediction. ``positive`` may be None when the detector
abstains (e.g. deepfake analysis is UNCLASSIFIED); abstentions are reported separately and
excluded from the confusion matrix, with coverage shown alongside the metrics.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable


@dataclass
class Prediction:
    positive: bool | None
    risk_level: str
    status: str  # completed | degraded | error


def _from_result(result: dict, verdict_key: str) -> Prediction:
    risk = result.get("risk_level", "unknown")
    positive = None if risk == "unknown" else bool(result.get(verdict_key))
    return Prediction(positive, risk, result.get("analysis_status", "completed"))


async def url_detector(value: str, mode: str, base: Path) -> Prediction:
    from backend.services.url_service import analyze_url
    return _from_result(await analyze_url(value, use_ai=(mode == "ai")), "is_phishing")


async def text_detector(value: str, mode: str, base: Path) -> Prediction:
    from backend.services.text_service import analyze_text
    return _from_result(await analyze_text(value, use_ai=(mode == "ai")), "is_phishing")


async def ransomware_text_detector(value: str, mode: str, base: Path) -> Prediction:
    from backend.services import ransomware_service as svc
    if mode == "ai":
        return _from_result(await svc.analyze_ransomware(value), "is_ransomware")
    return _from_result(svc.fallback_ransomware_detection(value), "is_ransomware")


async def ransomware_file_detector(value: str, mode: str, base: Path) -> Prediction:
    from backend.services.ransomware_service import analyze_file_static
    path = (base / value).resolve()
    return _from_result(analyze_file_static(path.read_bytes(), path.name), "is_ransomware")


async def deepfake_detector(value: str, mode: str, base: Path) -> Prediction:
    from backend.services.deepfake_service import analyze_image_bytes
    from backend.services import media_forensics as mf
    path = (base / value).resolve()
    data = path.read_bytes()
    if mode == "heuristic":  # provenance-only detector, no model
        findings, _ = mf.provenance_findings(data, mf.load_image(data))
        declared = any(f["severity"] == "high" for f in findings)
        return Prediction(True if declared else None, "high" if declared else "unknown", "completed")
    return _from_result(await analyze_image_bytes(data, path.name), "is_deepfake")


DETECTORS: dict[str, Callable[[str, str, Path], Awaitable[Prediction]]] = {
    "url": url_detector,
    "text": text_detector,
    "ransomware": ransomware_text_detector,
    "ransomware_file": ransomware_file_detector,
    "deepfake": deepfake_detector,
}
