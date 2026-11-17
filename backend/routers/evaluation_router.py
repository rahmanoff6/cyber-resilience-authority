"""Read-only access to benchmark reports produced by `python -m backend.evaluation`.

Reports are never generated from scan history: history has no ground-truth labels.
"""
import json
import re

from fastapi import APIRouter, HTTPException

from backend.config import settings

router = APIRouter()
DETECTORS = ("url", "text", "deepfake", "ransomware", "ransomware_file")
_NAME = re.compile(r"^(?P<detector>[a-z_]+)\.(?P<mode>heuristic|ai)\.json$")
SUMMARY_KEYS = ("detector", "mode", "model", "created_at", "valid", "invalid_reason", "confusion_matrix",
                "metrics", "coverage", "operating_points")


def _load_reports() -> dict[str, list[dict]]:
    reports: dict[str, list[dict]] = {name: [] for name in DETECTORS}
    directory = settings.evaluation_results_dir
    if not directory.is_dir():
        return reports
    for path in sorted(directory.glob("*.json")):
        match = _NAME.match(path.name)
        if not match or match["detector"] not in reports:
            continue
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        cm = report.get("confusion_matrix") or {}
        if not all(isinstance(cm.get(k), int) and cm[k] >= 0 for k in ("tp", "fp", "fn", "tn")):
            continue  # never surface malformed matrices
        reports[match["detector"]].append(report)
    return reports


@router.get("/")
async def list_evaluations():
    out = {}
    for detector, reports in _load_reports().items():
        out[detector] = [{**{k: r.get(k) for k in SUMMARY_KEYS},
                          "dataset": {k: (r.get("dataset") or {}).get(k) for k in
                                      ("name", "source", "license", "file", "sha256", "split", "samples_evaluated",
                                       "positives", "negatives", "independent_of_development", "collected")}}
                         for r in reports]
    return {"detectors": out,
            "note": "Metrics come only from labelled benchmark runs. Detectors without a report are NOT YET MEASURED."}


@router.get("/{detector}")
async def get_evaluation(detector: str):
    if detector not in DETECTORS:
        raise HTTPException(status_code=404, detail="Unknown detector")
    return {"detector": detector, "reports": _load_reports()[detector]}
