"""Benchmark runner: dataset → detector → confusion matrix → reproducible JSON report.

Usage (from the project root):
    python -m backend.evaluation --detector url --dataset evaluation/datasets/urls.csv --split test
    python -m backend.evaluation --detector text --dataset mails.csv --mode ai --split test

Reports are written to evaluation/results/<detector>.<mode>.json (latest) and archived
under evaluation/results/archive/. The API serves them read-only to the UI.
"""
from __future__ import annotations

import asyncio
import importlib.metadata
import json
import platform
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from backend.config import PROJECT_ROOT, settings
from backend.evaluation.datasets import DEFAULT_SALT, Dataset, load_dataset
from backend.evaluation.detectors import DETECTORS, Prediction
from backend.evaluation.metrics import compute_metrics, confusion_matrix

REPORT_SCHEMA = "cybershield.evaluation/1"
MAX_ERROR_EXAMPLES = 25


def _versions() -> dict:
    versions = {"python": platform.python_version(), "platform": platform.platform(terse=True)}
    for package in ("publicsuffixlist", "pefile", "yara-python", "pillow", "opencv-python-headless", "fastapi"):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None
    try:
        versions["git_commit"] = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=PROJECT_ROOT,
                                                capture_output=True, text=True, timeout=5).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        versions["git_commit"] = None
    return versions


def _detector_config(detector: str) -> dict:
    config: dict = {}
    if detector == "url":
        from backend.services import url_service
        config = {"high_risk_score": url_service.HIGH_RISK_SCORE, "medium_risk_score": url_service.MEDIUM_RISK_SCORE,
                  "decisive_findings": sorted(url_service.DECISIVE_FINDINGS)}
    elif detector == "text":
        from backend.services import text_service
        config = {"high_risk_score": text_service.HIGH_RISK_SCORE, "medium_risk_score": text_service.MEDIUM_RISK_SCORE,
                  "rules": [rule.rule_id for rule in text_service.RULES]}
    config["decision_rule"] = "positive when the analyzer's boolean verdict is true; risk 'unknown' = abstain"
    return config


async def _predict_all(dataset: Dataset, detector: str, mode: str, split: str, limit: int | None,
                       concurrency: int) -> list[tuple]:
    adapter = DETECTORS[detector]
    base = dataset.path.parent
    selected = [s for s in dataset.samples if split == "all" or s.split == split][: limit or None]
    semaphore = asyncio.Semaphore(concurrency)

    async def one(sample):
        async with semaphore:
            try:
                return sample, await adapter(sample.value, mode, base), None
            except Exception as exc:  # noqa: BLE001 - per-sample errors are counted, not fatal
                return sample, None, type(exc).__name__
    return await asyncio.gather(*(one(s) for s in selected))


def _operating_point(rows: list[tuple], minimum: str) -> dict:
    order = {"low": 0, "medium": 1, "high": 2}
    decided = [(s, p) for s, p, e in rows if p is not None and p.risk_level in order]
    cm = confusion_matrix([s.label for s, _ in decided], [order[p.risk_level] >= order[minimum] for _, p in decided])
    return {"rule": f"positive when risk_level >= {minimum}", "confusion_matrix": cm, "metrics": compute_metrics(cm)}


def build_report(dataset: Dataset, detector: str, mode: str, split: str, rows: list[tuple],
                 runtime: float, args: dict) -> dict:
    errors = [(s, e) for s, p, e in rows if e]
    predictions: list[tuple] = [(s, p) for s, p, e in rows if p is not None]
    decided = [(s, p) for s, p in predictions if p.positive is not None]
    degraded = sum(1 for _, p in predictions if p.status == "degraded")
    truth = [s.label for s, _ in decided]
    cm = confusion_matrix(truth, [bool(p.positive) for _, p in decided])
    mistakes = [{"id": s.sample_id, "outcome": "false_positive" if p.positive else "false_negative",
                 "input": s.value[:300], "risk_level": p.risk_level}
                for s, p in decided if bool(p.positive) != s.label][:MAX_ERROR_EXAMPLES]
    valid, invalid_reason = True, None
    if mode == "ai" and degraded:
        valid, invalid_reason = False, f"AI unavailable for {degraded} sample(s); metrics describe the fallback."
    if not decided:
        valid, invalid_reason = False, "No decided predictions."
    evaluated = len(rows)
    return {
        "schema": REPORT_SCHEMA,
        "detector": detector, "mode": mode,
        "model": settings.ollama_model if mode == "ai" else None,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "valid": valid, "invalid_reason": invalid_reason,
        "dataset": {
            **dataset.metadata, "file": dataset.path.name, "sha256": dataset.sha256,
            "rows_total": dataset.rows_total, "rows_skipped": dataset.rows_skipped,
            "split": split, "split_salt": args.get("salt", DEFAULT_SALT), "test_fraction": args.get("test_fraction"),
            "samples_evaluated": evaluated, "positives": sum(1 for s, *_ in rows if s.label),
            "negatives": sum(1 for s, *_ in rows if not s.label),
        },
        "confusion_matrix": cm,
        "metrics": compute_metrics(cm),
        "coverage": {"decided": len(decided), "abstained": len(predictions) - len(decided), "errors": len(errors),
                     "degraded": degraded, "rate": round(len(decided) / evaluated, 4) if evaluated else None},
        "operating_points": [_operating_point(rows, "medium"), _operating_point(rows, "high")],
        "misclassified_examples": mistakes,
        "error_types": sorted({e for _, e in errors}),
        "configuration": _detector_config(detector),
        "environment": {"app_version": args.get("app_version"), **_versions()},
        "runtime_seconds": round(runtime, 2),
        "command": args.get("command"),
    }


def save_report(report: dict, results_dir: Path | None = None) -> Path:
    results_dir = Path(results_dir or settings.evaluation_results_dir)
    (results_dir / "archive").mkdir(parents=True, exist_ok=True)
    name = f"{report['detector']}.{report['mode']}"
    stamp = report["created_at"].replace(":", "").replace("-", "")
    payload = json.dumps(report, indent=2, ensure_ascii=False)
    (results_dir / "archive" / f"{name}.{stamp}.json").write_text(payload, encoding="utf-8")
    latest = results_dir / f"{name}.json"
    latest.write_text(payload, encoding="utf-8")
    return latest


def run_benchmark(detector: str, dataset_path: str | Path, *, mode: str = "heuristic", split: str = "test",
                  test_fraction: float = 0.3, salt: str = DEFAULT_SALT, input_column: str = "input",
                  label_column: str = "label", positive_values: set[str] | None = None,
                  negative_values: set[str] | None = None, limit: int | None = None, concurrency: int = 4,
                  command: str | None = None, app_version: str | None = None) -> dict:
    if detector not in DETECTORS:
        raise ValueError(f"Unknown detector '{detector}'. Choose from: {', '.join(DETECTORS)}")
    if mode not in {"heuristic", "ai"}:
        raise ValueError("mode must be 'heuristic' or 'ai'")
    if split not in {"test", "dev", "all"}:
        raise ValueError("split must be 'test', 'dev' or 'all'")
    dataset = load_dataset(dataset_path, input_column=input_column, label_column=label_column,
                           positive_values=positive_values, negative_values=negative_values,
                           test_fraction=test_fraction, salt=salt)
    started = time.perf_counter()
    rows = asyncio.run(_predict_all(dataset, detector, mode, split, limit, 1 if mode == "ai" else concurrency))
    return build_report(dataset, detector, mode, split, rows, time.perf_counter() - started,
                        {"salt": salt, "test_fraction": test_fraction, "command": command, "app_version": app_version})
