"""Confusion-matrix metrics with confidence intervals.

Positive class = malicious (phishing / ransomware / synthetic media).
Wilson score intervals are reported because point estimates from small benchmarks are
misleading; a 95% interval makes the uncertainty visible.
"""
from __future__ import annotations

import math


def confusion_matrix(truth: list[bool], predicted: list[bool]) -> dict[str, int]:
    if len(truth) != len(predicted):
        raise ValueError("truth and predictions must have the same length")
    tp = sum(1 for t, p in zip(truth, predicted) if t and p)
    fp = sum(1 for t, p in zip(truth, predicted) if not t and p)
    fn = sum(1 for t, p in zip(truth, predicted) if t and not p)
    tn = sum(1 for t, p in zip(truth, predicted) if not t and not p)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def wilson_interval(successes: int, trials: int, z: float = 1.96) -> list[float] | None:
    if trials == 0:
        return None
    p = successes / trials
    denom = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / denom
    half = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / denom
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def compute_metrics(cm: dict[str, int]) -> dict:
    tp, fp, fn, tn = cm["tp"], cm["fp"], cm["fn"], cm["tn"]
    total = tp + fp + fn + tn
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    mcc_den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {
        "support": total, "positives": tp + fn, "negatives": tn + fp,
        "accuracy": _ratio(tp + tn, total), "accuracy_ci95": wilson_interval(tp + tn, total),
        "precision": precision, "precision_ci95": wilson_interval(tp, tp + fp),
        "recall": recall, "recall_ci95": wilson_interval(tp, tp + fn),
        "f1": f1,
        "specificity": _ratio(tn, tn + fp), "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
        "mcc": round((tp * tn - fp * fn) / mcc_den, 4) if mcc_den else None,
    }
