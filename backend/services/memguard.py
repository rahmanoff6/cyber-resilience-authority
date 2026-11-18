"""MemGuard: malware detection from memory-dump features (ported from the CYBER SHIELD hackathon project).

Input is a CSV with the 55 VolMemLyzer feature columns that the CIC-MalMem-2022 dataset uses
(pslist.*, dlllist.*, handles.*, ldrmodules.*, malfind.*, psxview.*, modules.*, svcscan.*,
callbacks.*), one row per memory dump. VolMemLyzer extracts them from a Volatility analysis
of a real dump; CyberShield does not capture or parse memory itself.

Two XGBoost models run on every row (pure-Python runtime, no xgboost package):
  binary      malware vs benign
  multi-class Benign / Ransomware / Spyware / Trojan
A row is reported as malware when the binary score is at least 0.5; the family is the
multi-class model's most likely malware class. Scores are model outputs, not confidences.
"""
from __future__ import annotations

import csv
import io
import json
import math
from pathlib import Path
from typing import Any

from backend.ml import CARDS_DIR, MODELS_DIR
from backend.ml.xgb_runtime import load_cached
from backend.services.analysis_utils import ai_meta, check, finalize_result, finding

BINARY_PATH = MODELS_DIR / "memguard_binary.json"
MULTI_PATH = MODELS_DIR / "memguard_multiclass.json"
CARD_PATH = CARDS_DIR / "memguard.json"
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "ml" / "samples"
# LabelEncoder order of the training notebook (alphabetical), confirmed from label_encoder.pkl.
CLASSES = ("Benign", "Ransomware", "Spyware", "Trojan")
MAX_ROWS = 1000
MALWARE_THRESHOLD = 0.5
HIGH_THRESHOLD = 0.9
METHOD = "memguard-xgboost"

LIMITATIONS = [
    "Trained on CIC-MalMem-2022 (Windows 10 lab VMs). That dataset is almost perfectly separable, so the reported "
    "99.98% accuracy is not expected on other machines; treat results as triage.",
    "The input must be VolMemLyzer features extracted from a real memory dump; CyberShield does not capture memory.",
    "Ransomware / Spyware / Trojan are the dataset's categories, not specific malware families.",
    "The model scores are not calibrated probabilities and the model was not re-evaluated by CyberShield.",
]
SAMPLES = {
    "sample_benign.csv": "Benign",
    "sample_ransomware.csv": "Ransomware",
    "sample_spyware.csv": "Spyware",
    "sample_trojan.csv": "Trojan",
}


def models():
    return load_cached(str(BINARY_PATH)), load_cached(str(MULTI_PATH))


def feature_names() -> list[str]:
    return list(models()[0].feature_names)


def model_card() -> dict:
    try:
        return json.loads(CARD_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def parse_csv(data: bytes) -> tuple[list[dict[str, float]], list[str]]:
    """Return (rows, problems). Raises ValueError for unusable input."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("The CSV file must be UTF-8 text") from exc
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("The CSV file has no header row")
    names = feature_names()
    header = [h.strip() for h in reader.fieldnames]
    missing = [name for name in names if name not in header]
    if missing:
        raise ValueError(f"Missing {len(missing)} VolMemLyzer column(s), e.g. {', '.join(missing[:4])}")
    rows, problems = [], []
    for index, raw in enumerate(reader, 1):
        if index > MAX_ROWS:
            problems.append(f"Only the first {MAX_ROWS} rows were analysed")
            break
        row = {}
        for name in names:
            value = (raw.get(name) or "").strip()
            try:
                number = float(value) if value else math.nan
            except ValueError:
                number = math.nan
                problems.append(f"Row {index}: '{name}' is not a number")
            row[name] = None if number != number or math.isinf(number) else number
        rows.append(row)
    if not rows:
        raise ValueError("The CSV file contains no data rows")
    return rows, problems[:10]


def classify(rows: list[dict[str, float]]) -> list[dict[str, Any]]:
    binary, multi = models()
    out = []
    for index, row in enumerate(rows, 1):
        p_malware = binary.predict_proba(row)[1]
        probs = multi.predict_proba(row)
        family_probs = dict(zip(CLASSES, probs))
        malware_family = max(CLASSES[1:], key=lambda name: family_probs[name])
        is_malware = p_malware >= MALWARE_THRESHOLD
        out.append({
            "row": index, "is_malware": is_malware, "malware_score": round(p_malware, 4),
            "label": malware_family if is_malware else "Benign",
            "multiclass_top": max(CLASSES, key=lambda name: family_probs[name]),
            "class_scores": {name: round(value, 4) for name, value in family_probs.items()},
            "models_agree": (max(CLASSES, key=lambda name: family_probs[name]) != "Benign") == is_malware,
        })
    return out


def explain(row: dict[str, float], limit: int = 8) -> list[dict[str, Any]]:
    bias, contributions = models()[0].contributions(row)
    ranked = sorted(contributions.items(), key=lambda item: -abs(item[1]))[:limit]
    return [{"feature": name, "value": row.get(name), "contribution": round(value, 4),
             "direction": "malware" if value > 0 else "benign"} for name, value in ranked if abs(value) > 1e-6]


def analyze_csv(data: bytes, filename: str) -> dict[str, Any]:
    rows, problems = parse_csv(data)
    predictions = classify(rows)
    malicious = [p for p in predictions if p["is_malware"]]
    counts = {name: sum(1 for p in malicious if p["label"] == name) for name in CLASSES[1:]}
    strongest = max(predictions, key=lambda p: p["malware_score"])
    findings, checks = [], []
    for family, count in counts.items():
        if not count:
            continue
        rows_of = [p for p in malicious if p["label"] == family]
        top = max(p["malware_score"] for p in rows_of)
        agree = all(p["models_agree"] for p in rows_of)
        family_score = max(p["class_scores"][family] for p in rows_of)
        severity = "high" if top >= HIGH_THRESHOLD and agree else "medium"
        findings.append(finding(
            f"memory.{family.lower()}", f"{count} of {len(rows)} dump(s) classified as {family} (MemGuard)", severity,
            category="memory_forensics", source="ml",
            evidence=(f"malware score {top:.3f}; {family} score {family_score:.2f}; "
                      f"rows {', '.join(str(p['row']) for p in rows_of[:8])}"),
            detail="XGBoost models trained on CIC-MalMem-2022 VolMemLyzer features. "
                   + ("Binary and multi-class models agree on malware." if agree else
                      "The binary and multi-class models disagree for some rows; treat as uncertain. ")
                   + (" The family category is uncertain (score below 0.6); the malware/benign decision is the "
                      "stronger signal." if family_score < 0.6 else "")))
    disagreements = [p["row"] for p in predictions if not p["models_agree"]]
    checks.append(check("memguard_binary", "Malware vs benign (binary model)", "flag" if malicious else "pass",
                        f"{len(malicious)} of {len(rows)} row(s) at or above {MALWARE_THRESHOLD}; "
                        f"highest score {strongest['malware_score']:.3f} (row {strongest['row']})."))
    checks.append(check("memguard_family", "Family category (multi-class model)", "flag" if malicious else "pass",
                        ", ".join(f"{k}: {v}" for k, v in counts.items() if v) or "No malware rows"))
    checks.append(check("memguard_agreement", "Model agreement", "info" if disagreements else "pass",
                        f"Models disagree on row(s) {', '.join(map(str, disagreements[:10]))}" if disagreements
                        else "Both models agree on every row"))
    if problems:
        checks.append(check("input_quality", "Input quality", "info", "; ".join(problems)))
    checks.append(check("memory_capture", "Memory capture and Volatility analysis", "not_performed",
                        "Upload VolMemLyzer output; CyberShield does not acquire or parse memory dumps."))
    if any(f["severity"] == "high" for f in findings):
        risk = "high"
    elif findings:
        risk = "medium"
    else:
        risk = "low"
    card = model_card()
    explanation = (f"{len(malicious)} of {len(rows)} memory dump(s) were classified as malware "
                   f"({', '.join(f'{k} {v}' for k, v in counts.items() if v)}). " if malicious else
                   f"None of the {len(rows)} memory dump(s) reached the malware threshold. ")
    explanation += ("Scores come from XGBoost models trained on the CIC-MalMem-2022 dataset; they are triage "
                    "signals, not proof, and do not transfer reliably to other environments.")
    result = {
        "is_malware": bool(malicious), "risk_level": risk, "rows_analyzed": len(rows),
        "malware_rows": len(malicious), "family_counts": counts, "predictions": predictions[:200],
        "strongest_row": strongest["row"], "explanation_features": explain(rows[strongest["row"] - 1]),
        "findings": findings, "checks": checks, "explanation": explanation, "filename": filename,
        "reported_metrics": card.get("reported_metrics"), "card_source": card.get("source"),
        "analysis_scope": "memory_dump_features_only",
    }
    return finalize_result(result, method=METHOD, status="completed", confidence="low",
                           confidence_basis="model scores on dataset-specific features; not re-evaluated",
                           ai=ai_meta(used=False, status="not_used"), limitations=LIMITATIONS)


def sample_path(name: str) -> Path | None:
    if name not in SAMPLES:
        return None
    path = SAMPLES_DIR / name
    return path if path.is_file() else None
