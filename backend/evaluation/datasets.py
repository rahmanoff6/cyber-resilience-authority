"""Labelled dataset loading and deterministic dev/test splitting.

Dataset format: CSV (UTF-8) with a header row. By default the sample is in column
``input`` and the ground truth in ``label``; both are configurable. For media datasets
``input`` is a file path relative to the CSV's directory.

An optional sidecar ``<dataset>.meta.json`` documents provenance and is copied into every
report: {"name", "source", "license", "collected", "description",
"independent_of_development": true|false}. ``independent_of_development`` must only be
true when no detector rule or threshold was tuned while looking at this data.
"""
from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

POSITIVE_LABELS = {"1", "true", "malicious", "phishing", "phish", "bad", "spam", "ransomware", "fake",
                   "synthetic", "deepfake", "positive"}
NEGATIVE_LABELS = {"0", "false", "benign", "legitimate", "legit", "good", "ham", "safe", "real", "genuine",
                   "negative", "clean"}
DEFAULT_SALT = "cybershield-eval-v1"


@dataclass
class Sample:
    sample_id: str
    value: str
    label: bool
    split: str


@dataclass
class Dataset:
    path: Path
    sha256: str
    samples: list[Sample]
    rows_total: int
    rows_skipped: int
    metadata: dict = field(default_factory=dict)


def assign_split(value: str, test_fraction: float, salt: str = DEFAULT_SALT) -> str:
    """Hash-based split: stable across runs and independent of row order."""
    digest = hashlib.sha256((salt + "\x00" + value).encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:4], "big") / 2**32
    return "test" if bucket < test_fraction else "dev"


def parse_label(raw: str, positive_values: set[str] | None = None, negative_values: set[str] | None = None) -> bool | None:
    value = (raw or "").strip().lower()
    if value in (positive_values or POSITIVE_LABELS):
        return True
    if value in (negative_values or NEGATIVE_LABELS):
        return False
    return None


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_dataset(path: str | Path, *, input_column: str = "input", label_column: str = "label",
                 positive_values: set[str] | None = None, negative_values: set[str] | None = None,
                 test_fraction: float = 0.3, salt: str = DEFAULT_SALT) -> Dataset:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset not found: {path}")
    samples, total, skipped, seen = [], 0, 0, set()
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or input_column not in reader.fieldnames or label_column not in reader.fieldnames:
            raise ValueError(f"CSV must contain columns '{input_column}' and '{label_column}'")
        for index, row in enumerate(reader):
            total += 1
            value = (row.get(input_column) or "").strip()
            label = parse_label(row.get(label_column, ""), positive_values, negative_values)
            if not value or label is None or value in seen:  # empty, unlabelled or duplicate rows
                skipped += 1
                continue
            seen.add(value)
            samples.append(Sample(str(row.get("id") or index), value, label, assign_split(value, test_fraction, salt)))
    meta_path = path.with_suffix(".meta.json")
    metadata = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
    metadata.setdefault("name", path.stem)
    metadata.setdefault("independent_of_development", False)
    return Dataset(path=path, sha256=file_sha256(path), samples=samples, rows_total=total,
                   rows_skipped=skipped, metadata=metadata)
