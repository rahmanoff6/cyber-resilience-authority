import csv
import json

import pytest

from backend.evaluation.datasets import assign_split, load_dataset
from backend.evaluation.metrics import compute_metrics, confusion_matrix, wilson_interval
from backend.evaluation.runner import run_benchmark, save_report


def test_confusion_matrix_and_metrics_known_values():
    cm = confusion_matrix([True, True, True, False, False, False, False, True],
                          [True, True, False, False, True, False, False, True])
    assert cm == {"tp": 3, "fp": 1, "fn": 1, "tn": 3}
    m = compute_metrics(cm)
    assert m["accuracy"] == 0.75 and m["precision"] == 0.75 and m["recall"] == 0.75 and m["f1"] == 0.75
    assert m["false_positive_rate"] == 0.25 and m["mcc"] == 0.5


def test_metrics_handle_empty_denominators():
    m = compute_metrics({"tp": 0, "fp": 0, "fn": 0, "tn": 5})
    assert m["precision"] is None and m["recall"] is None and m["f1"] is None and m["accuracy"] == 1.0


def test_wilson_interval_bounds():
    low, high = wilson_interval(9, 10)
    assert 0.55 < low < 0.9 < high <= 1.0
    assert wilson_interval(0, 0) is None


def test_split_is_deterministic_and_order_independent():
    values = [f"https://example{i}.com" for i in range(200)]
    first = [assign_split(v, 0.3) for v in values]
    assert first == [assign_split(v, 0.3) for v in values]
    assert 30 < first.count("test") < 90


def _write(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["input", "label"])
        writer.writerows(rows)


def test_dataset_loading_skips_duplicates_and_bad_labels(tmp_path):
    path = tmp_path / "d.csv"
    _write(path, [["https://a.com", "benign"], ["https://a.com", "benign"], ["https://b.com", "maybe"],
                  ["", "1"], ["https://paypa1.com", "phishing"]])
    ds = load_dataset(path)
    assert ds.rows_total == 5 and ds.rows_skipped == 3 and len(ds.samples) == 2
    assert ds.metadata["independent_of_development"] is False


def test_runner_produces_reproducible_report(tmp_path):
    path = tmp_path / "pipeline_fixture.csv"
    _write(path, [["https://paypal.com.secure-login.xyz/webscr", "1"], ["http://3232235777/login", "1"],
                  ["https://www.wikipedia.org/", "0"], ["https://github.com/login", "0"], ["https://example.com/", "0"]])
    (tmp_path / "pipeline_fixture.meta.json").write_text(json.dumps({"name": "fixture", "independent_of_development": False}))
    report = run_benchmark("url", path, split="all")
    assert report["confusion_matrix"] == {"tp": 2, "fp": 0, "fn": 0, "tn": 3}
    assert report["valid"] is True and report["dataset"]["name"] == "fixture"
    assert report["dataset"]["sha256"] and report["configuration"]["high_risk_score"] == 5
    again = run_benchmark("url", path, split="all")
    assert again["confusion_matrix"] == report["confusion_matrix"]
    saved = save_report(report, tmp_path / "results")
    assert json.loads(saved.read_text())["detector"] == "url"
    assert len(list((tmp_path / "results" / "archive").glob("url.heuristic.*.json"))) == 1


def test_ai_mode_without_model_is_marked_invalid(tmp_path):
    path = tmp_path / "t.csv"
    _write(path, [["URGENT: verify your password now at http://paypa1.xyz/login", "1"], ["Lunch at noon?", "0"]])
    report = run_benchmark("text", path, mode="ai", split="all")
    assert report["valid"] is False and "AI unavailable" in report["invalid_reason"]


def test_unknown_detector_rejected(tmp_path):
    with pytest.raises(ValueError):
        run_benchmark("nope", tmp_path / "x.csv")
