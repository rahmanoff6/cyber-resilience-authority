"""CLI: python -m backend.evaluation --detector url --dataset path.csv [--mode heuristic|ai] [--split test]"""
from __future__ import annotations

import argparse
import shlex
import sys

from backend.evaluation.runner import run_benchmark, save_report
from backend.version import APP_VERSION


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.evaluation", description=__doc__)
    parser.add_argument("--detector", required=True, choices=["url", "text", "ransomware", "ransomware_file", "deepfake"])
    parser.add_argument("--dataset", required=True, help="CSV file with labelled samples")
    parser.add_argument("--mode", default="heuristic", choices=["heuristic", "ai"])
    parser.add_argument("--split", default="test", choices=["test", "dev", "all"])
    parser.add_argument("--test-fraction", type=float, default=0.3)
    parser.add_argument("--salt", default="cybershield-eval-v1", help="Split salt (keep fixed for reproducibility)")
    parser.add_argument("--input-column", default="input")
    parser.add_argument("--label-column", default="label")
    parser.add_argument("--positive-values", help="Comma-separated label values meaning malicious")
    parser.add_argument("--negative-values", help="Comma-separated label values meaning benign")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--no-save", action="store_true", help="Print the report summary without saving it")
    args = parser.parse_args(argv)
    csv_set = lambda value: {v.strip().lower() for v in value.split(",")} if value else None  # noqa: E731
    report = run_benchmark(
        args.detector, args.dataset, mode=args.mode, split=args.split, test_fraction=args.test_fraction,
        salt=args.salt, input_column=args.input_column, label_column=args.label_column,
        positive_values=csv_set(args.positive_values), negative_values=csv_set(args.negative_values),
        limit=args.limit, command="python -m backend.evaluation " + " ".join(shlex.quote(a) for a in (argv or sys.argv[1:])),
        app_version=APP_VERSION,
    )
    cm, m = report["confusion_matrix"], report["metrics"]
    print(f"{report['detector']} [{report['mode']}] on {report['dataset']['file']} ({report['dataset']['split']} split, "
          f"n={report['dataset']['samples_evaluated']})")
    print(f"  TP={cm['tp']} FP={cm['fp']} FN={cm['fn']} TN={cm['tn']}  "
          f"accuracy={m['accuracy']} precision={m['precision']} recall={m['recall']} f1={m['f1']}")
    print(f"  coverage={report['coverage']}  valid={report['valid']} {report['invalid_reason'] or ''}")
    if not args.no_save:
        print(f"  saved: {save_report(report)}")
    return 0 if report["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
