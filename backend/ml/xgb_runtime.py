"""Pure-Python inference for XGBoost models saved as JSON (``Booster.save_model("x.json")``).

Why not the ``xgboost`` package: its wheel ships a large compiled library, the kind of
unsigned DLL that Windows Smart App Control blocks (see README, "Windows: blocked native
libraries"). Prediction only needs to walk the trees, which takes a few milliseconds here.

Supported: ``gbtree`` boosters with numerical splits; objectives ``binary:logistic``,
``reg:logistic``, ``multi:softprob``, ``multi:softmax`` and raw-margin objectives. Missing
values (``None`` or NaN) follow each node's learned default direction, exactly like XGBoost.
Feature values and split thresholds are compared in float32, as XGBoost does.
"""
from __future__ import annotations

import json
import math
import struct
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Sequence

_F32 = struct.Struct("<f")
LOGISTIC_OBJECTIVES = {"binary:logistic", "reg:logistic", "binary:logitraw"}
SOFTMAX_OBJECTIVES = {"multi:softprob", "multi:softmax"}


def _f32(value: float) -> float:
    """Round a Python float to the nearest float32 (XGBoost's internal precision)."""
    return _F32.unpack(_F32.pack(value))[0]


def _vector(text: str | float) -> list[float]:
    if isinstance(text, (int, float)):
        return [float(text)]
    return [float(item) for item in str(text).strip("[] ").split(",") if item.strip()]


class _Tree:
    __slots__ = ("left", "right", "feature", "threshold", "default_left", "cover", "_means")

    def __init__(self, raw: dict):
        if any(raw.get("split_type") or []):
            raise ValueError("categorical splits are not supported")
        self.left = raw["left_children"]
        self.right = raw["right_children"]
        self.feature = raw["split_indices"]
        # Leaves store their value in split_conditions; splits store the float32 threshold.
        self.threshold = [_f32(value) for value in raw["split_conditions"]]
        self.default_left = [bool(flag) for flag in raw["default_left"]]
        self.cover = raw.get("sum_hessian") or [1.0] * len(self.left)
        self._means: list[float] | None = None

    def _next(self, node: int, row: Sequence[float | None]) -> int:
        value = row[self.feature[node]]
        if value is None or value != value:  # missing value
            return self.left[node] if self.default_left[node] else self.right[node]
        return self.left[node] if value < self.threshold[node] else self.right[node]

    def leaf(self, row: Sequence[float | None]) -> float:
        node = 0
        left, right, feature, threshold, default_left = (self.left, self.right, self.feature,
                                                         self.threshold, self.default_left)
        while left[node] != -1:
            value = row[feature[node]]
            if value is None or value != value:  # missing value
                node = left[node] if default_left[node] else right[node]
            elif value < threshold[node]:
                node = left[node]
            else:
                node = right[node]
        return threshold[node]

    def means(self) -> list[float]:
        """Cover-weighted expected output of every node (leaf values at the leaves)."""
        if self._means is None:
            means = [0.0] * len(self.left)
            for node in reversed(range(len(self.left))):  # children always have larger ids
                if self.left[node] == -1:
                    means[node] = self.threshold[node]
                else:
                    lc, rc = self.left[node], self.right[node]
                    total = self.cover[lc] + self.cover[rc]
                    means[node] = ((self.cover[lc] * means[lc] + self.cover[rc] * means[rc]) / total
                                   if total else 0.0)
            self._means = means
        return self._means

    def contributions(self, row: Sequence[float | None], out: list[float]) -> float:
        """Saabas attribution: add each split's change in expected output to its feature; return the root mean."""
        means = self.means()
        node = 0
        while self.left[node] != -1:
            child = self._next(node, row)
            out[self.feature[node]] += means[child] - means[node]
            node = child
        return means[0]


class XGBModel:
    """An XGBoost JSON model. ``predict_proba(row)`` returns class probabilities."""

    def __init__(self, document: dict, *, name: str = "model"):
        learner = document["learner"]
        booster = learner["gradient_booster"]
        if booster.get("name") != "gbtree":
            raise ValueError(f"unsupported booster {booster.get('name')!r}")
        self.name = name
        self.objective = learner["objective"]["name"]
        self.feature_names: list[str] = list(learner.get("feature_names") or [])
        params = learner["learner_model_param"]
        self.num_features = int(params.get("num_feature", len(self.feature_names)))
        self.num_class = int(params.get("num_class") or 0)
        model = booster["model"]
        self.trees = [_Tree(tree) for tree in model["trees"]]
        self.tree_info: list[int] = list(model["tree_info"])
        self.version = ".".join(str(v) for v in document.get("version", []))
        base = _vector(params.get("base_score", 0.5))
        groups = max(self.num_class, 1)
        if self.objective in LOGISTIC_OBJECTIVES and self.objective != "binary:logitraw":
            # base_score is stored as a probability for logistic objectives.
            p = min(max(base[0], 1e-16), 1 - 1e-16)
            self.base_margin = [math.log(p / (1 - p))]
        elif len(base) == groups:
            self.base_margin = base            # per-class intercepts (margin space)
        else:
            self.base_margin = [base[0]] * groups
        self._loss_changes = [(tree["split_indices"], tree["loss_changes"], tree["left_children"])
                              for tree in model["trees"]]

    @classmethod
    def load(cls, path: str | Path) -> "XGBModel":
        path = Path(path)
        with path.open(encoding="utf-8") as handle:
            return cls(json.load(handle), name=path.stem)

    # ── Prediction ────────────────────────────────────────────────────────────────
    def _row(self, values: Sequence[float | None] | dict) -> list[float | None]:
        if isinstance(values, dict):
            if not self.feature_names:
                raise ValueError("model has no feature names; pass a sequence")
            values = [values.get(name) for name in self.feature_names]
        if len(values) != self.num_features:
            raise ValueError(f"expected {self.num_features} features, got {len(values)}")
        return [None if v is None or (isinstance(v, float) and v != v) else _f32(float(v)) for v in values]

    def margins(self, values: Sequence[float | None] | dict) -> list[float]:
        row = self._row(values)
        margins = list(self.base_margin)
        for tree, group in zip(self.trees, self.tree_info):
            margins[group] += tree.leaf(row)
        return margins

    def predict_proba(self, values: Sequence[float | None] | dict) -> list[float]:
        margins = self.margins(values)
        if self.objective in SOFTMAX_OBJECTIVES:
            top = max(margins)
            exps = [math.exp(m - top) for m in margins]
            total = sum(exps)
            return [e / total for e in exps]
        if self.objective in LOGISTIC_OBJECTIVES:
            p = 1.0 / (1.0 + math.exp(-margins[0]))
            return [1.0 - p, p]
        return margins

    def predict_many(self, rows: Iterable[Sequence[float | None] | dict]) -> list[list[float]]:
        return [self.predict_proba(row) for row in rows]

    # ── Explanation ───────────────────────────────────────────────────────────────
    def contributions(self, values: Sequence[float | None] | dict, group: int = 0) -> tuple[float, dict[str, float]]:
        """Per-feature contributions to the raw margin of one prediction (XGBoost's ``approx_contribs``).

        Returns (bias, {feature: contribution}); bias + sum(contributions) equals the margin of ``group``.
        Positive values push towards the positive class (or towards ``group`` for multi-class models).
        """
        row = self._row(values)
        out = [0.0] * self.num_features
        bias = self.base_margin[group]
        for tree, tree_group in zip(self.trees, self.tree_info):
            if tree_group == group:
                bias += tree.contributions(row, out)
        names = self.feature_names or [f"f{i}" for i in range(self.num_features)]
        return bias, dict(zip(names, out))

    def feature_importance(self, kind: str = "total_gain") -> dict[str, float]:
        """Importance computed from the trees themselves (``total_gain``, ``gain`` or ``weight``).

        Normalised to sum to 1. This is the model's own split statistics, not a property of any dataset.
        """
        gain = [0.0] * self.num_features
        count = [0] * self.num_features
        for features, losses, left in self._loss_changes:
            for node, child in enumerate(left):
                if child != -1:
                    gain[features[node]] += losses[node]
                    count[features[node]] += 1
        if kind == "weight":
            values = [float(c) for c in count]
        elif kind == "gain":
            values = [g / c if c else 0.0 for g, c in zip(gain, count)]
        else:
            values = gain
        total = sum(values) or 1.0
        names = self.feature_names or [f"f{i}" for i in range(self.num_features)]
        return {name: value / total for name, value in zip(names, values)}

    def describe(self) -> dict:
        return {"name": self.name, "objective": self.objective, "trees": len(self.trees),
                "features": self.num_features, "classes": self.num_class or 2,
                "xgboost_version": self.version or None}


@lru_cache(maxsize=8)
def load_cached(path: str) -> XGBModel:
    return XGBModel.load(path)
