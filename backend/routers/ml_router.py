"""Machine-learning model registry (mounted at ``/api/ml``): model cards, status and model-derived statistics.

Everything here is either read from the model files themselves (tree counts, feature
importance from the trees' split gain) or from the model cards, which state that their
accuracy figures were reported by the original training notebooks.
"""
from __future__ import annotations

import json
from functools import lru_cache

from fastapi import APIRouter

from backend import native
from backend.ml import CARDS_DIR, deepeye, faces, textshield
from backend.ml.xgb_runtime import load_cached
from backend.services import memguard, phishguard

router = APIRouter()


def _card(name: str) -> dict:
    try:
        return json.loads((CARDS_DIR / f"{name}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"id": name, "name": name, "error": "model card missing"}


@lru_cache(maxsize=4)
def _importance(path: str, top: int = 12) -> list[dict]:
    model = load_cached(path)
    ranked = sorted(model.feature_importance("total_gain").items(), key=lambda item: -item[1])[:top]
    return [{"feature": name, "share": round(value, 4)} for name, value in ranked if value > 0]


def _status() -> dict[str, dict]:
    media = native.component_status("media_image")
    return {
        "phishguard": {"available": True, "runtime": "pure-Python XGBoost evaluator",
                       **load_cached(str(phishguard.MODEL_PATH)).describe()},
        "memguard": {"available": True, "runtime": "pure-Python XGBoost evaluator",
                     "binary": memguard.models()[0].describe(), "multiclass": memguard.models()[1].describe()},
        "deepeye": {"available": deepeye.available() and media["available"],
                    "runtime": "NumPy MobileNetV2", "face_detector": faces.detector_available(),
                    "reason": None if media["available"] else media["error"]},
        "textshield": {**textshield.status(), "runtime": "PyTorch + sentence-transformers (optional)"},
    }


@router.get("/models")
def models():  # plain def: loading the models on first use must not pause other requests
    status = _status()
    out = []
    for name in ("phishguard", "textshield", "deepeye", "memguard"):
        card = _card(name)
        entry = {**card, "status": status.get(name, {})}
        if name == "phishguard":
            entry["feature_importance"] = _importance(str(phishguard.MODEL_PATH))
        elif name == "memguard":
            entry["feature_importance"] = _importance(str(memguard.BINARY_PATH))
        out.append(entry)
    return {"models": out,
            "note": "Accuracy figures are reported by each model's training notebook on a test split of its own "
                    "dataset (in-distribution). Feature importance is computed by Cyber Resilience Authority from the trees' split "
                    "gain."}
