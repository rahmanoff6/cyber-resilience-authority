"""TextShield: multilingual spam/scam message classifier (ported from the CYBER SHIELD hackathon project).

Architecture: SentenceTransformer ``paraphrase-multilingual-MiniLM-L12-v2`` (384-dim embeddings)
followed by a 6-layer fully connected classifier whose weights are ``NLP.pth``.

Optional and heavy: it needs PyTorch and sentence-transformers (several hundred MB of compiled
libraries) plus the trained ``NLP.pth``, which the hackathon repository did not include. The
encoder is loaded with ``local_files_only=True`` so nothing is downloaded during an analysis;
``scripts/setup_textshield.py`` downloads it once, on request. Until all parts are present the
email module skips this check, and the AI Models page shows what is missing.
"""
from __future__ import annotations

import importlib.util
import threading
from functools import lru_cache

from backend.ml import MODELS_DIR

WEIGHTS_PATH = MODELS_DIR / "NLP.pth"
ENCODER_NAME = "paraphrase-multilingual-MiniLM-L12-v2"
CLASSES = ("normal", "spam")
_lock = threading.Lock()


def status() -> dict:
    """Why TextShield is (un)available, without importing the heavy libraries."""
    def absent(name: str) -> bool:
        try:
            return importlib.util.find_spec(name) is None
        except (ImportError, ValueError):  # a broken or policy-blocked package counts as unavailable
            return True

    missing = [name for name in ("torch", "sentence_transformers") if absent(name)]
    if missing:
        return {"available": False, "reason": f"Optional libraries not installed: {', '.join(missing)} "
                                              "(pip install -r requirements-ml.txt)."}
    if not WEIGHTS_PATH.is_file():
        return {"available": False, "reason": "Model weights NLP.pth not found in backend/ml/models/ (they were not "
                                              "included in the hackathon repository)."}
    return {"available": True, "reason": None}


@lru_cache(maxsize=1)
def _load():
    import torch
    from sentence_transformers import SentenceTransformer
    from torch import nn

    class Classifier(nn.Module):
        def __init__(self, input_size: int = 384, num_classes: int = 2):
            super().__init__()
            self.fc1 = nn.Linear(input_size, 256)
            self.fc2 = nn.Linear(256, 512)
            self.fc3 = nn.Linear(512, 256)
            self.fc4 = nn.Linear(256, 128)
            self.fc5 = nn.Linear(128, 32)
            self.fc6 = nn.Linear(32, num_classes)
            self.relu = nn.ReLU()
            self.dropout = nn.Dropout(0.2)
            self.layer_norm = nn.LayerNorm(256)

        def forward(self, x):
            x = self.relu(self.fc1(x))
            x = self.relu(self.fc2(x))
            x = self.relu(self.fc3(x))
            x = self.layer_norm(x)
            x = self.relu(self.fc4(x))
            x = self.relu(self.fc5(x))
            return self.fc6(self.dropout(x))

    try:
        encoder = SentenceTransformer(ENCODER_NAME, device="cpu", local_files_only=True)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("The sentence-transformers encoder is not downloaded yet; run "
                           "scripts/setup_textshield.py once (it downloads about 470 MB).") from exc
    encoder.max_seq_length = 128
    classifier = Classifier()
    classifier.load_state_dict(torch.load(WEIGHTS_PATH, map_location="cpu", weights_only=True))
    classifier.eval()
    return torch, encoder, classifier


def predict(text: str) -> dict:
    """Return {'spam_score', 'normal_score'}; raises RuntimeError when TextShield is unavailable."""
    state = status()
    if not state["available"]:
        raise RuntimeError(state["reason"])
    torch, encoder, classifier = _load()
    with _lock, torch.inference_mode():
        embedding = encoder.encode(text[:2000], convert_to_tensor=True).unsqueeze(0)
        probs = torch.softmax(classifier(embedding), dim=1)[0].tolist()
    return {"normal_score": round(probs[0], 4), "spam_score": round(probs[1], 4)}
