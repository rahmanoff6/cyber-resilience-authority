"""Machine-learning models (ported from the CYBER SHIELD hackathon project).

Every model here runs without heavy compiled dependencies where possible:

* ``xgb_runtime``  pure-Python evaluator for XGBoost JSON models (no ``xgboost`` package);
* ``deepeye``      MobileNetV2 face classifier implemented in NumPy (no TensorFlow);
* ``textshield``   optional multilingual text classifier (needs PyTorch, sentence-transformers
                   and the ``NLP.pth`` weights, none of which are bundled).

Model outputs are *scores from a statistical model*, not proofs. Analyzers report them as
findings with ``source: "ml"`` and cap their influence on the risk level (see each service).
Reported accuracy figures live in ``model_cards/`` and state where they come from.
"""
from pathlib import Path

ML_DIR = Path(__file__).resolve().parent
MODELS_DIR = ML_DIR / "models"
CARDS_DIR = ML_DIR / "model_cards"
