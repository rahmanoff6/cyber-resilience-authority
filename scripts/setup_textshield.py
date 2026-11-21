"""One-time setup for the optional TextShield spam model.

    venv\\Scripts\\python.exe -m pip install -r requirements-ml.txt
    venv\\Scripts\\python.exe scripts\\setup_textshield.py

1. Checks that PyTorch and sentence-transformers are installed.
2. Downloads the multilingual encoder (about 470 MB) from Hugging Face into its local cache;
   this is the only time TextShield touches the network.
3. Checks that the trained classifier weights backend/ml/models/NLP.pth are present (copy
   them from the training notebook; they were not part of the hackathon repository).
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def main() -> int:
    try:
        import torch  # noqa: F401
        from sentence_transformers import SentenceTransformer
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] PyTorch / sentence-transformers are not usable: {type(exc).__name__}: {exc}")
        print("        Install them with:  venv\\Scripts\\python.exe -m pip install -r requirements-ml.txt")
        return 1
    from backend.ml.textshield import ENCODER_NAME, WEIGHTS_PATH
    print(f"[*] Downloading encoder {ENCODER_NAME} (one time, about 470 MB)...")
    SentenceTransformer(ENCODER_NAME, device="cpu")
    print("[OK] Encoder cached.")
    if not WEIGHTS_PATH.is_file():
        print(f"[WARN] {WEIGHTS_PATH} is missing. Copy NLP.pth there to enable TextShield.")
        return 2
    print("[OK] NLP.pth found. TextShield will be used by the email module after a restart.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
