"""Face localisation for DeepEye.

DeepEye was trained on tightly cropped, aligned faces (FFHQ / StyleGAN, 256x256). Scoring a
whole photo or a non-face image gives meaningless numbers, so the largest face is cropped
first. Detectors, in order of preference:

* YuNet (``cv2.FaceDetectorYN``, OpenCV >= 4.5.4 and 5.x) with the bundled
  ``face_detection_yunet_2023mar.onnx`` from the OpenCV Model Zoo (MIT licence, see
  ``models/LICENSE-yunet.txt``);
* the Haar cascade shipped with OpenCV 4 builds (removed in OpenCV 5).

OpenCV is optional (component ``media_video``). Without a detector DeepEye is not run.
"""
from __future__ import annotations

import threading
from functools import lru_cache
from typing import TYPE_CHECKING

from backend import native
from backend.ml import MODELS_DIR

if TYPE_CHECKING:  # pragma: no cover
    from PIL import Image

YUNET_PATH = MODELS_DIR / "face_detection_yunet_2023mar.onnx"
MARGIN = 0.25           # extra border around the detected box, as a fraction of its size
SCORE_THRESHOLD = 0.8   # YuNet face confidence
MAX_SIDE = 640          # detection runs on a downscaled copy for speed
_lock = threading.Lock()


@lru_cache(maxsize=1)
def _detector():
    native.require("media_video")
    import cv2
    if hasattr(cv2, "FaceDetectorYN") and YUNET_PATH.is_file():
        return cv2, "yunet", cv2.FaceDetectorYN.create(str(YUNET_PATH), "", (320, 320), SCORE_THRESHOLD, 0.3, 5000)
    if hasattr(cv2, "CascadeClassifier") and hasattr(cv2, "data"):
        cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
        if not cascade.empty():
            return cv2, "haar", cascade
    raise RuntimeError("No face detector is available in this OpenCV build")


def detector_available() -> bool:
    try:
        _detector()
        return True
    except Exception:  # noqa: BLE001
        return False


def _boxes(cv2, kind, detector, rgb_array):
    if kind == "yunet":
        bgr = cv2.cvtColor(rgb_array, cv2.COLOR_RGB2BGR)
        with _lock:
            detector.setInputSize((bgr.shape[1], bgr.shape[0]))
            _, found = detector.detect(bgr)
        return [] if found is None else [(float(f[0]), float(f[1]), float(f[2]), float(f[3]), float(f[-1])) for f in found]
    gray = cv2.cvtColor(rgb_array, cv2.COLOR_RGB2GRAY)
    side = min(gray.shape[:2])
    found = detector.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=6, minSize=(max(24, side // 10),) * 2)
    return [(float(x), float(y), float(w), float(h), 1.0) for x, y, w, h in found]


def largest_face(image: "Image.Image") -> tuple["Image.Image | None", dict]:
    """Return (square face crop or None, info). Never raises; info['detector'] says what happened."""
    try:
        cv2, kind, detector = _detector()
    except Exception as exc:  # noqa: BLE001
        return None, {"detector": "unavailable", "reason": f"{type(exc).__name__}: {exc}"[:200]}
    import numpy as np
    rgb = image.convert("RGB")
    scale = min(1.0, MAX_SIDE / max(rgb.size))
    small = rgb.resize((max(1, int(rgb.width * scale)), max(1, int(rgb.height * scale)))) if scale < 1 else rgb
    boxes = _boxes(cv2, kind, detector, np.ascontiguousarray(np.asarray(small)))
    if not boxes:
        return None, {"detector": kind, "faces": 0}
    x, y, w, h, confidence = max(boxes, key=lambda b: b[2] * b[3])
    x, y, w, h = (v / scale for v in (x, y, w, h))
    size = max(w, h) * (1 + 2 * MARGIN)
    cx, cy = x + w / 2, y + h / 2
    left, top = max(int(cx - size / 2), 0), max(int(cy - size / 2), 0)
    right, bottom = min(int(cx + size / 2), rgb.width), min(int(cy + size / 2), rgb.height)
    crop = rgb.crop((left, top, right, bottom))
    return crop, {"detector": kind, "faces": len(boxes), "face_score": round(confidence, 3),
                  "box": [left, top, right - left, bottom - top]}
