import base64
import os
import tempfile

import cv2
from PIL import Image

from backend.config import settings
from backend.services.ollama_service import analyze_image_with_ollama, OllamaInvalidResponse, OllamaUnavailable, OllamaError
from backend.services.analysis_utils import validate_ai_result, finalize_result

DEEPFAKE_PROMPT = """You are assisting with preliminary visual-media triage. Do not claim certainty or identify a person.
Inspect only visible artifacts in this frame. Ordinary compression, sharpening, lighting and camera effects are not proof of synthetic media.
Return JSON only:
{{"is_deepfake": false, "risk_level": "low|medium|high", "indicators": ["specific visible artifact"], "explanation": "Describe visible evidence and limitations"}}
"""


def image_to_base64(path: str) -> str:
    with open(path, "rb") as file:
        return base64.b64encode(file.read()).decode("ascii")


def validate_image(path: str) -> None:
    try:
        with Image.open(path) as image:
            image.verify()
    except Exception as exc:
        raise ValueError("Uploaded file is not a valid supported image") from exc


def extract_video_frames(video_path: str, num_frames: int = 6) -> list[str]:
    cap = cv2.VideoCapture(video_path)
    try:
        if not cap.isOpened():
            raise ValueError("Uploaded file could not be opened as a video")
        total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
        if total <= 0:
            raise ValueError("Video contains no readable frames")
        count = min(num_frames, total)
        indices = sorted(set(round(i * (total - 1) / max(count - 1, 1)) for i in range(count)))
        frames = []
        for index in indices:
            cap.set(cv2.CAP_PROP_POS_FRAMES, index)
            ok, frame = cap.read()
            if not ok or frame is None:
                continue
            ok, encoded = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 85])
            if ok:
                frames.append(base64.b64encode(encoded.tobytes()).decode("ascii"))
        if not frames:
            raise ValueError("No video frames could be decoded")
        return frames
    finally:
        cap.release()


async def analyze_image(file_path: str) -> dict:
    validate_image(file_path)
    raw = await analyze_image_with_ollama(DEEPFAKE_PROMPT, image_to_base64(file_path))
    try:
        result = validate_ai_result(raw, "is_deepfake")
    except ValueError as exc:
        raise OllamaInvalidResponse("Vision model response failed schema validation") from exc
    result["media_type"] = "image"
    result["forensic_method"] = "general-purpose vision model review"
    return finalize_result(result, method="ollama-vision-triage", model=settings.ollama_model,
                           confidence="low", confidence_basis="general-purpose vision model; not a validated forensic detector")


async def analyze_video(file_path: str) -> dict:
    frames = extract_video_frames(file_path)
    results = []
    errors = 0
    last_error = None
    for frame in frames:
        try:
            raw = await analyze_image_with_ollama(DEEPFAKE_PROMPT, frame)
            results.append(validate_ai_result(raw, "is_deepfake"))
        except Exception as exc:
            errors += 1
            last_error = exc
    if not results:
        if isinstance(last_error, OllamaError):
            raise OllamaUnavailable("Video frames were extracted, but Ollama could not analyze them") from last_error
        raise RuntimeError("Video frames were extracted but none returned a valid analysis")

    positive = sum(1 for item in results if item["is_deepfake"])
    indicators = list(dict.fromkeys(indicator for item in results for indicator in item["indicators"]))[:12]
    # A majority vote is descriptive only; it is not a calibrated deepfake probability.
    is_deepfake = positive > len(results) / 2
    risk = "high" if positive == len(results) else "medium" if positive else "low"
    result = {
        "is_deepfake": is_deepfake,
        "risk_level": risk,
        "indicators": indicators,
        "explanation": f"Reviewed {len(results)} of {len(frames)} sampled frames; {positive} frames were flagged by the vision model. This is preliminary triage, not forensic confirmation.",
        "media_type": "video",
        "frames_analyzed": len(results),
        "deepfake_frames": positive,
        "frame_analysis_errors": errors,
        "forensic_method": "sampled-frame general-purpose vision model review",
    }
    return finalize_result(result, method="ollama-video-frame-triage", model=settings.ollama_model,
                           status="degraded" if errors else "completed", confidence="low",
                           confidence_basis="sampled frames; no temporal forensic model")
