"""Synthetic / manipulated media triage.

Evidence tiers (kept separate in the result so the UI can show them distinctly):
  1. provenance:  facts read from the file (AI-generation declarations, C2PA presence)
  2. heuristic:   Error Level Analysis statistics (visual aid, not scored)
  3. model:       observations from a general-purpose vision model (Gemma 3). These are
                   unverifiable, and the model is not a validated deepfake detector, so its
                   contribution to the risk level is capped at MEDIUM.
If the model is unavailable and no provenance evidence exists, the result is
UNCLASSIFIED (risk ``unknown``), never a "genuine" verdict.

OpenCV is imported lazily; if the OS blocks it, only video analysis is unavailable.
"""
from __future__ import annotations

import base64
import io
import os
import tempfile

import logging

from backend import native
from backend.config import settings
from backend.ml import deepeye, faces
from backend.services import media_forensics as mf
from backend.services.analysis_utils import (
    SEVERITY_RANK, ai_meta, check, finalize_result, finding, max_risk, validate_ai_indicator_objects,
)
from backend.services.ollama_service import (
    OllamaError, ai_status_from_exception, analyze_image_with_ollama, verdict_schema,
)

VISION_SYSTEM_PROMPT = """You assist with preliminary visual-media triage. You are not a forensic detector.
Inspect only visible artifacts (e.g. warped facial boundaries, inconsistent lighting or reflections, malformed hands or text, unnatural skin texture, mismatched earrings or teeth).
Ordinary compression, sharpening, lighting and camera effects are not evidence of synthetic media. Do not identify any person.
For each indicator describe the visible location in "evidence". Respond with JSON matching the requested schema."""
VISION_PROMPT = "Assess this image for signs of AI generation or face manipulation."
MODEL_RISK_CAP = "medium"
MAX_FRAMES = 6

LIMITATIONS = [
    "Gemma 3 is a general-purpose vision model, not a validated deepfake detector; its observations are unverified "
    "and capped at MEDIUM risk.",
    "Provenance metadata is frequently stripped by social networks and messengers; its absence proves nothing.",
    "C2PA manifests are detected but their cryptographic signatures are not validated.",
    "Error Level Analysis is a visual aid; resaving, resizing and overlays produce similar patterns.",
    "DeepEye (MobileNetV2) was trained on StyleGAN-generated faces vs FFHQ photos. It scores the largest detected "
    "face only and does not detect face swaps, edits or diffusion-model images; its influence is capped at MEDIUM.",
    "No temporal-consistency or audio-visual sync model is installed.",
]
ML_FAKE_ALERT = 0.8      # DeepEye fake score at which it flags the media (medium)
ML_FAKE_NOTE = 0.5       # reported as a low-severity observation
logger = logging.getLogger("cybershield.deepfake")


def _deepeye_section(image) -> tuple[dict | None, dict, dict | None]:
    """Run DeepEye on the largest face. Returns (finding or None, check row, ml details or None)."""
    name = "Face classifier (DeepEye, MobileNetV2)"
    if not deepeye.available():
        return None, check("ml_deepeye", name, "not_performed", "Model files are missing."), None
    crop, info = faces.largest_face(image)
    if crop is None:
        reason = ("No face was detected; DeepEye only scores face images." if info.get("detector") != "unavailable"
                  else f"Face detection is unavailable ({info.get('reason', 'OpenCV missing')}); DeepEye needs a face crop.")
        return None, check("ml_deepeye", name, "not_performed", reason), {"face": info}
    try:
        scores = deepeye.predict(crop)
    except Exception as exc:  # noqa: BLE001 - an optional model must never break media analysis
        logger.warning("DeepEye failed: %s", type(exc).__name__)
        return None, check("ml_deepeye", name, "error", f"Model failed: {type(exc).__name__}"), None
    fake = scores["fake_score"]
    scope = f"largest detected face ({info.get('detector')} detector)"
    severity = "medium" if fake >= ML_FAKE_ALERT else "low" if fake >= ML_FAKE_NOTE else "info"
    item = finding("media.ml_deepeye", f"Face classifier: {round(fake * 100, 1)}% synthetic-face score (DeepEye)",
                   severity, category="ml_model", source="ml", evidence=f"fake score {fake:.3f} ({scope})",
                   detail="MobileNetV2 trained on 140k StyleGAN vs FFHQ faces. Detects fully GAN-generated faces only; "
                          "a model score, not a confidence. It misses many current generators, so a low score does "
                          "not show that the face is real.")
    row = check("ml_deepeye", name, "flag" if fake >= ML_FAKE_NOTE else "pass",
                f"{round(fake * 100, 1)}% synthetic-face score on the {scope}.")
    return item, row, {"model": "DeepEye (MobileNetV2)", **scores, "face": info, "scope": scope}


def _cap(risk: str) -> str:
    """Limit a model-reported risk to MODEL_RISK_CAP (an unvalidated detector cannot reach HIGH)."""
    return MODEL_RISK_CAP if SEVERITY_RANK.get(risk, -1) > SEVERITY_RANK[MODEL_RISK_CAP] else risk


def _model_findings(ai: dict, frame: int | None = None) -> list[dict]:
    where = f" (frame {frame})" if frame is not None else ""
    return [finding("media.model_observation", item["name"] + where, item["severity"], category="model_observation",
                    source="ai", evidence=item.get("evidence") or None, verified=False,
                    detail="Vision-model observation; cannot be independently verified.")
            for item in ai["indicators"]]


def _classify(provenance: list[dict], model_risk: str | None, model_flag: bool | None,
              some_frames_flagged: bool = False, ml_fake: float | None = None) -> tuple[str, bool, str]:
    """Return (risk_level, is_deepfake, classification).

    ``some_frames_flagged``: video only; the model flagged at least one sampled frame, but not
    a majority, so the media is not called manipulated and not called clean either.
    ``ml_fake``: DeepEye synthetic-face score on the largest face (None when not run). Like the
    vision model, it can raise the risk to MEDIUM at most.
    """
    if any(f["severity"] == "high" and f["category"] == "provenance" for f in provenance):
        return "high", True, "synthetic_declared_in_metadata"
    # DeepEye only ever raises risk. Its recall on current generators is poor (see its model card), so a
    # low score is not evidence that a face is real and never turns an unclassified result into LOW.
    ml_flag = ml_fake is not None and ml_fake >= ML_FAKE_ALERT
    ml_weak = ml_fake is not None and ML_FAKE_NOTE <= ml_fake < ML_FAKE_ALERT
    ml_risk = "medium" if ml_flag else "low" if ml_weak else None
    if model_flag:
        return _cap(max_risk(model_risk, "medium", ml_risk or "low")), True, "possible_manipulation_model_observation"
    if ml_flag:
        return "medium", True, "possible_synthetic_face_ml_classifier"
    if some_frames_flagged:
        return _cap(max_risk(model_risk or "low", "medium")), False, "some_frames_flagged_model_observation"
    if model_risk is None:
        if ml_weak:
            return "low", False, "weak_synthetic_face_signal_ml_classifier"
        if ml_fake is not None:
            return "unknown", False, "no_synthetic_face_indicators_ml_classifier"
        return "unknown", False, "unclassified"
    return _cap(max_risk(model_risk, ml_risk or "low")), False, "no_visible_indicators_model_observation"


def _explanation(classification: str, model_text: str | None) -> str:
    base = {
        "synthetic_declared_in_metadata": "The file's own metadata declares AI generation (see provenance findings).",
        "unclassified": "The vision model was unavailable and no provenance evidence was found, so the media is "
                        "UNCLASSIFIED. This is not a statement that the media is genuine.",
        "possible_manipulation_model_observation": "The vision model reported visible artifacts consistent with "
                                                   "manipulation. Treat as preliminary; confirm with forensic tools.",
        "no_visible_indicators_model_observation": "The vision model did not report visible manipulation artifacts. "
                                                   "High-quality deepfakes frequently show none.",
        "some_frames_flagged_model_observation": "The vision model flagged some sampled frames, but not a majority. "
                                                 "Inspect the flagged frames; this is neither a manipulation verdict "
                                                 "nor evidence that the video is genuine.",
        "possible_synthetic_face_ml_classifier": "The DeepEye face classifier scored the detected face as likely "
                                                 "GAN-generated. Treat as preliminary; the classifier was trained on "
                                                 "StyleGAN faces and is capped at MEDIUM.",
        "no_synthetic_face_indicators_ml_classifier": "The DeepEye face classifier found no signs of a fully "
                                                      "GAN-generated face, but it misses many current generators, so "
                                                      "with the vision model unavailable the media stays UNCLASSIFIED. "
                                                      "This is not a statement that the media is genuine; face swaps "
                                                      "and edits are outside what the classifier detects.",
        "weak_synthetic_face_signal_ml_classifier": "The DeepEye face classifier gave the detected face a moderate "
                                                    "synthetic-face score, below its alert threshold. Treat it as a "
                                                    "weak signal and inspect the image; the vision model was "
                                                    "unavailable.",
    }[classification]
    return base + (f" Model notes: {model_text}" if model_text else "")


async def analyze_image_bytes(data: bytes, filename: str) -> dict:
    image = mf.load_image(data)
    provenance, meta = mf.provenance_findings(data, image)
    ela_stats, ela_check = mf.error_level_analysis(image)
    checks = [check("validation", "Content validation", "pass", f"{image.format} {image.width}×{image.height}"),
              mf.provenance_check(provenance), ela_check]
    findings = list(provenance)
    ai_info, model_risk, model_flag, model_text, status = None, None, None, None, "completed"
    try:
        raw = await analyze_image_with_ollama(VISION_PROMPT, mf.prepare_for_model(image),
                                              system=VISION_SYSTEM_PROMPT, schema=verdict_schema("is_deepfake"))
        ai = validate_ai_indicator_objects(raw, "is_deepfake")
        findings += _model_findings(ai)
        model_risk, model_flag, model_text = ai["risk_level"], ai["is_deepfake"], ai["explanation"]
        ai_info = ai_meta(used=True, status="completed", model=settings.ollama_model, attempts=raw.get("_attempts", 1))
        checks.append(check("vision_model", "Vision-model review", "flag" if model_flag else "pass",
                            f"Model risk {model_risk} (capped at {MODEL_RISK_CAP})"))
    except (OllamaError, ValueError) as exc:
        status = "degraded"
        ai_info = ai_meta(used=False, status=ai_status_from_exception(exc), model=settings.ollama_model,
                          error=type(exc).__name__)
        checks.append(check("vision_model", "Vision-model review", "error", f"Unavailable: {type(exc).__name__}"))
    ml_finding, ml_row, ml_info = _deepeye_section(image)
    checks.append(ml_row)
    if ml_finding:
        findings.append(ml_finding)
    checks.append(check("face_forensics", "Face-swap / face-edit detection", "not_performed",
                        "No model for face swaps or local edits is installed."))
    ml_fake = ml_info.get("fake_score") if ml_info and "fake_score" in ml_info else None
    risk, is_deepfake, classification = _classify(provenance, model_risk, model_flag, ml_fake=ml_fake)
    result = {
        "is_deepfake": is_deepfake, "risk_level": risk, "classification": classification,
        "findings": findings, "checks": checks, "media_type": "image",
        "media": {"format": image.format, "width": image.width, "height": image.height, "size_bytes": len(data),
                  "metadata": mf.json_safe(meta)},
        "ela": ela_stats, "explanation": _explanation(classification, model_text),
        "forensic_method": "provenance metadata + ELA aid + DeepEye face classifier + general-purpose vision model review",
        "model_assessment": None if model_risk is None else {"risk_level": model_risk, "is_deepfake": model_flag,
                                                              "capped_risk": _cap(model_risk)},
        "ml": ml_info,
    }
    method = ("media-provenance+ela" + ("+deepeye" if ml_fake is not None else "")
              + ("+ollama-vision" if ai_info["used"] else ""))
    return finalize_result(result, method=method, model=settings.ollama_model if ai_info["used"] else None,
                           status=status, confidence="low",
                           confidence_basis="provenance facts are reliable when present; model review is unvalidated",
                           ai=ai_info, limitations=LIMITATIONS)


def extract_video_frames(video_path: str, num_frames: int = MAX_FRAMES) -> tuple[list[str], dict]:
    native.require("media_video")
    import cv2
    cap = cv2.VideoCapture(video_path)
    try:
        if not cap.isOpened():
            raise ValueError("Uploaded file could not be opened as a video")
        total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
        fps = float(cap.get(cv2.CAP_PROP_FPS) or 0)
        info = {"frame_count": total, "fps": round(fps, 3),
                "duration_seconds": round(total / fps, 2) if fps > 0 and total > 0 else None,
                "width": int(cap.get(cv2.CAP_PROP_FRAME_WIDTH)), "height": int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))}
        if total <= 0:
            raise ValueError("Video contains no readable frames")
        count = min(num_frames, total)
        indices = sorted({round(i * (total - 1) / max(count - 1, 1)) for i in range(count)})
        frames = []
        for index in indices:
            cap.set(cv2.CAP_PROP_POS_FRAMES, index)
            ok, frame = cap.read()
            if not ok or frame is None:
                continue
            height, width = frame.shape[:2]
            scale = min(1.0, 1024 / max(height, width))
            if scale < 1.0:
                frame = cv2.resize(frame, (int(width * scale), int(height * scale)), interpolation=cv2.INTER_AREA)
            ok, encoded = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 88])
            if ok:
                frames.append(base64.b64encode(encoded.tobytes()).decode("ascii"))
        if not frames:
            raise ValueError("No video frames could be decoded")
        info["sampled_frame_indices"] = indices
        return frames, info
    finally:
        cap.release()


def _deepeye_frames(frames: list[str]) -> tuple[dict | None, dict, dict | None]:
    """DeepEye on the largest face of each sampled frame; the media score is the mean over frames with a face."""
    name = "Face classifier on sampled frames (DeepEye)"
    try:
        native.require("media_image")
        from PIL import Image
    except native.NativeComponentUnavailable as exc:
        return None, check("ml_deepeye", name, "not_performed", str(exc)[:200]), None
    per_frame = []
    for number, encoded in enumerate(frames, 1):
        try:
            image = Image.open(io.BytesIO(base64.b64decode(encoded)))
            image.load()
        except Exception:  # noqa: BLE001
            continue
        item, row, info = _deepeye_section(image)
        if info and "fake_score" in info:
            per_frame.append({"frame": number, "fake_score": info["fake_score"]})
    if not per_frame:
        return None, check("ml_deepeye", name, "not_performed", "No frontal face was detected in the sampled frames."), None
    mean = round(sum(f["fake_score"] for f in per_frame) / len(per_frame), 4)
    severity = "medium" if mean >= ML_FAKE_ALERT else "low" if mean >= ML_FAKE_NOTE else "info"
    item = finding("media.ml_deepeye", f"Face classifier: {round(mean * 100, 1)}% mean synthetic-face score (DeepEye)",
                   severity, category="ml_model", source="ml",
                   evidence=f"mean fake score {mean:.3f} over {len(per_frame)} frame(s) with a face",
                   detail="MobileNetV2 trained on StyleGAN vs FFHQ faces, applied to each sampled frame's largest face.")
    row = check("ml_deepeye", name, "flag" if mean >= ML_FAKE_NOTE else "pass",
                f"Mean {round(mean * 100, 1)}% synthetic-face score over {len(per_frame)} frame(s) with a face.")
    return item, row, {"model": "DeepEye (MobileNetV2)", "fake_score": mean, "frames": per_frame}


async def analyze_video_bytes(data: bytes, filename: str, suffix: str) -> dict:
    container = mf.detect_video_container(data)
    if container is None:
        raise ValueError("File content is not a recognised MP4/MOV, AVI or MKV/WebM container")
    native.require("media_video")  # fail before writing a temporary file
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        frames, info = extract_video_frames(tmp_path)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)
    provenance, _ = mf.provenance_findings(data, None)
    findings = list(provenance)
    checks = [check("validation", "Content validation", "pass", f"{container} container, {len(frames)} frames sampled"),
              mf.provenance_check(provenance)]
    results, errors, last_error = [], 0, None
    for number, frame in enumerate(frames, 1):
        try:
            raw = await analyze_image_with_ollama(VISION_PROMPT, frame, system=VISION_SYSTEM_PROMPT,
                                                  schema=verdict_schema("is_deepfake"))
            ai = validate_ai_indicator_objects(raw, "is_deepfake")
            results.append(ai)
            findings += _model_findings(ai, frame=number)
        except (OllamaError, ValueError) as exc:
            errors, last_error = errors + 1, exc
            if isinstance(exc, OllamaError) and not results:
                break  # model unreachable: do not hammer it for every frame
    flagged = sum(1 for item in results if item["is_deepfake"])
    if results:
        ranks = {"low": 0, "medium": 1, "high": 2}
        model_risk = "high" if flagged == len(results) else max((r["risk_level"] for r in results), key=ranks.get) \
            if flagged else "low"
        model_flag = flagged > len(results) / 2
        ai_info = ai_meta(used=True, status="completed" if not errors else "partial", model=settings.ollama_model)
        checks.append(check("vision_model", "Vision-model frame review", "flag" if flagged else "pass",
                            f"{flagged} of {len(results)} reviewed frames flagged"))
    else:
        model_risk = model_flag = None
        ai_info = ai_meta(used=False, status=ai_status_from_exception(last_error) if last_error else "error",
                          model=settings.ollama_model, error=type(last_error).__name__ if last_error else None)
        checks.append(check("vision_model", "Vision-model frame review", "error", "Model unavailable"))
    ml_finding, ml_row, ml_info = _deepeye_frames(frames)
    checks.append(ml_row)
    if ml_finding:
        findings.append(ml_finding)
    checks += [check("temporal", "Temporal consistency analysis", "not_performed", "No temporal forensic model installed"),
               check("av_sync", "Audio-visual synchronisation", "not_performed", "Not implemented")]
    ml_fake = ml_info.get("fake_score") if ml_info else None
    risk, is_deepfake, classification = _classify(provenance, model_risk, model_flag,
                                                  some_frames_flagged=bool(results) and flagged > 0, ml_fake=ml_fake)
    note = f"Reviewed {len(results)} of {len(frames)} sampled frames; {flagged} flagged." if results else None
    result = {
        "is_deepfake": is_deepfake, "risk_level": risk, "classification": classification,
        "findings": findings, "checks": checks, "media_type": "video",
        "media": {"container": container, "size_bytes": len(data), **info},
        "frames_analyzed": len(results), "deepfake_frames": flagged, "frame_analysis_errors": errors,
        "explanation": _explanation(classification, note),
        "forensic_method": "provenance metadata + DeepEye on sampled frames + general-purpose vision model review",
        "ml": ml_info,
    }
    status = "completed" if results and not errors else "degraded"
    method = ("media-provenance" + ("+deepeye-frames" if ml_fake is not None else "")
              + ("+ollama-video-frames" if results else ""))
    return finalize_result(result, method=method,
                           model=settings.ollama_model if results else None, status=status, confidence="low",
                           confidence_basis="sampled frames; no temporal forensic model", ai=ai_info,
                           limitations=LIMITATIONS)
