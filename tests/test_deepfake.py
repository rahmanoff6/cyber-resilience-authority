import asyncio
import io
import json
import os
import tempfile

import cv2
import numpy as np
import pytest
from PIL import Image, PngImagePlugin

from backend.services import deepfake_service, media_forensics
from backend.services.deepfake_service import analyze_image_bytes, analyze_video_bytes
from tests.conftest import fake_ollama


def _image(fmt="JPEG", pnginfo=None, size=(160, 120), extra=b""):
    rng = np.random.default_rng(3)
    img = Image.fromarray((rng.random((size[1], size[0], 3)) * 255).astype("uint8"))
    buf = io.BytesIO()
    img.save(buf, fmt, **({"pnginfo": pnginfo} if pnginfo else {}))
    return buf.getvalue() + extra


def test_without_model_or_provenance_result_is_unclassified_not_genuine():
    result = asyncio.run(analyze_image_bytes(_image(), "photo.jpg"))
    assert result["risk_level"] == "unknown" and result["classification"] == "unclassified"
    assert result["is_deepfake"] is False and result["analysis_status"] == "degraded"
    assert result["ai"]["status"] == "unavailable"
    assert result["ela"]["ela_image_png_base64"]
    assert "face_forensics" not in {c["id"] for c in result["checks"]}
    json.dumps(result)


def test_stable_diffusion_parameters_are_provenance_evidence():
    info = PngImagePlugin.PngInfo()
    info.add_text("parameters", "portrait\nSteps: 30, Sampler: Euler a, CFG scale: 7, Seed: 1")
    result = asyncio.run(analyze_image_bytes(_image("PNG", info), "gen.png"))
    assert result["risk_level"] == "high" and result["is_deepfake"]
    assert result["classification"] == "synthetic_declared_in_metadata"
    assert any(f["id"] == "media.sd_parameters" and f["source"] == "provenance" for f in result["findings"])


def test_iptc_ai_source_marker_detected():
    data = _image(extra=b"<Iptc4xmpExt:DigitalSourceType>http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia")
    findings, _ = media_forensics.provenance_findings(data, None)
    assert any(f["id"] == "media.iptc_ai_source" for f in findings)


def test_model_risk_is_capped_at_medium(monkeypatch):
    monkeypatch.setattr(deepfake_service, "analyze_image_with_ollama", fake_ollama({
        "is_deepfake": True, "risk_level": "high", "explanation": "Warped jawline.",
        "indicators": [{"name": "Boundary artifact", "severity": "high", "evidence": "left jaw"}]}))
    result = asyncio.run(analyze_image_bytes(_image(), "face.jpg"))
    assert result["risk_level"] == "medium" and result["is_deepfake"]
    assert result["model_assessment"] == {"risk_level": "high", "is_deepfake": True, "capped_risk": "medium"}
    model = [f for f in result["findings"] if f["source"] == "ai"]
    assert model and all(f["verified"] is False for f in model)


@pytest.mark.parametrize("data", [b"not an image at all", b"MZ\x90\x00" + b"\x00" * 64])
def test_non_images_rejected(data):
    with pytest.raises(ValueError):
        asyncio.run(analyze_image_bytes(data, "x.png"))


def test_decompression_bomb_guard(monkeypatch):
    import dataclasses
    monkeypatch.setattr(media_forensics, "settings", dataclasses.replace(media_forensics.settings, max_image_pixels=1000))
    with pytest.raises(ValueError, match="pixel limit"):
        media_forensics.load_image(_image(size=(400, 300)))


def test_configured_pixel_limit_is_applied_to_pillow(monkeypatch):
    import dataclasses
    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", Image.MAX_IMAGE_PIXELS)  # restored after the test
    monkeypatch.setattr(media_forensics, "settings", dataclasses.replace(media_forensics.settings, max_image_pixels=150_000_000))
    media_forensics.load_image(_image())
    assert Image.MAX_IMAGE_PIXELS == 150_000_000  # a limit above Pillow's 89M default is honoured


@pytest.mark.parametrize("software,expected", [("Imagenomic Portraiture 4", None), ("Veoh Player", None),
                                               ("Midjourney v6", "media.generator_software"),
                                               ("Adobe Photoshop 25.0", "media.editor_software")])
def test_generator_and_editor_names_match_whole_words(software, expected):
    info = PngImagePlugin.PngInfo()
    info.add_text("Software", software)
    data = _image("PNG", info)
    findings, _ = media_forensics.provenance_findings(data, media_forensics.load_image(data))
    ids = {f["id"] for f in findings}
    assert ids & {"media.generator_software", "media.editor_software"} == ({expected} if expected else set())


def test_model_risk_cap_constant_is_honoured(monkeypatch):
    assert deepfake_service._cap("high") == "medium" and deepfake_service._cap("low") == "low"
    monkeypatch.setattr(deepfake_service, "MODEL_RISK_CAP", "low")
    assert deepfake_service._cap("medium") == "low"


def _video_bytes(frames=20):
    path = tempfile.mktemp(suffix=".mp4")
    writer = cv2.VideoWriter(path, cv2.VideoWriter_fourcc(*"mp4v"), 10, (64, 48))
    for i in range(frames):
        writer.write(np.full((48, 64, 3), i * 10, np.uint8))
    writer.release()
    try:
        return open(path, "rb").read()
    finally:
        os.unlink(path)


def test_video_with_a_minority_of_flagged_frames_is_not_called_clean(monkeypatch):
    calls = []

    async def fake(prompt, image, *, system=None, schema=None):
        calls.append(1)
        flagged = len(calls) == 1
        return {"is_deepfake": flagged, "risk_level": "high" if flagged else "low", "explanation": "x",
                "indicators": [], "_attempts": 1}
    monkeypatch.setattr(deepfake_service, "analyze_image_with_ollama", fake)
    result = asyncio.run(analyze_video_bytes(_video_bytes(), "v.mp4", ".mp4"))
    assert result["deepfake_frames"] == 1 and result["frames_analyzed"] > 2
    assert result["classification"] == "some_frames_flagged_model_observation"
    assert result["is_deepfake"] is False and result["risk_level"] == "medium"
    assert "not a majority" in result["explanation"]


def test_video_container_validation_and_unclassified_without_model():
    with pytest.raises(ValueError):
        asyncio.run(analyze_video_bytes(b"MZ" + b"\x00" * 64, "v.mp4", ".mp4"))
    path = tempfile.mktemp(suffix=".mp4")
    writer = cv2.VideoWriter(path, cv2.VideoWriter_fourcc(*"mp4v"), 10, (64, 48))
    for i in range(20):
        writer.write(np.full((48, 64, 3), i * 10, np.uint8))
    writer.release()
    try:
        data = open(path, "rb").read()
    finally:
        os.unlink(path)
    result = asyncio.run(analyze_video_bytes(data, "v.mp4", ".mp4"))
    assert result["media"]["container"] == "mp4/mov" and result["media"]["frame_count"] == 20
    assert result["risk_level"] == "unknown"
    # Only checks that can run are listed (no placeholder rows for models Cyber Resilience Authority does not have).
    assert not {c["id"] for c in result["checks"]} & {"temporal", "av_sync", "face_forensics"}
