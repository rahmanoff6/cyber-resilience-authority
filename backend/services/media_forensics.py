"""Deterministic media checks: content validation, provenance metadata and Error Level Analysis.

These checks do not need the AI model. They distinguish
  * provenance findings: facts read from the file (metadata declaring AI generation,
    C2PA manifests, editing software). Presence is meaningful; absence proves nothing
    because most platforms strip metadata.
  * heuristic aids: Error Level Analysis statistics and an ELA visualisation.

NumPy and Pillow are imported lazily (see backend.native) so that an operating-system
policy blocking their compiled modules disables media analysis only, not the application.
"""
from __future__ import annotations

import base64
import io
import json
import re
import warnings
from typing import TYPE_CHECKING

from backend import native
from backend.config import settings
from backend.services.analysis_utils import check, finding

if TYPE_CHECKING:  # annotations only; never imported at runtime here
    from PIL import Image

SUPPORTED_IMAGE_FORMATS = {"JPEG", "PNG", "WEBP", "BMP"}

# Whole words only: "imagen" must not match the retouching plugin "Imagenomic", "veo" not "Veoh".
GENERATOR_NAMES = re.compile(
    r"\b(stable[ -]?diffusion|midjourney|dall[·\-\s]?e|adobe firefly|firefly|imagen|novelai|comfyui|automatic1111|"
    r"invokeai|leonardo\.ai|ideogram|flux\.1|sdxl|runwayml|runway|sora|veo|kling|pika)\b", re.IGNORECASE)
EDITOR_NAMES = re.compile(r"\b(photoshop|lightroom|gimp|affinity|pixelmator|snapseed|facetune|picsart|canva|faceapp)\b",
                          re.IGNORECASE)
IPTC_AI_SOURCE = re.compile(rb"(compositeWithTrainedAlgorithmicMedia|trainedAlgorithmicMedia|algorithmicMedia)")


class _PixelLimitExceeded(Exception):
    pass


def load_image(data: bytes) -> "Image.Image":
    """Validate image bytes by content (not extension) and guard against decompression bombs.

    Raises native.NativeComponentUnavailable when Pillow/NumPy cannot be loaded.
    """
    native.require("media_image")
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = settings.max_image_pixels
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as probe:  # reads the header only
                if probe.width * probe.height > settings.max_image_pixels:
                    raise _PixelLimitExceeded()
                probe.verify()
            image = Image.open(io.BytesIO(data))
            image.load()
    except (_PixelLimitExceeded, Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ValueError("Image dimensions exceed the configured pixel limit") from exc
    except Exception as exc:  # noqa: BLE001 - any decoder failure means "not a valid image"
        raise ValueError("Uploaded file is not a valid supported image") from exc
    if image.format not in SUPPORTED_IMAGE_FORMATS:
        raise ValueError(f"Unsupported image format: {image.format}")
    return image


VIDEO_SIGNATURES = {
    "mp4/mov": lambda d: d[4:8] in {b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip"},
    "avi": lambda d: d[:4] == b"RIFF" and d[8:12] == b"AVI ",
    "mkv/webm": lambda d: d[:4] == b"\x1a\x45\xdf\xa3",
}


def detect_video_container(data: bytes) -> str | None:
    head = data[:16]
    return next((name for name, test in VIDEO_SIGNATURES.items() if test(head)), None)


def _exif_summary(image: "Image.Image") -> dict:
    from PIL import ExifTags
    try:
        exif = image.getexif()
    except Exception:  # noqa: BLE001
        return {}
    named = {ExifTags.TAGS.get(tag, str(tag)): value for tag, value in exif.items()}
    summary = {key: str(named[key])[:120] for key in ("Make", "Model", "Software", "DateTime", "Artist")
               if key in named}
    try:
        summary["has_gps"] = bool(exif.get_ifd(0x8825))
    except Exception:  # noqa: BLE001
        summary["has_gps"] = False
    return summary


def _text_chunks(image: "Image.Image") -> dict[str, str]:
    chunks = {}
    for key, value in (image.info or {}).items():
        if isinstance(value, (str, bytes)) and key.lower() not in {"icc_profile", "exif", "xmp"}:
            text = value.decode("utf-8", "ignore") if isinstance(value, bytes) else value
            chunks[str(key)] = text[:2000]
    return chunks


def provenance_findings(data: bytes, image: "Image.Image | None") -> tuple[list[dict], dict]:
    findings: list[dict] = []
    meta: dict = {}
    if image is not None:
        meta["exif"] = _exif_summary(image)
        chunks = _text_chunks(image)
        meta["text_chunks"] = sorted(chunks)[:20]
        params = chunks.get("parameters", "")
        if "Steps:" in params and ("Sampler:" in params or "CFG scale" in params):
            findings.append(finding("media.sd_parameters", "Embedded AI image-generation parameters", "high",
                                    category="provenance", source="provenance", evidence=params[:200],
                                    detail="PNG 'parameters' text chunk in the format written by Stable Diffusion front-ends."))
        if any(key in chunks for key in ("prompt", "workflow")) and "{" in (chunks.get("prompt", "") + chunks.get("workflow", "")):
            findings.append(finding("media.comfyui_workflow", "Embedded AI generation workflow (ComfyUI-style)", "high",
                                    category="provenance", source="provenance",
                                    evidence=(chunks.get("prompt") or chunks.get("workflow"))[:160]))
        software = meta["exif"].get("Software", "") + " " + chunks.get("Software", "")
        if GENERATOR_NAMES.search(software):
            findings.append(finding("media.generator_software", "Metadata names an AI generator", "high",
                                    category="provenance", source="provenance", evidence=software.strip()[:120]))
        elif EDITOR_NAMES.search(software):
            findings.append(finding("media.editor_software", "Edited with image-editing software", "low",
                                    category="provenance", source="provenance", evidence=software.strip()[:120],
                                    detail="Editing is common and not evidence of manipulation by itself."))
    ai_source = IPTC_AI_SOURCE.search(data)
    if ai_source:
        findings.append(finding("media.iptc_ai_source", "Metadata declares AI-generated content (IPTC DigitalSourceType)",
                                "high", category="provenance", source="provenance",
                                evidence=ai_source.group(0).decode("ascii"),
                                detail="Standard IPTC/C2PA vocabulary used by generators to label synthetic media."))
    if b"c2pa" in data and (b"jumb" in data or b"jumd" in data):
        meta["c2pa_manifest_present"] = True
        findings.append(finding("media.c2pa", "Content Credentials (C2PA) manifest present", "info",
                                category="provenance", source="provenance", evidence="c2pa",
                                detail="Manifest detected but its signature was NOT cryptographically validated."))
    return findings, meta


def provenance_check(findings: list[dict]) -> dict:
    declared = [f for f in findings if f["severity"] == "high" and f["category"] == "provenance"]
    if declared:
        return check("provenance", "Provenance metadata", "flag", "File metadata declares AI generation")
    if findings:
        return check("provenance", "Provenance metadata", "info", "; ".join(f["title"] for f in findings))
    return check("provenance", "Provenance metadata", "pass",
                 "No AI-generation declarations found (metadata is often stripped, so this proves nothing)")


def error_level_analysis(image: "Image.Image", quality: int = 90) -> tuple[dict | None, dict]:
    """Error Level Analysis for JPEG images. Returns (stats, check_row).

    The ELA image highlights regions whose recompression error differs from their
    surroundings. Resaving, resizing, sharpening and text overlays produce similar
    patterns, so it is presented as an investigative aid and never scored.
    """
    if image.format != "JPEG":
        return None, check("ela", "Error Level Analysis", "not_performed", "Only meaningful for JPEG images")
    import numpy as np
    from PIL import Image, ImageChops
    rgb = image.convert("RGB")
    buffer = io.BytesIO()
    rgb.save(buffer, "JPEG", quality=quality)
    resaved = Image.open(io.BytesIO(buffer.getvalue()))
    diff = np.asarray(ImageChops.difference(rgb, resaved), dtype=np.float32).max(axis=2)
    p99 = float(np.percentile(diff, 99))
    stats = {
        "quality": quality, "mean_error": round(float(diff.mean()), 3), "p99_error": round(p99, 3),
        "max_error": round(float(diff.max()), 3),
        "high_error_fraction": round(float((diff > max(p99, 1.0)).mean()), 5),
    }
    scale = 255.0 / max(stats["max_error"], 1.0)
    visual = Image.fromarray(np.clip(diff * scale, 0, 255).astype("uint8"), mode="L")
    visual.thumbnail((512, 512))
    out = io.BytesIO()
    visual.save(out, "PNG")
    stats["ela_image_png_base64"] = base64.b64encode(out.getvalue()).decode("ascii")
    return stats, check("ela", "Error Level Analysis", "info",
                        f"Mean error {stats['mean_error']}, 99th percentile {stats['p99_error']} (visual aid, not scored)")


def prepare_for_model(image: "Image.Image", max_side: int = 1536) -> str:
    """Downscale and re-encode for the vision model (bounded latency and memory)."""
    rgb = image.convert("RGB")
    rgb.thumbnail((max_side, max_side))
    out = io.BytesIO()
    rgb.save(out, "JPEG", quality=90)
    return base64.b64encode(out.getvalue()).decode("ascii")


def json_safe(value) -> object:
    return json.loads(json.dumps(value, default=str))
