import logging
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import get_db
from backend.native import NativeComponentUnavailable
from backend.services.deepfake_service import analyze_image_bytes, analyze_video_bytes
from backend.services.history_service import record_scan

router = APIRouter()
logger = logging.getLogger("cybershield.deepfake")
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".bmp"}
VIDEO_EXTS = {".mp4", ".avi", ".mov", ".mkv", ".webm"}


@router.post("/check")
async def check_deepfake(file: UploadFile = File(...), db: Session = Depends(get_db)):
    filename = Path((file.filename or "upload").replace("\\", "/")).name[:200] or "upload"
    ext = Path(filename).suffix.lower()
    if ext not in IMAGE_EXTS | VIDEO_EXTS:
        raise HTTPException(status_code=400, detail="Unsupported media format")
    limit = settings.max_image_bytes if ext in IMAGE_EXTS else settings.max_video_bytes
    try:
        content = await file.read(limit + 1)
    finally:
        await file.close()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(content) > limit:
        raise HTTPException(status_code=413, detail=f"File exceeds the {limit // (1024 * 1024)} MB limit")
    try:
        if ext in IMAGE_EXTS:
            result = await analyze_image_bytes(content, filename)
        else:
            result = await analyze_video_bytes(content, filename, ext)
    except NativeComponentUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - never leak internals to the client
        logger.exception("Media analysis failed")
        raise HTTPException(status_code=500, detail=f"Media analysis failed: {type(exc).__name__}") from exc
    result["filename"] = filename
    result["scan_id"] = record_scan(db, "deepfake", filename, result)
    return result
