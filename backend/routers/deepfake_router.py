import os
import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import get_db
from backend.models import ScanHistory
from backend.services.deepfake_service import analyze_image, analyze_video
from backend.services.ollama_service import OllamaError

router = APIRouter()
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".bmp"}
VIDEO_EXTS = {".mp4", ".avi", ".mov", ".mkv", ".webm"}


@router.post("/check")
async def check_deepfake(file: UploadFile = File(...), db: Session = Depends(get_db)):
    filename = Path((file.filename or "upload").replace("\\", "/")).name
    ext = Path(filename).suffix.lower()
    if ext not in IMAGE_EXTS | VIDEO_EXTS:
        raise HTTPException(status_code=400, detail="Unsupported media format")
    limit = settings.max_image_bytes if ext in IMAGE_EXTS else settings.max_video_bytes
    content = await file.read(limit + 1)
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(content) > limit:
        raise HTTPException(status_code=413, detail=f"File exceeds the {limit // (1024 * 1024)} MB limit")

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        result = await (analyze_image(tmp_path) if ext in IMAGE_EXTS else analyze_video(tmp_path))
        result["filename"] = filename
        risk = result.get("risk_level", "unknown")
        scan = ScanHistory(scan_type="deepfake", input_data=filename[:200], result=__import__("json").dumps(result), risk_level=risk)
        db.add(scan)
        db.commit()
        db.refresh(scan)
        result["scan_id"] = scan.id
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except OllamaError as exc:
        raise HTTPException(status_code=503, detail=f"AI analysis unavailable: {exc}") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Media analysis failed: {type(exc).__name__}") from exc
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)
        await file.close()
