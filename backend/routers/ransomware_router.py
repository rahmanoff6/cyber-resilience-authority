import asyncio
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import get_db
from backend.services.history_service import record_scan
from backend.services.ransomware_service import analyze_ransomware, analyze_file_static

router = APIRouter()


class RansomwareRequest(BaseModel):
    text: str = Field(min_length=10, max_length=20000)


@router.post("/check")
async def check_ransomware(request: RansomwareRequest, db: Session = Depends(get_db)):
    if not request.text.strip():
        raise HTTPException(status_code=422, detail="Text cannot be blank")
    result = await analyze_ransomware(request.text)
    result["scan_id"] = record_scan(db, "ransomware", request.text[:200], result)
    return result


@router.post("/file-check")
async def check_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Perform non-executing static triage on a user-supplied sample."""
    filename = Path((file.filename or "sample.bin").replace("\\", "/")).name
    limit = settings.max_ransomware_file_bytes
    content = await file.read(limit + 1)
    await file.close()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(content) > limit:
        raise HTTPException(status_code=413, detail=f"Sample exceeds the configured {limit // (1024 * 1024)} MB limit")
    result = await asyncio.to_thread(analyze_file_static, content, filename)  # YARA and parsing are CPU work
    result["scan_id"] = record_scan(db, "ransomware_file", filename[:200], result)
    return result
