import json
from pathlib import Path
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import get_db
from backend.models import ScanHistory
from backend.services.ransomware_service import analyze_ransomware, analyze_file_static

router = APIRouter()


class RansomwareRequest(BaseModel):
    text: str = Field(min_length=10, max_length=20000)


@router.post("/check")
async def check_ransomware(request: RansomwareRequest, db: Session = Depends(get_db)):
    if not request.text.strip():
        raise HTTPException(status_code=422, detail="Text cannot be blank")
    result = await analyze_ransomware(request.text)
    scan = ScanHistory(scan_type="ransomware", input_data=request.text[:200],
                       result=json.dumps(result), risk_level=result.get("risk_level", "unknown"))
    db.add(scan)
    db.commit()
    db.refresh(scan)
    result["scan_id"] = scan.id
    return result


@router.post("/file-check")
async def check_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """Perform non-executing static triage on a user-supplied sample."""
    filename = Path((file.filename or "sample.bin").replace("\\", "/")).name
    content = await file.read(settings.max_ransomware_file_bytes + 1)
    await file.close()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(content) > settings.max_ransomware_file_bytes:
        raise HTTPException(status_code=413, detail="Sample exceeds the configured 25 MB limit")
    result = analyze_file_static(content, filename)
    scan = ScanHistory(scan_type="ransomware_file", input_data=filename[:200],
                       result=json.dumps(result), risk_level=result.get("risk_level", "unknown"))
    db.add(scan)
    db.commit()
    db.refresh(scan)
    result["scan_id"] = scan.id
    return result
