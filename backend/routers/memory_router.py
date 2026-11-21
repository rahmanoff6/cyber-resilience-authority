"""Memory forensics (MemGuard), mounted at ``/api/memory``."""
import asyncio
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import get_db
from backend.services import memguard
from backend.services.history_service import record_scan

router = APIRouter()


@router.post("/check")
async def check_memory(file: UploadFile = File(...), db: Session = Depends(get_db)):
    filename = Path((file.filename or "memory.csv").replace("\\", "/")).name[:200] or "memory.csv"
    limit = settings.max_ransomware_file_bytes
    content = await file.read(limit + 1)
    await file.close()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(content) > limit:
        raise HTTPException(status_code=413, detail=f"File exceeds the configured {limit // (1024 * 1024)} MB limit")
    try:
        # Scoring every row with both tree models is CPU work: keep it off the event loop.
        result = await asyncio.to_thread(memguard.analyze_csv, content, filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result["scan_id"] = record_scan(db, "memory", filename, result)
    return result


@router.get("/samples")
async def list_samples():
    return {"samples": [{"name": name, "label": label, "url": f"/api/memory/samples/{name}"}
                        for name, label in memguard.SAMPLES.items() if memguard.sample_path(name)],
            "note": "Example rows from the hackathon project. The benign and ransomware rows are hand-written values "
                    "for demonstration, not features of real memory dumps."}


@router.get("/samples/{name}")
async def get_sample(name: str):
    path = memguard.sample_path(name)
    if path is None:
        raise HTTPException(status_code=404, detail="Unknown sample")
    return FileResponse(path, media_type="text/csv", filename=name)


@router.get("/model")
def model_info():
    binary, multi = memguard.models()
    return {"binary": binary.describe(), "multiclass": multi.describe(), "features": memguard.feature_names(),
            "classes": list(memguard.CLASSES), "card": memguard.model_card()}
