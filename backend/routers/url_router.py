import json
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import ScanHistory
from backend.services.url_service import analyze_url

router = APIRouter()


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


@router.post("/check")
async def check_url(request: URLRequest, db: Session = Depends(get_db)):
    try:
        result = await analyze_url(request.url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    scan = ScanHistory(scan_type="url", input_data=request.url.strip()[:500],
                       result=json.dumps(result), risk_level=result.get("risk_level", "unknown"))
    db.add(scan)
    db.commit()
    db.refresh(scan)
    result["scan_id"] = scan.id
    return result
