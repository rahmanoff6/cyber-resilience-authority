from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.services.history_service import record_scan
from backend.services.url_service import analyze_url

router = APIRouter()


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    use_ai: bool = True
    # Opt-in: download the page once and look up the domain over RDAP (contacts the site and its registry).
    deep_scan: bool = False


@router.post("/check")
async def check_url(request: URLRequest, db: Session = Depends(get_db)):
    try:
        result = await analyze_url(request.url, use_ai=request.use_ai, deep_scan_enabled=request.deep_scan)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    result["scan_id"] = record_scan(db, "url", result["url"]["normalized"], result)
    return result
