from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.services.history_service import record_scan
from backend.services.text_service import analyze_text

router = APIRouter()


class TextRequest(BaseModel):
    text: str = Field(min_length=10, max_length=20000)
    use_ai: bool = True


@router.post("/check")
async def check_text(request: TextRequest, db: Session = Depends(get_db)):
    if not request.text.strip():
        raise HTTPException(status_code=422, detail="Text cannot be blank")
    result = await analyze_text(request.text, use_ai=request.use_ai)
    result["scan_id"] = record_scan(db, "text", request.text[:200], result)
    return result
