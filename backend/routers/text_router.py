import json
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import ScanHistory
from backend.services.text_service import analyze_text

router = APIRouter()


class TextRequest(BaseModel):
    text: str = Field(min_length=10, max_length=20000)


@router.post("/check")
async def check_text(request: TextRequest, db: Session = Depends(get_db)):
    if not request.text.strip():
        raise HTTPException(status_code=422, detail="Text cannot be blank")
    result = await analyze_text(request.text)
    scan = ScanHistory(scan_type="text", input_data=request.text[:200],
                       result=json.dumps(result), risk_level=result.get("risk_level", "unknown"))
    db.add(scan)
    db.commit()
    db.refresh(scan)
    result["scan_id"] = scan.id
    return result
