import json
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import ScanHistory

router = APIRouter()
VALID_TYPES = {"all", "url", "text", "deepfake", "ransomware", "ransomware_file"}


@router.get("/")
async def get_history(limit: int = Query(50, ge=1, le=200), scan_type: str = Query("all"), db: Session = Depends(get_db)):
    if scan_type not in VALID_TYPES:
        raise HTTPException(status_code=422, detail="Unsupported scan_type")
    query = db.query(ScanHistory)
    if scan_type != "all":
        query = query.filter(ScanHistory.scan_type == scan_type)
    scans = query.order_by(ScanHistory.created_at.desc()).limit(limit).all()
    output = []
    for scan in scans:
        try:
            result = json.loads(scan.result)
        except (TypeError, json.JSONDecodeError):
            result = {"error": "Stored result could not be decoded"}
        output.append({"id": scan.id, "scan_type": scan.scan_type, "input_data": scan.input_data,
                       "result": result, "risk_level": scan.risk_level,
                       "created_at": scan.created_at.isoformat() if scan.created_at else None})
    return output


@router.get("/stats")
async def get_stats(db: Session = Depends(get_db)):
    total = db.query(ScanHistory).count()
    high = db.query(ScanHistory).filter(ScanHistory.risk_level == "high").count()
    medium = db.query(ScanHistory).filter(ScanHistory.risk_level == "medium").count()
    low = db.query(ScanHistory).filter(ScanHistory.risk_level == "low").count()
    by_type = {kind: db.query(ScanHistory).filter(ScanHistory.scan_type == kind).count()
               for kind in ("url", "text", "deepfake", "ransomware", "ransomware_file")}
    return {"total_scans": total, "high_risk": high, "medium_risk": medium,
            "low_risk": low, "unclassified": total - high - medium - low, "by_type": by_type}


@router.delete("/{scan_id}")
async def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanHistory).filter(ScanHistory.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.delete(scan)
    db.commit()
    return {"message": "Deleted"}
