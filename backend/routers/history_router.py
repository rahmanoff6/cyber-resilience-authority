"""Scan history, aggregate statistics and trends, all computed from recorded scans only."""
import json
from datetime import date, datetime, time, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import ScanHistory, iso_utc, utcnow

router = APIRouter()
SCAN_TYPES = ("url", "text", "deepfake", "ransomware", "ransomware_file", "memory", "ioc")
VALID_TYPES = {"all", *SCAN_TYPES}
VALID_RISK_FILTERS = {"all", "high", "medium", "low", "unknown"}


def _decode(scan: ScanHistory) -> dict:
    try:
        return json.loads(scan.result) if scan.result else {}
    except (TypeError, json.JSONDecodeError):
        return {"error": "Stored result could not be decoded"}


_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _headline(result: dict) -> str | None:
    """Most severe verified finding (falls back to the first legacy indicator)."""
    findings = [f for f in result.get("findings") or [] if isinstance(f, dict) and f.get("verified", True)
                and f.get("severity") != "info"]
    if findings:
        return min(findings, key=lambda f: _SEVERITY_ORDER.get(f.get("severity"), 9)).get("title")
    correlation = result.get("correlation") if isinstance(result.get("correlation"), dict) else {}
    if correlation.get("summary"):
        return correlation["summary"]
    return (result.get("indicators") or [None])[0]


def _summary(scan: ScanHistory, result: dict) -> dict:
    ai = result.get("ai") if isinstance(result.get("ai"), dict) else {}
    return {
        "id": scan.id, "scan_type": scan.scan_type, "input_data": scan.input_data,
        "risk_level": scan.risk_level or "unknown", "created_at": iso_utc(scan.created_at),
        "analysis_status": result.get("analysis_status"), "analysis_method": result.get("analysis_method"),
        "ai_used": ai.get("used"), "indicator_count": len(result.get("indicators") or []),
        "headline": _headline(result),
    }


@router.get("/")
async def get_history(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=100_000),
                      scan_type: str = Query("all"), risk_level: str = Query("all"),
                      include_result: bool = Query(True), db: Session = Depends(get_db)):
    if scan_type not in VALID_TYPES:
        raise HTTPException(status_code=422, detail="Unsupported scan_type")
    if risk_level not in VALID_RISK_FILTERS:
        raise HTTPException(status_code=422, detail="Unsupported risk_level")
    query = db.query(ScanHistory)
    if scan_type != "all":
        query = query.filter(ScanHistory.scan_type == scan_type)
    if risk_level != "all":
        query = query.filter(ScanHistory.risk_level == risk_level)
    scans = query.order_by(ScanHistory.id.desc()).offset(offset).limit(limit).all()
    output = []
    for scan in scans:
        result = _decode(scan)
        item = _summary(scan, result)
        if include_result:
            item["result"] = result
        output.append(item)
    return output


@router.get("/stats")
async def get_stats(db: Session = Depends(get_db)):
    total = db.query(func.count(ScanHistory.id)).scalar() or 0
    by_risk = dict(db.query(ScanHistory.risk_level, func.count(ScanHistory.id)).group_by(ScanHistory.risk_level).all())
    by_type_raw = dict(db.query(ScanHistory.scan_type, func.count(ScanHistory.id)).group_by(ScanHistory.scan_type).all())
    high, medium, low = (int(by_risk.get(level, 0)) for level in ("high", "medium", "low"))
    first, last = db.query(func.min(ScanHistory.created_at), func.max(ScanHistory.created_at)).one()
    return {
        "total_scans": total, "high_risk": high, "medium_risk": medium, "low_risk": low,
        "unclassified": total - high - medium - low,
        "by_type": {kind: int(by_type_raw.get(kind, 0)) for kind in SCAN_TYPES},
        "first_scan_at": iso_utc(first), "last_scan_at": iso_utc(last),
        "data_basis": "Counts of analyses recorded in this Cyber Resilience Authority installation's local database.",
    }


@router.get("/timeline")
async def get_timeline(days: int = Query(30, ge=1, le=365), db: Session = Depends(get_db)):
    """Daily scan counts by risk level (UTC days), zero-filled so charts show real gaps."""
    today = utcnow().date()
    start = today - timedelta(days=days - 1)
    day = func.date(ScanHistory.created_at)
    rows = (db.query(day, ScanHistory.risk_level, func.count(ScanHistory.id))
            .filter(ScanHistory.created_at >= datetime.combine(start, time.min))
            .group_by(day, ScanHistory.risk_level).all())
    series = {(start + timedelta(days=i)).isoformat(): {"high": 0, "medium": 0, "low": 0, "unknown": 0}
              for i in range(days)}
    for row_day, risk, count in rows:
        key = row_day if isinstance(row_day, str) else (row_day.isoformat() if isinstance(row_day, date) else None)
        if key in series:
            bucket = risk if risk in ("high", "medium", "low") else "unknown"
            series[key][bucket] += int(count)
    return {"days": days, "timezone": "UTC",
            "series": [{"date": key, **counts, "total": sum(counts.values())} for key, counts in series.items()]}


@router.get("/{scan_id}")
async def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(ScanHistory, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    result = _decode(scan)
    return {**_summary(scan, result), "result": result}


@router.delete("/{scan_id}")
async def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(ScanHistory, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.delete(scan)
    db.commit()
    return {"message": "Deleted", "id": scan_id}
