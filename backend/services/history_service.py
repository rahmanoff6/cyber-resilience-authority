"""Persistence of analysis results into scan_history (single place for all routers)."""
from __future__ import annotations

import copy
import json
from typing import Any

from sqlalchemy.orm import Session

from backend.models import ScanHistory

VALID_RISKS = {"high", "medium", "low", "unknown"}
# Large, derived payloads that are useful in the live response but should not bloat the database.
_STRIP_KEYS = (("ela", "ela_image_png_base64"),)


def storable(result: dict[str, Any]) -> dict[str, Any]:
    stored = copy.deepcopy(result)
    for parent, key in _STRIP_KEYS:
        if isinstance(stored.get(parent), dict) and key in stored[parent]:
            stored[parent][key] = None
            stored[parent]["image_omitted_from_history"] = True
    return stored


def record_scan(db: Session, scan_type: str, input_data: str, result: dict[str, Any]) -> int:
    risk = str(result.get("risk_level", "unknown")).lower()
    scan = ScanHistory(
        scan_type=scan_type,
        input_data=(input_data or "")[:500],
        result=json.dumps(storable(result), default=str),
        risk_level=risk if risk in VALID_RISKS else "unknown",
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan.id
