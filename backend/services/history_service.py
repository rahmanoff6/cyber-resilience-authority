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


def new_scan(scan_type: str, input_data: str, result: dict[str, Any], *, risk_level: str | None = None) -> ScanHistory:
    """Build a validated ScanHistory row (not yet added to a session).

    ``risk_level`` overrides ``result["risk_level"]`` for results that keep their risk elsewhere
    (threat-intelligence lookups store the correlation risk).
    """
    risk = str(risk_level if risk_level is not None else result.get("risk_level", "unknown")).lower()
    return ScanHistory(
        scan_type=scan_type,
        input_data=(input_data or "")[:500],
        result=json.dumps(storable(result), default=str),
        risk_level=risk if risk in VALID_RISKS else "unknown",
    )


def record_scan(db: Session, scan_type: str, input_data: str, result: dict[str, Any]) -> int:
    scan = new_scan(scan_type, input_data, result)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan.id
