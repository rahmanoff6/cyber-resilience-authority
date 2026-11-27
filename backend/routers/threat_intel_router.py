"""Threat-intelligence API (mounted at ``/api/threat-intel``).

Indicators are sent to external providers only by ``POST /lookup``, only to providers
with a configured key, and never for private/local indicators. ``/status``, ``/geo``
and ``/observations`` are local-only.
"""
from __future__ import annotations

import json
import logging
from typing import Any, AsyncIterator

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import case, distinct, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import FeedSnapshot, IntelObservation, iso_utc, utcnow
from backend.services import threat_feeds
from backend.services.history_service import new_scan
from backend.services.threat_intel import PRIVACY_STATEMENT
from backend.services.threat_intel.indicators import INDICATOR_TYPES, InvalidIndicator
from backend.services.threat_intel.providers import REGISTRY, resolve_provider_names
from backend.services.threat_intel.service import (
    CACHE_TTL_SECONDS, UnknownProvider, build_http_client, lookup_indicator,
)

logger = logging.getLogger("cybershield.threat_intel")
router = APIRouter()

PERSISTED_LOOKUP_STATUSES = frozenset({"completed", "error"})
OBSERVED_PROVIDER_STATUSES = frozenset({"completed", "not_found"})
VERDICT_ORDER = ("unknown", "harmless", "suspicious", "malicious")
GEO_DATA_BASIS = ("Provider-reported country attribution for indicators you looked up in Cyber Resilience Authority. "
                  "Not global attack telemetry.")


class LookupRequest(BaseModel):
    indicator: str = Field(min_length=3, max_length=2048,
                           description="URL, domain, IPv4/IPv6 address or MD5/SHA-1/SHA-256 hash; "
                                       "defanged input (hxxp, [.]) is accepted")
    providers: list[str] | None = Field(default=None, max_length=10,
                                        description="Optional subset of providers (default: all configured)")

    @field_validator("providers")
    @classmethod
    def _known_providers(cls, value: list[str] | None) -> list[str] | None:
        if value is not None:
            resolve_provider_names(value)  # raises ValueError -> 422
        return value


async def get_http_client() -> AsyncIterator[httpx.AsyncClient]:
    """Shared outbound client for one request (overridden in tests with a MockTransport)."""
    client = build_http_client()
    try:
        yield client
    finally:
        await client.aclose()


# ── Status ──────────────────────────────────────────────────────────────────────
@router.get("/status")
async def threat_intel_status():
    providers = [provider.describe() for provider in REGISTRY.values()]
    configured = [p["name"] for p in providers if p["configured"]]
    return {
        "providers": providers,
        "configured": bool(configured),
        "configured_providers": configured,
        "supported_indicator_types": list(INDICATOR_TYPES),
        "cache_ttl_seconds": int(CACHE_TTL_SECONDS),
        "privacy": PRIVACY_STATEMENT,
    }


# ── Lookup ──────────────────────────────────────────────────────────────────────
def _observation_summary(result: dict[str, Any]) -> str:
    keys = ("display_name", "verdict", "harmless_count", "undetected_count", "score", "score_label",
            "tags", "first_seen", "last_seen", "reference_url", "details", "cached", "retrieved_at")
    return json.dumps({key: result.get(key) for key in keys}, default=str)[:20000]


def _persist(db: Session, result: dict[str, Any]) -> int:
    risk = result["correlation"]["risk_level"] if result["lookup_status"] == "completed" else "unknown"
    # Same validation as every other module (history_service); observations join the same transaction.
    scan = new_scan("ioc", result["indicator"], result, risk_level=risk or "unknown")
    db.add(scan)
    db.flush()
    for item in result["providers"]:
        if item.get("status") not in OBSERVED_PROVIDER_STATUSES:
            continue
        db.add(IntelObservation(
            scan_id=scan.id,
            indicator=result["indicator"][:2048],
            indicator_type=result["indicator_type"],
            provider=str(item["provider"])[:40],
            lookup_status=item["status"],
            verdict=item.get("verdict") or "unknown",
            malicious_count=item.get("malicious_count"),
            suspicious_count=item.get("suspicious_count"),
            country_code=item.get("country_code"),
            summary=_observation_summary(item),
        ))
    db.commit()
    return scan.id


@router.post("/lookup")
async def lookup_ioc(request: LookupRequest, db: Session = Depends(get_db),
                     client: httpx.AsyncClient = Depends(get_http_client)):
    try:
        result = await lookup_indicator(request.indicator, request.providers, client)
    except (InvalidIndicator, UnknownProvider) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scan_id = None
    if result["lookup_status"] in PERSISTED_LOOKUP_STATUSES:
        try:
            scan_id = _persist(db, result)
        except SQLAlchemyError as exc:
            db.rollback()
            logger.error("Could not store threat-intel lookup: %s", type(exc).__name__)
            result["persistence_error"] = "The lookup succeeded but could not be saved to history."
    return {**result, "scan_id": scan_id}


# ── Geo aggregation and observations (local data only) ─────────────────────────
def _is_flag(verdict: str):
    return func.sum(case((IntelObservation.verdict == verdict, 1), else_=0))


@router.get("/geo")
async def threat_intel_geo(db: Session = Depends(get_db)):
    country = IntelObservation.country_code
    severity = case(
        (IntelObservation.verdict == "malicious", 3),
        (IntelObservation.verdict == "suspicious", 2),
        (IntelObservation.verdict == "harmless", 1),
        else_=0,
    )
    rows = db.execute(
        select(
            country,
            func.count(IntelObservation.id),
            func.count(distinct(IntelObservation.indicator)),
            _is_flag("malicious"),
            _is_flag("suspicious"),
            _is_flag("harmless"),
            func.max(severity),
            func.max(IntelObservation.created_at),
        ).where(country.is_not(None)).group_by(country)
    ).all()
    provider_rows = db.execute(
        select(country, IntelObservation.provider).where(country.is_not(None))
        .group_by(country, IntelObservation.provider)
    ).all()
    providers_by_country: dict[str, list[str]] = {}
    for code, provider in provider_rows:
        providers_by_country.setdefault(code, []).append(provider)

    countries = []
    for code, observations, indicators, malicious, suspicious, harmless, max_severity, last_seen in rows:
        countries.append({
            "country_code": code,
            "observations": int(observations or 0),
            "indicators": int(indicators or 0),
            "malicious": int(malicious or 0),
            "suspicious": int(suspicious or 0),
            "harmless": int(harmless or 0),
            "max_verdict": VERDICT_ORDER[int(max_severity or 0)],
            "last_seen": iso_utc(last_seen) if hasattr(last_seen, "isoformat") else last_seen,
            "providers": sorted(providers_by_country.get(code, [])),
        })
    countries.sort(key=lambda item: (-item["observations"], item["country_code"]))

    total = db.execute(select(func.count(IntelObservation.id))).scalar_one()
    return {
        "countries": countries,
        "total_observations": int(total or 0),
        "geolocated_observations": sum(item["observations"] for item in countries),
        "generated_at": iso_utc(utcnow()),
        "data_basis": GEO_DATA_BASIS,
    }


# ── Public threat feeds (real data; refreshed only on request) ────────────────────
FEED_PRIVACY = ("Refreshing downloads three public lists (SANS DShield, Spamhaus ASN-DROP, CISA KEV) and the DB-IP "
                "country database. Nothing about you or your scans is sent; the sites only see an ordinary download.")
KEEP_SNAPSHOTS = 10


def _latest_snapshots(db: Session) -> dict[str, dict]:
    latest: dict[str, dict] = {}
    for source in threat_feeds.SOURCES:
        row = db.execute(select(FeedSnapshot).where(FeedSnapshot.source == source, FeedSnapshot.status == "completed")
                         .order_by(FeedSnapshot.fetched_at.desc(), FeedSnapshot.id.desc()).limit(1)).scalar_one_or_none()
        if row is not None:
            try:
                summary = json.loads(row.summary or "{}")
            except ValueError:
                continue
            latest[source] = {"status": "completed", "fetched_at": iso_utc(row.fetched_at), "summary": summary,
                              "origin": "refresh"}
    for source, snapshot in threat_feeds.load_seed().items():
        latest.setdefault(source, {**snapshot, "origin": "bundled snapshot"})
    return latest


def _last_errors(db: Session) -> dict[str, dict]:
    errors = {}
    for source in threat_feeds.SOURCES:
        row = db.execute(select(FeedSnapshot).where(FeedSnapshot.source == source)
                         .order_by(FeedSnapshot.fetched_at.desc(), FeedSnapshot.id.desc()).limit(1)).scalar_one_or_none()
        if row is not None and row.status != "completed":
            errors[source] = {"error": row.error, "at": iso_utc(row.fetched_at)}
    return errors


def _feeds_payload(db: Session) -> dict:
    latest, errors = _latest_snapshots(db), _last_errors(db)
    sources = {key: {**meta, **latest.get(key, {"status": "empty", "summary": None}),
                     "last_error": errors.get(key)} for key, meta in threat_feeds.SOURCES.items()}
    return {"sources": sources, "countries": threat_feeds.map_layer(latest), "privacy": FEED_PRIVACY,
            "data_basis": "Public threat feeds as published by their maintainers, with their retrieval time. "
                          "Country attribution: DB-IP for DShield sources, registered country for Spamhaus networks."}


@router.get("/feeds")
async def threat_feeds_view(db: Session = Depends(get_db)):
    return _feeds_payload(db)


@router.post("/feeds/refresh")
async def threat_feeds_refresh(db: Session = Depends(get_db)):
    results = await threat_feeds.refresh()
    for source, outcome in results.items():
        db.add(FeedSnapshot(source=source, status=outcome["status"], error=outcome["error"],
                            summary=json.dumps(outcome["summary"], default=str) if outcome["summary"] else None))
    db.commit()
    for source in threat_feeds.SOURCES:  # keep the table small
        old = db.execute(select(FeedSnapshot.id).where(FeedSnapshot.source == source)
                         .order_by(FeedSnapshot.fetched_at.desc(), FeedSnapshot.id.desc()).offset(KEEP_SNAPSHOTS)).scalars().all()
        if old:
            db.query(FeedSnapshot).filter(FeedSnapshot.id.in_(old)).delete(synchronize_session=False)
    db.commit()
    payload = _feeds_payload(db)
    payload["refresh"] = {source: {"status": r["status"], "error": r["error"]} for source, r in results.items()}
    return payload


@router.get("/observations")
async def threat_intel_observations(
    country: str | None = Query(None, min_length=2, max_length=2, pattern=r"^[A-Za-z]{2}$",
                                description="ISO 3166-1 alpha-2 country code"),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    stmt = select(IntelObservation).order_by(IntelObservation.created_at.desc(), IntelObservation.id.desc())
    if country:
        stmt = stmt.where(IntelObservation.country_code == country.upper())
    rows = db.execute(stmt.limit(limit)).scalars().all()
    return [{
        "id": row.id,
        "scan_id": row.scan_id,
        "indicator": row.indicator,
        "indicator_type": row.indicator_type,
        "provider": row.provider,
        "verdict": row.verdict,
        "malicious_count": row.malicious_count,
        "suspicious_count": row.suspicious_count,
        "country_code": row.country_code,
        "created_at": iso_utc(row.created_at),
    } for row in rows]
