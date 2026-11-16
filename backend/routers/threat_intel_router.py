"""Optional VirusTotal IOC enrichment. No data is sent unless the endpoint is called and a key is configured."""
import base64
import ipaddress
import re
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from backend.config import settings

router = APIRouter()


class IOCRequest(BaseModel):
    indicator: str = Field(min_length=3, max_length=2048)


def classify_ioc(value: str) -> tuple[str, str]:
    value = value.strip()
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", value):
        return "file_hash", value.lower()
    try:
        return "ip_address", str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if "://" in value:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Only valid HTTP/HTTPS URLs can be looked up")
        return "url", value
    if re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}", value):
        return "domain", value.lower()
    raise ValueError("Indicator must be a URL, domain, IP address, or MD5/SHA1/SHA256 hash")


@router.get("/status")
async def threat_intel_status():
    return {"provider": "VirusTotal", "configured": bool(settings.virustotal_api_key),
            "privacy": "IOC values are sent to VirusTotal only when /lookup is explicitly called and an API key is configured."}


@router.post("/lookup")
async def lookup_ioc(request: IOCRequest):
    try:
        ioc_type, normalized = classify_ioc(request.indicator)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not settings.virustotal_api_key:
        return {"indicator": normalized, "indicator_type": ioc_type, "lookup_status": "not_configured",
                "provider": "VirusTotal", "message": "Set VIRUSTOTAL_API_KEY in your environment to enable external IOC enrichment. No lookup was performed."}

    if ioc_type == "url":
        resource = "urls/" + base64.urlsafe_b64encode(normalized.encode()).decode().rstrip("=")
    elif ioc_type == "domain":
        resource = f"domains/{normalized}"
    elif ioc_type == "ip_address":
        resource = f"ip_addresses/{normalized}"
    else:
        resource = f"files/{normalized}"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(f"https://www.virustotal.com/api/v3/{resource}",
                                        headers={"x-apikey": settings.virustotal_api_key})
        if response.status_code == 404:
            return {"indicator": normalized, "indicator_type": ioc_type, "lookup_status": "not_found", "provider": "VirusTotal"}
        if response.status_code == 429:
            raise HTTPException(status_code=429, detail="VirusTotal rate limit reached")
        response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        return {
            "indicator": normalized,
            "indicator_type": ioc_type,
            "lookup_status": "completed",
            "provider": "VirusTotal",
            "reputation": attributes.get("reputation"),
            "last_analysis_stats": stats,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "last_analysis_date": attributes.get("last_analysis_date"),
            "note": "Multi-engine reputation data; not a definitive verdict. Respect provider rate limits and terms."
        }
    except HTTPException:
        raise
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=502, detail=f"VirusTotal returned HTTP {exc.response.status_code}") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="VirusTotal lookup failed") from exc
