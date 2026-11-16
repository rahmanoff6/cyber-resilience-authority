import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from backend.config import settings
from backend.database import create_tables
from backend.services.ollama_service import check_ollama_status
from backend.routers import url_router, text_router, deepfake_router, history_router, ransomware_router, threat_intel_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_tables()
    yield


app = FastAPI(
    title="CyberShield",
    description="Local-first AI-assisted cybersecurity triage and threat analysis platform.",
    version="3.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https://*.basemaps.cartocdn.com; style-src 'self' 'unsafe-inline' https://unpkg.com; script-src 'self' 'unsafe-inline' https://unpkg.com; connect-src 'self' https://raw.githubusercontent.com https://*.basemaps.cartocdn.com")
    return response


app.include_router(url_router.router, prefix="/api/url", tags=["URL Check"])
app.include_router(text_router.router, prefix="/api/text", tags=["Text Analysis"])
app.include_router(deepfake_router.router, prefix="/api/deepfake", tags=["Deepfake"])
app.include_router(ransomware_router.router, prefix="/api/ransomware", tags=["Ransomware"])
app.include_router(history_router.router, prefix="/api/history", tags=["History"])
app.include_router(threat_intel_router.router, prefix="/api/threat-intel", tags=["Threat Intelligence"])


@app.get("/api/health", tags=["System"])
async def health():
    ollama = await check_ollama_status()
    return {
        "status": "ok",
        "application": "CyberShield",
        "version": app.version,
        "ai": ollama,
        "threat_intelligence": {"provider": "VirusTotal", "configured": bool(settings.virustotal_api_key)},
    }


FRONTEND_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend")
app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/")
async def serve_index():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))
