import asyncio
import hashlib
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from backend import auth, native
from backend.config import settings
from backend.database import create_tables
from backend.http_client import ssl_context
from backend.routers import (auth_router, deepfake_router, evaluation_router, history_router, memory_router, ml_router,
                             ransomware_router, system_router, text_router, threat_intel_router, url_router)
from backend.security import SecurityMiddleware
from backend.services.ollama_service import check_ollama_status
from backend.version import APP_VERSION

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
# index.html links these with "?v=<token>"; the token changes whenever one of these files changes.
VERSIONED_ASSETS = ("js/app.js", "js/login.js", "js/i18n.js", "js/i18n-data.js", "js/i18n-engine.js", "css/style.css")
ASSET_VERSION_PLACEHOLDER = "__ASSET_VERSION__"


class RevalidatedStaticFiles(StaticFiles):
    """Static files that the browser must revalidate before reuse (a cheap 304 when unchanged).

    Without a Cache-Control header browsers cache these files heuristically, so after an update a
    normal reload could run the new index.html with an old app.js and style.css.
    """

    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "no-cache"
        return response


def asset_version() -> str:
    digest = hashlib.sha256(APP_VERSION.encode())
    for name in VERSIONED_ASSETS:
        try:
            info = (FRONTEND_DIR / name).stat()
        except OSError:
            continue
        digest.update(f"|{name}:{info.st_size}:{info.st_mtime_ns}".encode())
    return digest.hexdigest()[:12]


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_tables()
    # Build the shared TLS context in a worker thread now, so the first status check does not wait for it.
    asyncio.get_running_loop().run_in_executor(None, ssl_context)
    yield


app = FastAPI(
    title="Cyber Resilience Authority",
    description="Local-first AI-assisted cybersecurity triage and threat analysis platform.",
    version=APP_VERSION,
    lifespan=lifespan,
)

# Order: the last added middleware runs first. SecurityMiddleware must see every request.
app.add_middleware(GZipMiddleware, minimum_size=2048)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)
app.add_middleware(auth.AuthMiddleware)  # sign-in required, checked right after the security rules
app.add_middleware(SecurityMiddleware,
                   max_body_bytes=max(settings.max_video_bytes, settings.max_image_bytes,
                                      settings.max_ransomware_file_bytes) + 1024 * 1024)

app.include_router(auth_router.router, prefix="/api/auth", tags=["Sign in"])
app.include_router(url_router.router, prefix="/api/url", tags=["URL Check"])
app.include_router(text_router.router, prefix="/api/text", tags=["Text Analysis"])
app.include_router(deepfake_router.router, prefix="/api/deepfake", tags=["Deepfake"])
app.include_router(ransomware_router.router, prefix="/api/ransomware", tags=["Ransomware"])
app.include_router(history_router.router, prefix="/api/history", tags=["History"])
app.include_router(threat_intel_router.router, prefix="/api/threat-intel", tags=["Threat Intelligence"])
app.include_router(evaluation_router.router, prefix="/api/evaluation", tags=["Evaluation"])
app.include_router(memory_router.router, prefix="/api/memory", tags=["Memory forensics"])
app.include_router(ml_router.router, prefix="/api/ml", tags=["ML models"])
app.include_router(system_router.router, prefix="/api/system", tags=["System monitor"])


@app.get("/api/health", tags=["System"])
async def health():
    from backend.services.threat_intel.providers import REGISTRY  # local import: optional subsystem
    try:
        providers = [{"name": p.name, "configured": bool(p.configured)} for p in REGISTRY.values()]
    except Exception:  # noqa: BLE001 - health must not fail because of an optional subsystem
        providers = []
    native_status = native.all_status()
    return {
        "status": "ok",
        "application": "Cyber Resilience Authority",
        "version": app.version,
        "ai": await check_ollama_status(),
        "threat_intelligence": {"providers": providers,
                                "configured": any(p["configured"] for p in providers)},
        "capabilities": {"yara": native_status["yara"]["available"], "native": native_status},
        # The UI reads these so that its checks and labels always match the server's configuration.
        "limits": {"max_image_bytes": settings.max_image_bytes, "max_video_bytes": settings.max_video_bytes,
                   "max_sample_bytes": settings.max_ransomware_file_bytes},
    }


app.mount("/static", RevalidatedStaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/", include_in_schema=False)
def serve_index(request: Request):
    # The workspace for the signed-in owner, the sign-in page for everyone else.
    page = "index.html" if auth.sessions.get(request.cookies.get(auth.COOKIE)) else "login.html"
    html = (FRONTEND_DIR / page).read_text(encoding="utf-8")
    return HTMLResponse(html.replace(ASSET_VERSION_PLACEHOLDER, asset_version()),
                        headers={"Cache-Control": "no-store"})
