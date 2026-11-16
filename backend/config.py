"""Central application configuration (environment-variable driven)."""
import os
from dataclasses import dataclass
from pathlib import Path


def _load_local_env() -> None:
    """Load simple KEY=VALUE entries from project .env without an extra dependency."""
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"\'") )


_load_local_env()


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    ollama_base_url: str = os.getenv("CYBERSHIELD_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    ollama_model: str = os.getenv("CYBERSHIELD_OLLAMA_MODEL", "gemma3:4b")
    ollama_timeout: float = float(os.getenv("CYBERSHIELD_OLLAMA_TIMEOUT", "120"))
    cors_origins: tuple[str, ...] = tuple(_csv(os.getenv(
        "CYBERSHIELD_CORS_ORIGINS",
        "http://localhost:8000,http://127.0.0.1:8000"
    )))
    max_image_bytes: int = int(os.getenv("CYBERSHIELD_MAX_IMAGE_BYTES", str(25 * 1024 * 1024)))
    max_video_bytes: int = int(os.getenv("CYBERSHIELD_MAX_VIDEO_BYTES", str(100 * 1024 * 1024)))
    max_ransomware_file_bytes: int = int(os.getenv("CYBERSHIELD_MAX_SAMPLE_BYTES", str(25 * 1024 * 1024)))
    virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()


settings = Settings()
