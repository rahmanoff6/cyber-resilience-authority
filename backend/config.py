"""Central application configuration (environment-variable driven).

Values are read from the process environment, optionally pre-populated from a
project-root ``.env`` file (real environment variables always win).
"""
import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_local_env() -> None:
    """Load simple KEY=VALUE entries from project .env without an extra dependency."""
    env_file = PROJECT_ROOT / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


_load_local_env()


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    # Local AI
    ollama_base_url: str = os.getenv("CYBERSHIELD_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    ollama_model: str = os.getenv("CYBERSHIELD_OLLAMA_MODEL", "gemma3:4b")
    ollama_timeout: float = float(os.getenv("CYBERSHIELD_OLLAMA_TIMEOUT", "120"))

    # HTTP surface
    cors_origins: tuple[str, ...] = tuple(_csv(os.getenv(
        "CYBERSHIELD_CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000")))
    # Host-header allowlist (DNS-rebinding protection). The test suite adds "testserver" through
    # the environment (tests/conftest.py); it is not accepted by default.
    # CYBERSHIELD_EXTRA_HOSTS adds to the list (scripts/serve.py puts this computer's Wi-Fi address there).
    allowed_hosts: tuple[str, ...] = tuple(_csv(os.getenv(
        "CYBERSHIELD_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]")) + _csv(os.getenv("CYBERSHIELD_EXTRA_HOSTS", "")))
    # Requests from non-loopback clients are refused unless explicitly allowed.
    allow_remote_clients: bool = _bool("CYBERSHIELD_ALLOW_REMOTE", False)
    # Analysis requests per client per minute (0 disables the limiter).
    rate_limit_per_minute: int = _int("CYBERSHIELD_RATE_LIMIT_PER_MINUTE", 60)

    # Upload limits
    max_image_bytes: int = _int("CYBERSHIELD_MAX_IMAGE_BYTES", 25 * 1024 * 1024)
    max_video_bytes: int = _int("CYBERSHIELD_MAX_VIDEO_BYTES", 100 * 1024 * 1024)
    max_ransomware_file_bytes: int = _int("CYBERSHIELD_MAX_SAMPLE_BYTES", 25 * 1024 * 1024)
    max_image_pixels: int = _int("CYBERSHIELD_MAX_IMAGE_PIXELS", 60_000_000)

    # Optional external threat intelligence (disabled unless a key is set)
    virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    abuseipdb_api_key: str = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    abusech_auth_key: str = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    threat_intel_timeout: float = float(os.getenv("CYBERSHIELD_TI_TIMEOUT", "15"))

    # Paths
    evaluation_results_dir: Path = field(default_factory=lambda: Path(os.getenv(
        "CYBERSHIELD_EVALUATION_DIR", str(PROJECT_ROOT / "evaluation" / "results"))))
    yara_rules_dir: Path = field(default_factory=lambda: Path(os.getenv(
        "CYBERSHIELD_YARA_RULES_DIR", str(PROJECT_ROOT / "backend" / "yara_rules"))))
    # Downloaded reference data (DB-IP country database for threat feeds). Not part of the source tree.
    data_dir: Path = field(default_factory=lambda: Path(os.getenv(
        "CYBERSHIELD_DATA_DIR", str(PROJECT_ROOT / "data"))))


settings = Settings()
