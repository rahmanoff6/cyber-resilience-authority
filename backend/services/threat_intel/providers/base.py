"""Provider abstraction shared by every threat-intelligence source.

A provider:

* declares ``name`` (stable key used in API requests and the database),
  ``display_name``, ``supported_types`` (indicator types), optionally
  ``supported_hash_types``, a ``privacy_note`` and a ``documentation_url``;
* reads its API key through ``api_key()``, by default from ``backend.config.settings``
  via ``key_setting``, or from a constructor argument (a string or a zero-argument
  callable) so tests can inject keys without touching the frozen settings object;
* implements ``_lookup(indicator, client, api_key)`` using the *injected*
  ``httpx.AsyncClient`` (tests pass a client backed by ``httpx.MockTransport``).

``lookup()`` wraps ``_lookup`` with the configured/supported checks and converts every
failure into a :class:`ProviderResult` with a short error string. API keys are passed
to ``_lookup`` as an argument, never stored in results, and redacted from any error
text as a last line of defence. Raw upstream bodies are never copied into errors.
"""
from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

import httpx

from backend.config import settings
from backend.services.threat_intel.indicators import Indicator

logger = logging.getLogger("cybershield.threat_intel")

STATUSES = ("completed", "not_found", "not_configured", "unsupported", "rate_limited", "error")
VERDICTS = ("malicious", "suspicious", "harmless", "unknown")
VERDICT_RANK = {"unknown": 0, "harmless": 1, "suspicious": 2, "malicious": 3}

_COUNTRY_RE = re.compile(r"[A-Z]{2}")
_MAX_TAGS = 20
_MAX_TEXT = 200

KeySource = str | Callable[[], str | None] | None


@dataclass
class ProviderResult:
    """Normalized result of one provider lookup (see module docstring of the package)."""
    provider: str
    status: str
    display_name: str | None = None
    verdict: str = "unknown"
    malicious_count: int | None = None
    suspicious_count: int | None = None
    harmless_count: int | None = None
    undetected_count: int | None = None
    score: float | int | None = None      # provider-native score (see score_label)
    score_label: str | None = None
    country_code: str | None = None       # ISO 3166-1 alpha-2, only when the provider reported it
    tags: list[str] = field(default_factory=list)
    first_seen: str | None = None         # ISO-8601 UTC
    last_seen: str | None = None          # ISO-8601 UTC
    reference_url: str | None = None      # provider web UI link
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    cached: bool = False
    retrieved_at: str | None = None

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"invalid provider status {self.status!r}")
        if self.verdict not in VERDICTS:
            raise ValueError(f"invalid verdict {self.verdict!r}")
        self.country_code = clean_country(self.country_code)
        self.tags = clean_tags(self.tags)
        if self.retrieved_at is None:
            self.retrieved_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ProviderError(Exception):
    """Expected provider failure with a safe, short message (no keys, no upstream bodies)."""

    def __init__(self, message: str, status: str = "error"):
        super().__init__(message)
        self.message = message
        self.status = status


# ── Normalization helpers ─────────────────────────────────────────────────────
def clean_country(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip().upper()
    return value if _COUNTRY_RE.fullmatch(value) else None


def clean_text(value: Any, limit: int = _MAX_TEXT) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text[:limit] if text else None


def clean_tags(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple, set)):
        return []
    tags = []
    for value in values:
        text = clean_text(value, 64)
        if text and text not in tags:
            tags.append(text)
    return tags[:_MAX_TAGS]


def as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in {"true", "false"}:
        return value.lower() == "true"
    if isinstance(value, int):
        return bool(value)
    return None


def iso_from_unix(value: Any) -> str | None:
    seconds = as_int(value)
    if seconds is None or seconds <= 0:
        return None
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def iso_from_text(value: Any) -> str | None:
    """Parse provider timestamps such as '2019-01-19 06:58:07 UTC' or ISO strings."""
    text = clean_text(value, 64)
    if not text:
        return None
    candidate = text.replace(" UTC", "").replace("Z", "+00:00").strip()
    for parser in (datetime.fromisoformat,
                   lambda s: datetime.strptime(s, "%Y-%m-%d %H:%M:%S"),
                   lambda s: datetime.strptime(s, "%Y-%m-%d")):
        try:
            parsed = parser(candidate)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    return None


def safe_reference(url: Any, allowed_prefix: str) -> str | None:
    """Only pass through provider links that point at the provider's own HTTPS site."""
    if isinstance(url, str) and url.startswith(allowed_prefix) and len(url) <= 500 \
            and not re.search(r"[\s\"'<>]", url):
        return url
    return None


def redact(text: str, secret: str | None) -> str:
    if secret and secret in text:
        text = text.replace(secret, "[redacted]")
    return text


# ── Provider base class ───────────────────────────────────────────────────────
class ThreatIntelProvider:
    name: str = ""
    display_name: str = ""
    supported_types: frozenset[str] = frozenset()
    supported_hash_types: frozenset[str] = frozenset({"md5", "sha1", "sha256"})
    privacy_note: str = ""
    documentation_url: str | None = None
    key_setting: str = ""        # attribute on backend.config.settings
    key_env_var: str = ""        # shown in "not configured" messages

    def __init__(self, api_key: KeySource = None):
        self._key_source = api_key

    # Key handling ------------------------------------------------------------------
    def api_key(self) -> str:
        source = self._key_source
        if source is None:
            value = getattr(settings, self.key_setting, "") if self.key_setting else ""
        elif callable(source):
            value = source()
        else:
            value = source
        return (value or "").strip()

    @property
    def configured(self) -> bool:
        return bool(self.api_key())

    # Capability ---------------------------------------------------------------------
    def supports(self, indicator: Indicator) -> bool:
        if indicator.type not in self.supported_types:
            return False
        if indicator.type == "file_hash":
            return indicator.subtype in self.supported_hash_types
        return True

    def describe(self) -> dict[str, Any]:
        info = {
            "name": self.name,
            "display_name": self.display_name,
            "configured": self.configured,
            "supported_types": sorted(self.supported_types),
            "privacy_note": self.privacy_note,
            "key_env_var": self.key_env_var,
            "documentation_url": self.documentation_url,
        }
        if "file_hash" in self.supported_types:
            info["supported_hash_types"] = sorted(self.supported_hash_types)
        return info

    def result(self, status: str, **fields: Any) -> ProviderResult:
        return ProviderResult(provider=self.name, display_name=self.display_name, status=status, **fields)

    # Lookup -------------------------------------------------------------------------
    async def lookup(self, indicator: Indicator, client: httpx.AsyncClient) -> ProviderResult:
        if not indicator.applicable:
            return self.result("unsupported", error="Indicator is not applicable for external lookup")
        if not self.supports(indicator):
            label = indicator.subtype or indicator.type
            return self.result("unsupported", error=f"{self.display_name} does not support {label} indicators")
        key = self.api_key()
        if not key:
            return self.result("not_configured", error=f"Set {self.key_env_var} to enable {self.display_name}")
        try:
            return await self._lookup(indicator, client, key)
        except ProviderError as exc:
            return self.result(exc.status, error=redact(exc.message, key)[:_MAX_TEXT])
        except httpx.TimeoutException:
            return self.result("error", error="Request timed out")
        except httpx.HTTPError as exc:
            return self.result("error", error=f"Network error ({type(exc).__name__})")
        except (KeyError, TypeError, ValueError, AttributeError):
            logger.warning("%s returned a response that could not be parsed", self.name)
            return self.result("error", error="Unexpected response format from provider")
        except Exception as exc:  # noqa: BLE001 - one provider must never break a lookup
            logger.warning("%s lookup failed with %s", self.name, type(exc).__name__)
            return self.result("error", error=f"Provider lookup failed ({type(exc).__name__})")

    async def _lookup(self, indicator: Indicator, client: httpx.AsyncClient, api_key: str) -> ProviderResult:
        raise NotImplementedError

    # HTTP helpers -------------------------------------------------------------------
    def check_http_status(self, response: httpx.Response) -> None:
        """Map non-success HTTP statuses to ProviderError (404 is left to the caller)."""
        code = response.status_code
        if code == 429:
            raise ProviderError(f"{self.display_name} rate limit or quota reached", status="rate_limited")
        if code in (401, 403):
            raise ProviderError(f"{self.display_name} rejected the API key (HTTP {code})")
        if code >= 400:
            raise ProviderError(f"{self.display_name} returned HTTP {code}")

    @staticmethod
    def json_body(response: httpx.Response) -> dict[str, Any]:
        try:
            body = response.json()
        except ValueError as exc:
            raise ProviderError("Provider returned a non-JSON response") from exc
        if not isinstance(body, dict):
            raise ProviderError("Provider returned an unexpected JSON structure")
        return body
