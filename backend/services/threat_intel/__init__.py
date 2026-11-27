"""Threat-intelligence layer: indicator normalization, providers, correlation, lookup service.

Indicators are only ever sent to external providers by an explicit
``lookup_indicator`` call, only to providers with a configured key, and never when the
indicator is private/local (see ``indicators.py``).
"""
from backend.services.threat_intel.correlation import correlate
from backend.services.threat_intel.indicators import Indicator, InvalidIndicator, normalize_indicator, refang
from backend.services.threat_intel.providers import REGISTRY, resolve_provider_names
from backend.services.threat_intel.service import (
    DEFAULT_CACHE, UnknownProvider, build_http_client, clear_cache, lookup_indicator,
)

PRIVACY_STATEMENT = (
    "Indicators are sent to external threat-intelligence providers only when you explicitly run "
    "a lookup, and only to providers that have an API key configured. Private, loopback, "
    "link-local and other non-public IP addresses and local-only host names (localhost, *.local, "
    "*.internal, ...) are never sent. URL fragments are stripped before lookup; the rest of a URL "
    "(including any user name, password or query string in it) is sent as entered, because "
    "providers match URLs exactly. Results are cached "
    "in memory for 10 minutes and stored only in the local Cyber Resilience Authority database. Nothing is "
    "submitted or uploaded to providers (read-only queries; files are never uploaded)."
)

__all__ = [
    "Indicator", "InvalidIndicator", "UnknownProvider", "normalize_indicator", "refang", "correlate",
    "lookup_indicator", "build_http_client", "clear_cache", "DEFAULT_CACHE", "REGISTRY",
    "resolve_provider_names", "PRIVACY_STATEMENT",
]
