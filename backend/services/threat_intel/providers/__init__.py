"""Threat-intelligence provider registry.

``REGISTRY`` maps provider name -> provider instance (keys read lazily from settings).
Tests replace entries (``monkeypatch.setitem(REGISTRY, "virustotal",
VirusTotalProvider(api_key="test"))``) or pass an explicit registry to the service.
"""
from __future__ import annotations

from backend.services.threat_intel.providers.abusech import MalwareBazaarProvider, URLhausProvider
from backend.services.threat_intel.providers.abuseipdb import AbuseIPDBProvider
from backend.services.threat_intel.providers.base import (
    STATUSES, VERDICT_RANK, VERDICTS, ProviderError, ProviderResult, ThreatIntelProvider,
)
from backend.services.threat_intel.providers.virustotal import VirusTotalProvider

# Request aliases that expand to several providers.
PROVIDER_ALIASES = {
    "abusech": ("urlhaus", "malwarebazaar"),
    "abuse.ch": ("urlhaus", "malwarebazaar"),
    "vt": ("virustotal",),
}


def build_default_registry() -> dict[str, ThreatIntelProvider]:
    providers = (VirusTotalProvider(), AbuseIPDBProvider(), URLhausProvider(), MalwareBazaarProvider())
    return {provider.name: provider for provider in providers}


REGISTRY: dict[str, ThreatIntelProvider] = build_default_registry()


def resolve_provider_names(names: list[str] | None, registry: dict[str, ThreatIntelProvider] | None = None) -> list[str]:
    """Validate requested provider names (case-insensitive, aliases allowed).

    Returns registry keys in registry order; raises ValueError naming unknown providers.
    """
    registry = REGISTRY if registry is None else registry
    if names is None:
        return list(registry)
    wanted: set[str] = set()
    unknown: list[str] = []
    for raw in names:
        key = str(raw).strip().lower()
        if key in registry:
            wanted.add(key)
        elif key in PROVIDER_ALIASES:
            wanted.update(name for name in PROVIDER_ALIASES[key] if name in registry)
        else:
            unknown.append(str(raw)[:40])
    if unknown:
        raise ValueError(f"Unknown provider(s): {', '.join(unknown)}. "
                         f"Valid providers: {', '.join(registry)}")
    if not wanted:
        raise ValueError("At least one provider must be selected")
    return [name for name in registry if name in wanted]


__all__ = [
    "REGISTRY", "PROVIDER_ALIASES", "STATUSES", "VERDICTS", "VERDICT_RANK", "ProviderError",
    "ProviderResult", "ThreatIntelProvider", "VirusTotalProvider", "AbuseIPDBProvider",
    "URLhausProvider", "MalwareBazaarProvider", "build_default_registry", "resolve_provider_names",
]
