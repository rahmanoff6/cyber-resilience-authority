"""Multi-provider indicator lookup.

``lookup_indicator`` normalizes the indicator, refuses non-applicable (private/local)
indicators without any network traffic, queries every selected, configured provider
that supports the indicator type concurrently (``asyncio.gather``), each with its own
timeout and exception isolation, reuses cached results (10-minute TTL, keyed by
provider + normalized indicator), and correlates the results.

lookup_status:
    completed       at least one provider answered (completed or not_found)
    error           providers were queried but all of them failed / were rate limited
    not_configured  no configured provider supports the indicator type (nothing sent)
    not_applicable  private/local indicator, never sent to providers
    unsupported     the explicitly selected providers do not support this type (nothing sent)
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

import httpx

from backend.config import settings
from backend.http_client import async_client
from backend.services.threat_intel.cache import DEFAULT_TTL_SECONDS, TTLCache
from backend.services.threat_intel.correlation import TYPE_LABELS, correlate
from backend.services.threat_intel.indicators import Indicator, InvalidIndicator, normalize_indicator
from backend.services.threat_intel.providers import REGISTRY, resolve_provider_names
from backend.services.threat_intel.providers.base import ProviderResult, ThreatIntelProvider

logger = logging.getLogger("cybershield.threat_intel")

CACHE_TTL_SECONDS = DEFAULT_TTL_SECONDS
CACHEABLE_STATUSES = frozenset({"completed", "not_found"})
DEFAULT_CACHE = TTLCache(ttl_seconds=CACHE_TTL_SECONDS)
USER_AGENT = "CyberShield-ThreatIntel/1.0"
NOTE = ("Third-party reputation data. A clean or not-found result does not prove an indicator "
        "is safe, and a single listing can be a false positive.")


class UnknownProvider(ValueError):
    """A requested provider name is not known."""


def build_http_client(timeout: float | None = None) -> httpx.AsyncClient:
    return async_client(
        timeout=httpx.Timeout(timeout or settings.threat_intel_timeout),
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    )


def clear_cache() -> None:
    DEFAULT_CACHE.clear()


def _cache_key(provider: ThreatIntelProvider, indicator: Indicator) -> tuple[str, str, str]:
    return provider.name, indicator.type, indicator.value


def _failure(provider: ThreatIntelProvider, message: str) -> dict[str, Any]:
    return ProviderResult(provider=provider.name, display_name=provider.display_name,
                          status="error", error=message).to_dict()


async def _run_provider(provider: ThreatIntelProvider, indicator: Indicator,
                        client: httpx.AsyncClient, timeout: float) -> dict[str, Any]:
    """Run one provider with its own deadline; never raises."""
    try:
        result = await asyncio.wait_for(provider.lookup(indicator, client), timeout)
    except asyncio.TimeoutError:
        return _failure(provider, f"Timed out after {timeout:g}s")
    except Exception as exc:  # noqa: BLE001 - isolate provider failures
        logger.warning("Threat-intel provider %s failed: %s", provider.name, type(exc).__name__)
        return _failure(provider, f"Provider lookup failed ({type(exc).__name__})")
    if not isinstance(result, ProviderResult):
        return _failure(provider, "Provider returned an invalid result")
    return result.to_dict()


def overall_status(results: list[dict[str, Any]]) -> str:
    statuses = {result["status"] for result in results}
    if statuses & CACHEABLE_STATUSES:
        return "completed"
    if statuses & {"error", "rate_limited"}:
        return "error"
    if not statuses or "not_configured" in statuses:
        return "not_configured"
    return "unsupported"


def _message(status: str, indicator: Indicator, results: list[dict[str, Any]], correlation: dict[str, Any],
             registry: dict[str, ThreatIntelProvider]) -> str:
    label = TYPE_LABELS.get(indicator.type, "indicator")
    if status == "completed":
        return correlation["summary"]
    if status == "error":
        errors = "; ".join(f"{r.get('display_name') or r['provider']}: {r.get('error') or r['status']}"
                           for r in results if r["status"] in ("error", "rate_limited"))
        return f"All provider lookups failed ({errors})."
    if status == "not_configured":
        env_vars = sorted({p.key_env_var for p in registry.values() if p.supports(indicator) and p.key_env_var})
        hint = f" Set {' or '.join(env_vars)} to enable lookups." if env_vars else ""
        return (f"No configured threat-intelligence provider supports {label} lookups.{hint} "
                "No lookup was performed and the indicator was not sent anywhere.")
    return (f"None of the selected providers support {label} lookups. No lookup was performed "
            "and the indicator was not sent anywhere.")


async def lookup_indicator(
    raw: str,
    providers: list[str] | None = None,
    client: httpx.AsyncClient | None = None,
    *,
    registry: dict[str, ThreatIntelProvider] | None = None,
    cache: TTLCache | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Look up one indicator across providers.

    Raises ``InvalidIndicator`` for unparseable input and ``UnknownProvider`` for unknown
    provider names (both are ``ValueError``s). Never raises for provider failures.
    """
    indicator = normalize_indicator(raw)
    registry = REGISTRY if registry is None else registry
    try:
        names = resolve_provider_names(providers, registry)
    except ValueError as exc:
        raise UnknownProvider(str(exc)) from exc
    cache = DEFAULT_CACHE if cache is None else cache
    timeout = float(timeout or settings.threat_intel_timeout)
    looked_up_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    response: dict[str, Any] = {
        "indicator": indicator.value,
        "indicator_type": indicator.type,
        "indicator_subtype": indicator.subtype,
        "defanged_input": indicator.defanged_input,
    }
    if not indicator.applicable:
        correlation = correlate([], indicator.type)
        correlation["summary"] = "Not looked up: " + (indicator.reason or "indicator is not applicable.")
        return {**response, "lookup_status": "not_applicable", "reason": indicator.reason,
                "message": indicator.reason, "providers": [], "providers_contacted": [],
                "correlation": correlation, "looked_up_at": looked_up_at, "note": NOTE}

    explicit = providers is not None
    results: dict[str, dict[str, Any]] = {}
    to_query: list[ThreatIntelProvider] = []
    for name in names:
        provider = registry[name]
        if not provider.supports(indicator):
            if explicit:
                results[name] = provider.result(
                    "unsupported", error=f"{provider.display_name} does not support "
                                         f"{indicator.subtype or indicator.type} indicators").to_dict()
            continue
        if not provider.configured:
            results[name] = provider.result(
                "not_configured", error=f"Set {provider.key_env_var} to enable {provider.display_name}").to_dict()
            continue
        cached = cache.get(_cache_key(provider, indicator))
        if cached is not None:
            cached["cached"] = True
            results[name] = cached
            continue
        to_query.append(provider)

    if to_query:
        own_client = client is None
        http = build_http_client(timeout) if own_client else client
        try:
            outcomes = await asyncio.gather(
                *(_run_provider(p, indicator, http, timeout) for p in to_query), return_exceptions=True)
        finally:
            if own_client:
                await http.aclose()
        for provider, outcome in zip(to_query, outcomes):
            if isinstance(outcome, BaseException):  # defensive; _run_provider never raises
                outcome = _failure(provider, f"Provider lookup failed ({type(outcome).__name__})")
            results[provider.name] = outcome
            if outcome["status"] in CACHEABLE_STATUSES:
                cache.set(_cache_key(provider, indicator), outcome)

    ordered = [results[name] for name in names if name in results]
    status = overall_status(ordered)
    correlation = correlate(ordered, indicator.type)
    return {
        **response,
        "lookup_status": status,
        "reason": None,
        "message": _message(status, indicator, ordered, correlation, registry),
        "providers": ordered,
        "providers_contacted": [p.name for p in to_query],
        "correlation": correlation,
        "looked_up_at": looked_up_at,
        "note": NOTE,
    }


__all__ = ["lookup_indicator", "build_http_client", "clear_cache", "overall_status", "DEFAULT_CACHE",
           "CACHE_TTL_SECONDS", "InvalidIndicator", "UnknownProvider"]
