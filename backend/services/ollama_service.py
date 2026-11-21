"""Reliable Ollama client: bounded timeouts, schema-constrained JSON output, strict parsing.

Design notes
------------
* Instructions travel in the ``system`` message; untrusted input travels in the
  ``user`` message inside neutralized delimiters. This keeps "ignore previous
  instructions" text in a submitted email from being mixed with our instructions.
* When a JSON schema is supplied it is passed as Ollama's ``format`` parameter
  (structured outputs, Ollama >= 0.5; Gemma 3 itself requires >= 0.6), which constrains
  decoding to the schema. The response is still validated afterwards.
* A malformed/invalid response is retried once. Connection failures are not retried:
  the analyzers fall back to deterministic checks and label the result ``degraded``.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any

import httpx

from backend.config import settings
from backend.http_client import async_client

logger = logging.getLogger("cybershield.ai")


class OllamaError(RuntimeError):
    """Base class for Ollama communication or response failures."""


class OllamaUnavailable(OllamaError):
    pass


class OllamaInvalidResponse(OllamaError):
    pass


def ai_status_from_exception(exc: BaseException) -> str:
    if isinstance(exc, OllamaUnavailable):
        return "unavailable"
    if isinstance(exc, (OllamaInvalidResponse, ValueError)):
        return "invalid_response"
    return "error"


_DELIMITER = re.compile(r"</?\s*(evidence|message|url|untrusted_input)\s*>", re.IGNORECASE)


def neutralize(text: str) -> str:
    """Break any delimiter tags inside untrusted input so it cannot close our data block."""
    return _DELIMITER.sub(lambda m: m.group(0).replace("<", "‹").replace(">", "›"), text)


def _extract_json(content: str) -> dict[str, Any]:
    if not isinstance(content, str) or not content.strip():
        raise OllamaInvalidResponse("Ollama returned an empty response")
    try:
        value = json.loads(content)
    except json.JSONDecodeError:
        # Permit a fenced or prefaced JSON object, but never silently accept prose.
        match = re.search(r"\{[\s\S]*\}", content)
        if not match:
            raise OllamaInvalidResponse("Ollama response did not contain a JSON object")
        try:
            value = json.loads(match.group(0))
        except json.JSONDecodeError as exc:
            raise OllamaInvalidResponse("Ollama returned malformed JSON") from exc
    if not isinstance(value, dict):
        raise OllamaInvalidResponse("Ollama JSON response must be an object")
    return value


async def _chat(payload: dict, timeout: float | None = None) -> dict[str, Any]:
    try:
        async with async_client(timeout=timeout or settings.ollama_timeout) as client:
            response = await client.post(f"{settings.ollama_base_url}/api/chat", json=payload)
            response.raise_for_status()
            body = response.json()
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        raise OllamaUnavailable(
            f"Cannot connect to Ollama at {settings.ollama_base_url}. Start Ollama and verify the configured model."
        ) from exc
    except httpx.TimeoutException as exc:
        raise OllamaUnavailable("Ollama analysis timed out") from exc
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        hint = " (is the model installed? run: ollama pull " + settings.ollama_model + ")" if status == 404 else ""
        raise OllamaUnavailable(f"Ollama returned HTTP {status}{hint}") from exc
    except httpx.HTTPError as exc:
        raise OllamaUnavailable(f"Ollama request failed: {type(exc).__name__}") from exc
    except (ValueError, KeyError) as exc:
        raise OllamaInvalidResponse("Ollama returned an unexpected response structure") from exc

    message = body.get("message") if isinstance(body, dict) else None
    return _extract_json((message or {}).get("content", ""))


def _build_payload(prompt: str, *, system: str | None, schema: dict | None, images: list[str] | None) -> dict:
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    user: dict[str, Any] = {"role": "user", "content": prompt}
    if images:
        user["images"] = images
    messages.append(user)
    return {
        "model": settings.ollama_model,
        "messages": messages,
        "stream": False,
        "format": schema or "json",
        "options": {"temperature": 0.1, "seed": 7},
    }


async def _chat_with_retry(payload: dict, timeout: float | None, attempts: int = 2) -> dict[str, Any]:
    last: OllamaInvalidResponse | None = None
    for attempt in range(1, attempts + 1):
        try:
            result = await _chat(payload, timeout)
            result["_attempts"] = attempt
            return result
        except OllamaInvalidResponse as exc:
            last = exc
            logger.warning("Invalid model response (attempt %s/%s): %s", attempt, attempts, exc)
    assert last is not None
    raise last


async def analyze_text_with_ollama(prompt: str, *, system: str | None = None,
                                   schema: dict | None = None) -> dict[str, Any]:
    """Run a text prompt and return the parsed JSON object (key ``_attempts`` added)."""
    return await _chat_with_retry(_build_payload(prompt, system=system, schema=schema, images=None),
                                  timeout=None)


async def analyze_image_with_ollama(prompt: str, image_base64: str, *, system: str | None = None,
                                    schema: dict | None = None) -> dict[str, Any]:
    return await _chat_with_retry(
        _build_payload(prompt, system=system, schema=schema, images=[image_base64]),
        timeout=max(settings.ollama_timeout, 180.0),
    )


def verdict_schema(verdict_key: str, *, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """JSON schema used to constrain the model to the structured indicator format."""
    properties: dict[str, Any] = {
        verdict_key: {"type": "boolean"},
        "risk_level": {"type": "string", "enum": ["low", "medium", "high"]},
        "indicators": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "severity": {"type": "string", "enum": ["low", "medium", "high"]},
                    "evidence": {"type": "string"},
                },
                "required": ["name", "severity", "evidence"],
            },
        },
        "explanation": {"type": "string"},
    }
    if extra:
        properties.update(extra)
    return {"type": "object", "properties": properties,
            "required": [verdict_key, "risk_level", "indicators", "explanation"]}


async def check_ollama_status() -> dict[str, Any]:
    try:
        async with async_client(timeout=4.0) as client:
            response = await client.get(f"{settings.ollama_base_url}/api/tags")
            response.raise_for_status()
            models = response.json().get("models", [])
        names = [model.get("name", "") for model in models]
        model_available = any(name == settings.ollama_model or name.startswith(settings.ollama_model + ":")
                              for name in names)
        return {
            "available": True,
            "configured_model": settings.ollama_model,
            "model_available": model_available,
            "models": names,
            "base_url": settings.ollama_base_url,
        }
    except Exception as exc:  # noqa: BLE001 - status probe must never raise
        return {
            "available": False,
            "configured_model": settings.ollama_model,
            "model_available": False,
            "models": [],
            "base_url": settings.ollama_base_url,
            "error": type(exc).__name__,
        }


async def check_ollama_available() -> bool:
    status = await check_ollama_status()
    return bool(status["available"] and status["model_available"])
