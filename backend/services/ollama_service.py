"""Reliable Ollama client with bounded timeouts and strict JSON parsing."""
import json
import re
from typing import Any

import httpx

from backend.config import settings


class OllamaError(RuntimeError):
    """Base class for Ollama communication or response failures."""


class OllamaUnavailable(OllamaError):
    pass


class OllamaInvalidResponse(OllamaError):
    pass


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
        async with httpx.AsyncClient(timeout=timeout or settings.ollama_timeout) as client:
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
        raise OllamaUnavailable(f"Ollama returned HTTP {exc.response.status_code}") from exc
    except (ValueError, KeyError) as exc:
        raise OllamaInvalidResponse("Ollama returned an unexpected response structure") from exc

    message = body.get("message") or {}
    return _extract_json(message.get("content", ""))


async def analyze_text_with_ollama(prompt: str) -> dict[str, Any]:
    return await _chat({
        "model": settings.ollama_model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.1},
    })


async def analyze_image_with_ollama(prompt: str, image_base64: str) -> dict[str, Any]:
    return await _chat({
        "model": settings.ollama_model,
        "messages": [{"role": "user", "content": prompt, "images": [image_base64]}],
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.1},
    }, timeout=max(settings.ollama_timeout, 180.0))


async def check_ollama_status() -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            response = await client.get(f"{settings.ollama_base_url}/api/tags")
            response.raise_for_status()
            models = response.json().get("models", [])
        names = [model.get("name", "") for model in models]
        model_available = any(name == settings.ollama_model or name.startswith(settings.ollama_model + ":") for name in names)
        return {
            "available": True,
            "configured_model": settings.ollama_model,
            "model_available": model_available,
            "models": names,
            "base_url": settings.ollama_base_url,
        }
    except Exception as exc:
        return {
            "available": False,
            "configured_model": settings.ollama_model,
            "model_available": False,
            "models": [],
            "base_url": settings.ollama_base_url,
            "error": str(exc),
        }


async def check_ollama_available() -> bool:
    status = await check_ollama_status()
    return bool(status["available"] and status["model_available"])
