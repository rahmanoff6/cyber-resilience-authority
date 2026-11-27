"""Outbound HTTP clients that share one TLS context.

Loading the trusted certificate store takes about a quarter of a second on Windows, and httpx
does it again for every new client, on the event loop. The status check alone builds a client on
every page load, so Cyber Resilience Authority builds the context once and shares it: an ``ssl.SSLContext`` is
safe to use from many connections and threads, and this one is exactly httpx's default (system
certificates through certifi, ``SSL_CERT_FILE``/``SSL_CERT_DIR`` honoured), so verification is
unchanged.
"""
from __future__ import annotations

import ssl
import threading

import httpx

_lock = threading.Lock()
_context: ssl.SSLContext | None = None


def ssl_context() -> ssl.SSLContext:
    global _context
    if _context is None:
        with _lock:
            if _context is None:
                _context = httpx.create_ssl_context()
    return _context


def async_client(**kwargs) -> httpx.AsyncClient:
    """``httpx.AsyncClient(**kwargs)`` using the shared TLS context unless ``verify`` is given."""
    kwargs.setdefault("verify", ssl_context())
    return httpx.AsyncClient(**kwargs)
