"""Outbound HTTP clients share one TLS context without weakening certificate checks."""
import ssl

from backend import http_client


def test_one_tls_context_is_shared_and_still_verifies_certificates():
    context = http_client.ssl_context()
    assert http_client.ssl_context() is context
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_clients_accept_an_explicit_verify_setting():
    client = http_client.async_client(timeout=1.0, verify=False)
    try:
        assert client.timeout.connect == 1.0
    finally:
        import asyncio
        asyncio.run(client.aclose())
