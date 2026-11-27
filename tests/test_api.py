"""End-to-end API tests through the real application (temporary database, no external calls)."""
import io
import json
import re

import numpy as np
from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image

from backend.config import settings
from backend.security import SecurityMiddleware


def test_only_the_page_itself_may_ask_for_the_location(client):
    policy = client.get("/").headers["permissions-policy"]
    assert "geolocation=(self)" in policy  # "My location" on the map; the browser still asks the user first
    assert "camera=()" in policy and "microphone=()" in policy


def test_index_and_static_assets_served_with_strict_csp(client):
    response = client.get("/")
    assert response.status_code == 200 and "Cyber Resilience Authority" in response.text
    csp = response.headers["content-security-policy"]
    assert "script-src 'self';" in csp and "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
    assert "onclick=" not in response.text  # strict CSP requires no inline handlers
    for asset in ("/static/js/app.js", "/static/css/style.css", "/static/vendor/leaflet/leaflet.js",
                  "/static/assets/geo/countries-50m.geojson"):
        assert client.get(asset).status_code == 200, asset


def test_logo_and_name_are_served(client):
    assert client.get("/api/health").json()["application"] == "Cyber Resilience Authority"
    for asset in ("/static/assets/brand/cra-mark.svg", "/static/assets/brand/favicon.svg"):
        response = client.get(asset)
        assert response.status_code == 200 and response.headers["content-type"].startswith("image/svg+xml"), asset


def test_static_files_are_versioned_and_revalidated(client):
    """A new release must never run with an app.js or style.css the browser cached from an older one."""
    page = client.get("/").text
    assert "__ASSET_VERSION__" not in page
    version = re.search(r'/static/js/app\.js\?v=([0-9a-f]{12})"', page).group(1)
    assert f'/static/css/style.css?v={version}"' in page
    first = client.get(f"/static/js/app.js?v={version}")
    assert first.status_code == 200 and first.headers["cache-control"] == "no-cache" and first.headers.get("etag")
    again = client.get("/static/js/app.js", headers={"If-None-Match": first.headers["etag"]})
    assert again.status_code == 304 and again.headers["cache-control"] == "no-cache"


def test_health_reports_degraded_ai_and_providers(client):
    body = client.get("/api/health").json()
    assert body["ai"]["available"] is False
    assert {p["name"] for p in body["threat_intelligence"]["providers"]} >= {"virustotal", "abuseipdb"}


def test_url_check_persists_and_history_detail_roundtrip(client):
    result = client.post("/api/url/check", json={"url": "https://paypal.com.secure-login.xyz/"}).json()
    assert result["risk_level"] == "high" and result["scan_id"]
    detail = client.get(f"/api/history/{result['scan_id']}").json()
    assert detail["scan_type"] == "url" and detail["result"]["findings"]
    assert detail["created_at"].endswith("+00:00")  # explicit UTC, so browsers show the right local time
    assert detail["headline"] == "Official paypal domain embedded in subdomain"


def test_invalid_inputs_return_422(client):
    assert client.post("/api/url/check", json={"url": "javascript:alert(1)"}).status_code == 422
    assert client.post("/api/text/check", json={"text": "short"}).status_code == 422
    assert client.post("/api/text/check", json={"text": " " * 20}).status_code == 422
    assert client.get("/api/history/?scan_type=bogus").status_code == 422
    assert client.get("/api/history/999999").status_code == 404


def test_stats_and_timeline_reflect_recorded_scans_only(client):
    before = client.get("/api/history/stats").json()
    client.post("/api/text/check", json={"text": "URGENT: verify your password immediately or lose access."})
    after = client.get("/api/history/stats").json()
    assert after["total_scans"] == before["total_scans"] + 1
    assert after["by_type"]["text"] == before["by_type"]["text"] + 1
    assert set(after["by_type"]) == {"url", "text", "deepfake", "ransomware", "ransomware_file", "memory", "ioc"}
    timeline = client.get("/api/history/timeline?days=7").json()
    assert len(timeline["series"]) == 7 and timeline["series"][-1]["total"] >= 1


def test_delete_scan(client):
    scan_id = client.post("/api/url/check", json={"url": "https://example.com"}).json()["scan_id"]
    assert client.delete(f"/api/history/{scan_id}").status_code == 200
    assert client.get(f"/api/history/{scan_id}").status_code == 404


def test_deepfake_upload_validation_and_history_omits_ela_image(client):
    assert client.post("/api/deepfake/check", files={"file": ("a.exe", b"MZ", "application/octet-stream")}).status_code == 400
    assert client.post("/api/deepfake/check", files={"file": ("a.png", b"", "image/png")}).status_code == 400
    assert client.post("/api/deepfake/check", files={"file": ("a.png", b"not an image", "image/png")}).status_code == 400
    buf = io.BytesIO()
    Image.fromarray((np.random.default_rng(0).random((64, 64, 3)) * 255).astype("uint8")).save(buf, "JPEG")
    result = client.post("/api/deepfake/check", files={"file": ("../../etc/p.jpg", buf.getvalue(), "image/jpeg")}).json()
    assert result["filename"] == "p.jpg" and result["risk_level"] == "unknown"
    assert result["ela"]["ela_image_png_base64"]
    stored = client.get(f"/api/history/{result['scan_id']}").json()["result"]
    assert stored["ela"]["ela_image_png_base64"] is None and stored["ela"]["image_omitted_from_history"]


def test_ransomware_endpoints(client):
    text = client.post("/api/ransomware/check", json={"text": "Your files have been encrypted. vssadmin delete shadows /all /quiet"})
    assert text.status_code == 200 and text.json()["is_ransomware"]
    sample = client.post("/api/ransomware/file-check", files={"file": ("x.bin", b"hello world " * 50, "application/octet-stream")})
    assert sample.status_code == 200 and len(sample.json()["file"]["sha256"]) == 64


def test_ioc_lookup_without_keys_sends_nothing_and_records_nothing(client):
    before = client.get("/api/history/stats").json()["by_type"]["ioc"]
    body = client.post("/api/threat-intel/lookup", json={"indicator": "8.8.8.8"}).json()
    assert body["lookup_status"] == "not_configured" and body["scan_id"] is None
    assert client.get("/api/history/stats").json()["by_type"]["ioc"] == before
    geo = client.get("/api/threat-intel/geo").json()
    assert "not global attack telemetry" in geo["data_basis"].lower()


def test_evaluation_endpoint_serves_only_valid_reports(client, tmp_root):
    results = settings.evaluation_results_dir
    results.mkdir(parents=True, exist_ok=True)
    good = {"detector": "url", "mode": "heuristic", "valid": True, "confusion_matrix": {"tp": 1, "fp": 0, "fn": 0, "tn": 1},
            "metrics": {}, "dataset": {"name": "x"}}
    (results / "url.heuristic.json").write_text(json.dumps(good))
    (results / "text.heuristic.json").write_text(json.dumps({**good, "detector": "text", "confusion_matrix": {"tp": -1}}))
    body = client.get("/api/evaluation/").json()
    assert len(body["detectors"]["url"]) == 1 and body["detectors"]["text"] == []
    assert client.get("/api/evaluation/bogus").status_code == 404


# ── Security middleware ───────────────────────────────────────────────────────
def test_dns_rebinding_host_header_rejected(client):
    assert client.get("/api/health", headers={"Host": "attacker.example"}).status_code == 400
    assert client.get("/api/health", headers={"Host": "127.0.0.1:8000"}).status_code == 200


def test_cross_site_state_changes_rejected(client):
    assert client.post("/api/url/check", json={"url": "a.com"}, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/url/check", json={"url": "a.com"}, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/api/url/check", json={"url": "a.com"}, headers={"Origin": "null"}).status_code == 403
    assert client.post("/api/url/check", json={"url": "a.com"}, headers={"Origin": "http://127.0.0.1:8000"}).status_code == 200
    multipart = client.post("/api/ransomware/file-check", files={"file": ("x", b"abc", "text/plain")},
                            headers={"Origin": "https://evil.example"})
    assert multipart.status_code == 403  # "simple" multipart CSRF is blocked too


def _mini_app(**kwargs):
    app = FastAPI()

    @app.post("/api/echo")
    async def echo(payload: dict):
        return payload

    app.add_middleware(SecurityMiddleware, **kwargs)
    return app


def test_rate_limit_and_body_limit():
    client = TestClient(_mini_app(max_body_bytes=64, rate_limit_per_minute=2))
    assert client.post("/api/echo", json={"a": 1}).status_code == 200
    assert client.post("/api/echo", json={"a": 1}).status_code == 200
    limited = client.post("/api/echo", json={"a": 1})
    assert limited.status_code == 429 and "retry-after" in limited.headers
    big = TestClient(_mini_app(max_body_bytes=64, rate_limit_per_minute=0)).post("/api/echo", json={"a": "x" * 500})
    assert big.status_code == 413


def test_remote_clients_refused_by_default():
    client = TestClient(_mini_app(max_body_bytes=1024, rate_limit_per_minute=0), client=("198.51.100.4", 5555))
    assert client.post("/api/echo", json={}).status_code == 403


def test_reserved_addresses_are_never_sent(client):
    body = client.post("/api/threat-intel/lookup", json={"indicator": "203.0.113.7"}).json()
    assert body["lookup_status"] == "not_applicable" and body["scan_id"] is None


# ── 4.0.2 regressions ──────────────────────────────────────────────────────────
def test_percent_sign_url_returns_a_result_not_500(client):
    url = "https://example.com/100%-50%-20%-10%-5%-1%"
    assert client.post("/api/url/check", json={"url": url, "use_ai": False}).status_code == 200
    text = client.post("/api/text/check", json={"text": f"Big sale at {url} today", "use_ai": False})
    assert text.status_code == 200 and text.json()["links"]


def test_health_reports_configured_upload_limits(client):
    limits = client.get("/api/health").json()["limits"]
    assert limits == {"max_image_bytes": settings.max_image_bytes, "max_video_bytes": settings.max_video_bytes,
                      "max_sample_bytes": settings.max_ransomware_file_bytes}


def test_sample_size_message_uses_configured_limit(client, monkeypatch):
    import dataclasses
    from backend.routers import ransomware_router
    monkeypatch.setattr(ransomware_router, "settings",
                        dataclasses.replace(ransomware_router.settings, max_ransomware_file_bytes=1024 * 1024))
    response = client.post("/api/ransomware/file-check", files={"file": ("big.bin", b"\x00" * (1024 * 1024 + 1))})
    assert response.status_code == 413 and "1 MB" in response.json()["detail"]


def test_ransomware_results_are_stored_through_the_shared_history_path(client):
    body = client.post("/api/ransomware/check", json={"text": "Your files have been encrypted. Pay 1 BTC to decrypt."}).json()
    stored = client.get(f"/api/history/{body['scan_id']}").json()
    assert stored["scan_type"] == "ransomware" and stored["risk_level"] == body["risk_level"]


def test_testserver_host_is_not_allowed_by_default():
    import os
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    if (root / ".env").exists():
        import pytest
        pytest.skip("a local .env may set CYBERSHIELD_ALLOWED_HOSTS")
    env = {k: v for k, v in os.environ.items() if k != "CYBERSHIELD_ALLOWED_HOSTS"}
    out = subprocess.run([sys.executable, "-c", "from backend.config import settings; print(','.join(settings.allowed_hosts))"],
                         cwd=root, env=env, capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "localhost,127.0.0.1,[::1]", out.stderr
