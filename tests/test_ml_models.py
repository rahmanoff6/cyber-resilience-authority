"""Ported ML models: XGBoost runtime parity, PhishGuard features, MemGuard, DeepEye and TextShield."""
import asyncio
import io
import json
import math
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from backend.ml import MODELS_DIR, deepeye, faces, textshield
from backend.ml.xgb_runtime import XGBModel, load_cached
from backend.services import deepfake_service, memguard, phishguard, text_service

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "xgb_reference.json").read_text())
SAMPLES = Path(memguard.SAMPLES_DIR)


# ── Pure-Python XGBoost runtime vs. the real xgboost package ──────────────────
@pytest.mark.parametrize("name", sorted(FIXTURE["models"]))
def test_xgb_predictions_match_reference(name):
    model = load_cached(str(MODELS_DIR / f"{name}.json"))
    entry = FIXTURE["models"][name]
    for row, expected in zip(entry["rows"], entry["expected"]):
        got = model.predict_proba(row)
        if isinstance(expected, list):
            assert max(abs(a - b) for a, b in zip(got, expected)) < 1e-5
        else:
            assert abs(got[1] - expected) < 1e-5


@pytest.mark.parametrize("name", sorted(FIXTURE["models"]))
def test_xgb_contributions_match_reference_and_sum_to_margin(name):
    model = load_cached(str(MODELS_DIR / f"{name}.json"))
    entry = FIXTURE["models"][name]
    group = entry["contrib_group"]
    for row, expected in zip(entry["rows"], entry["contributions"]):
        bias, values = model.contributions(row, group)
        got = [values.get(f, 0.0) for f in model.feature_names] + [bias]
        assert max(abs(a - b) for a, b in zip(got, expected)) < 1e-4
        # Saabas attributions are exact: bias + sum(contributions) equals the raw margin.
        assert abs(bias + sum(values.values()) - model.margins(row)[group]) < 1e-4


def test_xgb_dict_input_and_missing_values():
    model = load_cached(str(phishguard.MODEL_PATH))
    row = FIXTURE["models"]["phishguard_xgb30"]["rows"][0]
    as_dict = {name: value for name, value in zip(model.feature_names, row) if value is not None}
    assert model.predict_proba(as_dict) == model.predict_proba(row)
    assert model.predict_proba([None] * len(model.feature_names))  # all-missing rows still score


def test_xgb_feature_importance_is_normalised_and_documented():
    model = load_cached(str(phishguard.MODEL_PATH))
    importance = model.feature_importance("total_gain")
    assert abs(sum(importance.values()) - 1) < 1e-6
    top = max(importance, key=importance.get)
    assert top == "HTTPS" and 0.45 < importance[top] < 0.55  # the documented HTTPS bias
    assert model.describe()["trees"] == 347
    assert abs(sum(model.feature_importance("weight").values()) - 1) < 1e-6


def test_xgb_rejects_unsupported_models(tmp_path):
    doc = json.loads((MODELS_DIR / "memguard_binary.json").read_text())
    doc["learner"]["gradient_booster"]["name"] = "gblinear"
    path = tmp_path / "linear.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError):
        XGBModel.load(path)


# ── PhishGuard features ───────────────────────────────────────────────────────
def _url(url, host, registrable, port=None, is_ip=False):
    return phishguard.url_features(url, host, registrable, port, is_ip)


def test_url_features_follow_dataset_definitions():
    clean = _url("https://example.com/", "example.com", "example.com")
    assert all(value == 1 for value in clean.values()), clean
    bad = _url("http://192.168.10.5:8080/a//b@c/" + "x" * 80, "192.168.10.5", "192.168.10.5", 8080, True)
    assert bad["UsingIP"] == bad["LongURL"] == bad["Symbol@"] == bad["Redirecting//"] == -1
    assert bad["HTTPS"] == bad["NonStdPort"] == -1
    deep = _url("https://a.b.secure-paypal.com/", "a.b.secure-paypal.com", "secure-paypal.com")
    assert deep["SubDomains"] == -1 and deep["PrefixSuffix-"] == -1
    assert _url("https://www.shop.example.co.uk/", "www.shop.example.co.uk", "example.co.uk")["SubDomains"] == 0
    assert _url("https://bit.ly/x", "bit.ly", "bit.ly")["ShortURL"] == -1
    assert _url("https://https-login.com/", "https-login.com", "https-login.com")["HTTPSDomainURL"] == -1
    assert _url("https://evil.000webhostapp.pe.hu/", "evil.000webhostapp.pe.hu", "pe.hu")["StatsReport"] == -1


CLEAN_PAGE = """<html><head><link rel="icon" href="/favicon.ico"><script src="/app.js"></script></head>
<body><a href="/about">About</a><a href="https://example.com/help">Help</a><img src="/logo.png">
<form action="/login"></form></body></html>"""


def test_page_features_on_a_clean_page_are_legitimate():
    features = phishguard.page_features(CLEAN_PAGE, "https://example.com/", "example.com", 0)
    assert all(value == 1 for value in features.values()), features


def test_page_features_fixed_directions():
    """The six features the hackathon extractor inverted must score -1 on phishing-like pages."""
    page = """<html><head><script src="https://cdn.evil.net/a.js"></script><link href="https://x.evil.net/s.css">
    </head><body oncontextmenu="return false"><img src="https://img.other.org/a.png"><img src="https://b.other.org/b.png">
    <a href="#" onmouseover="window.status='https://bank.com'">x</a><iframe src="https://track.evil.net/" width=0></iframe>
    <script>alert('Verify now'); if (event.button == 2) {}</script></body></html>"""
    f = phishguard.page_features(page, "https://login.example.com/", "example.com", 0)
    for name in ("RequestURL", "LinksInScriptTags", "StatusBarCust", "DisableRightClick", "UsingPopupWindow",
                 "IframeRedirection"):
        assert f[name] == -1, name
    assert f["AnchorURL"] == -1  # every anchor is '#'


def test_page_features_forms_mail_and_redirects():
    blank = phishguard.page_features('<form action=""></form><a href="mailto:x@y.z">m</a>', "https://a.com/", "a.com", 0)
    assert blank["ServerFormHandler"] == -1 and blank["InfoEmail"] == -1
    foreign = phishguard.page_features('<form action="https://collector.net/p"></form>', "https://a.com/", "a.com", 0)
    assert foreign["ServerFormHandler"] == 0
    assert phishguard.page_features("", "https://a.com/", "a.com", 2)["WebsiteForwarding"] == 0
    assert phishguard.page_features("", "https://a.com/", "a.com", 5)["WebsiteForwarding"] == -1
    empty = phishguard.page_features("<p>no links</p>", "https://a.com/", "a.com", 0)
    assert empty["RequestURL"] is None and empty["AnchorURL"] is None  # nothing to measure → missing, not 1


def test_registration_features():
    young = phishguard.registration_features({"status": "completed", "age_days": 20, "days_until_expiry": 300,
                                              "ldh_name": "a.com"}, "a.com")
    assert young == {"DomainRegLen": -1, "AbnormalURL": 1, "AgeofDomain": -1, "DNSRecording": 1}
    old = phishguard.registration_features({"status": "completed", "age_days": 4000, "days_until_expiry": 900,
                                            "ldh_name": "a.com"}, "a.com")
    assert old["AgeofDomain"] == old["DomainRegLen"] == 1
    assert phishguard.registration_features({"status": "not_found"}, "a.com")["DNSRecording"] == -1
    assert set(phishguard.registration_features({"status": "error"}, "a.com").values()) == {None}


def test_unavailable_features_are_always_missing():
    deep = {"fetch": {"html_available": True, "final_url": "https://example.com/", "redirect_count": 0},
            "html": CLEAN_PAGE, "rdap": {"status": "completed", "age_days": 9000, "days_until_expiry": 500,
                                         "ldh_name": "example.com"}}
    section = phishguard.analyze("https://example.com/", "example.com", "example.com", None, False, deep)
    values = {row["feature"]: row["value"] for row in section["features"]}
    for name in ("WebsiteTraffic", "PageRank", "GoogleIndex", "LinksPointingToPage"):
        assert values[name] is None
    assert section["mode"] == "deep_scan" and section["features_known"] == 26
    url_only = phishguard.analyze("https://example.com/", "example.com", "example.com", None, False)
    assert url_only["mode"] == "url_only" and url_only["features_known"] == 11


@pytest.mark.parametrize("probability, mode, severity", [
    (0.99, "url_only", "low"), (0.7, "url_only", "info"),
    (0.99, "deep_scan", "medium"), (0.7, "deep_scan", "low"), (0.3, "deep_scan", "info")])
def test_ml_influence_is_capped(probability, mode, severity):
    item = phishguard.finding_for(probability, mode, 20)
    assert item["severity"] == severity and item["source"] == "ml"


def test_url_result_carries_ml_section(client):
    body = client.post("/api/url/check", json={"url": "http://paypal-verify.secure-login.top/signin", "use_ai": False}).json()
    assert body["ml"]["mode"] == "url_only" and 0 <= body["ml"]["probability"] <= 1
    assert body["analysis_method"].endswith("+phishguard")
    assert any(row["id"] == "ml_phishguard" for row in body["checks"])
    assert "deep_scan" not in body


# ── MemGuard ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("name", sorted(memguard.SAMPLES))
def test_memguard_samples_are_scored(name):
    result = memguard.analyze_csv((SAMPLES / name).read_bytes(), name)
    assert result["rows_analyzed"] >= 1 and result["analysis_method"] == "memguard-xgboost"
    row = result["predictions"][0]
    assert abs(sum(row["class_scores"].values()) - 1) < 1e-3
    if name == "sample_benign.csv":
        assert result["is_malware"] is False and result["risk_level"] == "low"
    else:
        assert result["is_malware"] and result["risk_level"] in {"medium", "high"}
        assert all(f["source"] == "ml" for f in result["findings"])
    assert all(c["status"] != "not_performed" for c in result["checks"])  # no placeholder rows
    json.dumps(result)


def test_memguard_rejects_unusable_csv():
    with pytest.raises(ValueError, match="Missing"):
        memguard.analyze_csv(b"a,b\n1,2\n", "x.csv")
    with pytest.raises(ValueError, match="UTF-8"):
        memguard.analyze_csv(b"\xff\xfe\x00bad", "x.csv")
    header = (SAMPLES / "sample_benign.csv").read_text(encoding="utf-8-sig").splitlines()[0]
    with pytest.raises(ValueError, match="no data rows"):
        memguard.analyze_csv(header.encode(), "x.csv")


def test_memguard_bad_cells_become_missing_and_are_reported():
    lines = (SAMPLES / "sample_trojan.csv").read_text(encoding="utf-8-sig").splitlines()
    header, row = lines[0].split(","), lines[1].split(",")
    row[header.index(memguard.feature_names()[0])] = "not-a-number"
    result = memguard.analyze_csv((",".join(header) + "\n" + ",".join(row)).encode(), "x.csv")
    quality = next(c for c in result["checks"] if c["id"] == "input_quality")
    assert "not a number" in quality["detail"]


def test_memory_endpoints(client):
    listing = client.get("/api/memory/samples").json()
    assert {s["name"] for s in listing["samples"]} == set(memguard.SAMPLES)
    sample = client.get(listing["samples"][1]["url"])
    assert sample.status_code == 200 and sample.headers["content-type"].startswith("text/csv")
    assert client.get("/api/memory/samples/..%2F..%2Fconfig.py").status_code == 404
    assert client.get("/api/memory/samples/unknown.csv").status_code == 404
    body = client.post("/api/memory/check", files={"file": ("dump.csv", sample.content, "text/csv")}).json()
    stored = client.get(f"/api/history/{body['scan_id']}").json()
    assert stored["scan_type"] == "memory" and stored["risk_level"] == body["risk_level"]
    assert client.post("/api/memory/check", files={"file": ("x.csv", b"a,b\n1,2", "text/csv")}).status_code == 400
    assert client.post("/api/memory/check", files={"file": ("x.csv", b"", "text/csv")}).status_code == 400
    assert client.get("/api/memory/model").json()["classes"] == list(memguard.CLASSES)


# ── DeepEye and face detection ────────────────────────────────────────────────
def test_deepeye_model_loads_and_scores_deterministically():
    assert deepeye.available()
    image = Image.fromarray(np.full((300, 240, 3), 128, dtype=np.uint8))
    x = deepeye.preprocess(image)
    assert x.shape == (224, 224, 3) and -1.0 <= float(x.min()) <= float(x.max()) <= 1.0
    first, second = deepeye.predict(image), deepeye.predict(image)
    assert first == second
    assert abs(first["fake_score"] + first["real_score"] - 1) < 1e-6
    assert abs(first["real_score"] - first["raw_output"]) < 1e-4  # output = P(real), verified on real photos


def test_no_face_means_deepeye_is_not_run():
    noise = Image.fromarray((np.random.default_rng(1).random((200, 200, 3)) * 255).astype("uint8"))
    crop, info = faces.largest_face(noise)
    assert crop is None and info["faces"] == 0 and info["detector"] in {"yunet", "haar"}
    item, row, _ = deepfake_service._deepeye_section(noise)
    assert item is None and row["status"] == "not_performed"


def _jpeg():
    buf = io.BytesIO()
    Image.fromarray((np.random.default_rng(5).random((120, 120, 3)) * 255).astype("uint8")).save(buf, "JPEG")
    return buf.getvalue()


@pytest.mark.parametrize("fake, risk, classification", [
    (0.95, "medium", "possible_synthetic_face_ml_classifier"),
    (0.6, "low", "weak_synthetic_face_signal_ml_classifier"),
    # A "real" score never makes media look safe: DeepEye misses many current generators.
    (0.02, "unknown", "no_synthetic_face_indicators_ml_classifier"),
])
def test_deepeye_only_ever_raises_risk(monkeypatch, fake, risk, classification):
    face = Image.new("RGB", (64, 64))
    monkeypatch.setattr(deepfake_service.faces, "largest_face",
                        lambda image: (face, {"detector": "yunet", "faces": 1, "face_score": 0.9, "box": [0, 0, 64, 64]}))
    monkeypatch.setattr(deepfake_service.deepeye, "predict",
                        lambda image: {"fake_score": fake, "real_score": 1 - fake, "raw_output": 1 - fake})
    result = asyncio.run(deepfake_service.analyze_image_bytes(_jpeg(), "face.jpg"))
    assert result["risk_level"] == risk and result["classification"] == classification
    assert result["ml"]["fake_score"] == fake and "+deepeye" in result["analysis_method"]
    assert result["is_deepfake"] is (fake >= deepfake_service.ML_FAKE_ALERT)


def test_deepeye_failure_never_breaks_media_analysis(monkeypatch):
    monkeypatch.setattr(deepfake_service.faces, "largest_face", lambda image: (Image.new("RGB", (8, 8)), {"detector": "yunet"}))

    def boom(image):
        raise RuntimeError("bad weights")
    monkeypatch.setattr(deepfake_service.deepeye, "predict", boom)
    result = asyncio.run(deepfake_service.analyze_image_bytes(_jpeg(), "a.jpg"))
    row = next(c for c in result["checks"] if c["id"] == "ml_deepeye")
    assert row["status"] == "error" and result["risk_level"] == "unknown"


# ── TextShield (optional) ─────────────────────────────────────────────────────
def test_textshield_not_installed_adds_no_report_row(monkeypatch):
    monkeypatch.setattr(text_service.textshield, "status", lambda: {"available": False, "reason": "not installed"})
    result = asyncio.run(text_service.analyze_text("URGENT: verify your password now or lose access", use_ai=False))
    assert not any(c["id"] == "ml_textshield" for c in result["checks"]) and "ml" not in result
    assert "+textshield" not in result["analysis_method"]


def test_textshield_score_is_capped_at_low(monkeypatch):
    monkeypatch.setattr(text_service.textshield, "status", lambda: {"available": True, "reason": None})
    monkeypatch.setattr(text_service.textshield, "predict", lambda text: {"spam_score": 0.97, "normal_score": 0.03})
    result = asyncio.run(text_service.analyze_text("Hello, lunch at noon tomorrow? See you there.", use_ai=False))
    item = next(f for f in result["findings"] if f["id"] == "text.ml_textshield")
    assert item["severity"] == "low" and item["source"] == "ml"
    assert result["risk_level"] in {"low", "medium"} and result["ml"]["spam_score"] == 0.97


def test_textshield_status_never_raises(monkeypatch):
    def blocked(name):
        raise ImportError("DLL load failed: An Application Control policy has blocked this file.")
    monkeypatch.setattr(textshield.importlib.util, "find_spec", blocked)
    state = textshield.status()
    assert state["available"] is False and "torch" in state["reason"]


def test_model_cards_are_complete():
    for name in ("phishguard", "memguard", "textshield", "deepeye"):
        card = json.loads((Path(phishguard.CARDS_DIR) / f"{name}.json").read_text(encoding="utf-8"))
        assert card["reported_metrics"] and card["source"] and card["caveats"], name
        for value in card["reported_metrics"].values():
            if isinstance(value, (int, float)):
                assert not math.isnan(value)
