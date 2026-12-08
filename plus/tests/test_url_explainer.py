"""
Phase 1 tests: Explainable URL Visualizer endpoint (/api/plus/url-explain).
"""
import sys
from pathlib import Path
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.main import app

client = TestClient(app)


def test_url_explain_phishing_subdomain_brand_spoof():
    resp = client.post(
        "/api/plus/url-explain",
        json={"url": "http://paypal.com.verify-billing.xyz/login.php?cmd=verify"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["label"] == 1
    assert data["risk_score"] >= 50
    keys = [s["key"] for s in data["url_segments"]]
    assert keys == ["scheme", "subdomain", "registered_domain", "tld", "path", "query"]

    seg_map = {s["key"]: s for s in data["url_segments"]}
    assert seg_map["subdomain"]["risk"] == "dangerous"
    assert seg_map["tld"]["risk"] == "dangerous"
    assert data["brand_comparison"]["mismatch"] is True
    assert data["brand_comparison"]["claimed_brand"] == "paypal"
    assert "verify-billing.xyz" in data["brand_comparison"]["actual_registered_domain"]
    assert data["why_flagged_summary"].count(".") >= 3


def test_url_explain_legitimate_domain():
    resp = client.post("/api/plus/url-explain", json={"url": "https://www.paypal.com/us/home"})
    assert resp.status_code == 200
    data = resp.json()
    seg_map = {s["key"]: s for s in data["url_segments"]}
    assert seg_map["scheme"]["risk"] == "safe"
    assert seg_map["tld"]["risk"] == "safe"
    assert data["brand_comparison"]["mismatch"] is False
    assert data["safe_preview"]["offline_static_only"] is True


def test_url_explain_invalid_url_returns_400():
    resp = client.post("/api/plus/url-explain", json={"url": "not-a-valid-domain"})
    assert resp.status_code == 400
