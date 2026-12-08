"""
Phase 1 (P0) Verification Tests:
1. Offline feed config imports and collection pipeline execution
2. HTML XSS escaping in analyst_report.py and strict schema on /api/reports/export-direct
3. OFFLINE_MODE enforcement on extract_features_single / extract_html_features (html_skipped_offline flag)
4. DB migration and persistence of top_contributing_features, threshold_applied, and mitre_techniques
5. Optional API_KEY authentication on /api/feedback, /api/history, and /api/reports/*
"""
from fastapi.testclient import TestClient
from unittest.mock import patch
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.main import app
from src import config as app_config
from src.data.collect import generate_fallback_dataset
from src.features.build_features import extract_features_single
from src.features.html_features import extract_html_features
from src.reports.analyst_report import generate_analyst_report_html

client = TestClient(app)


def test_config_feed_urls_defined():
    """Verify feed URL constants exist in src/config.py and collect module imports cleanly."""
    assert hasattr(app_config, "PHISHTANK_FEED_URL")
    assert hasattr(app_config, "OPENPHISH_FEED_URL")
    assert hasattr(app_config, "TRANCO_TOP_URL")
    df = generate_fallback_dataset()
    assert len(df) > 100


def test_analyst_report_xss_escaping_and_strict_schema():
    """Verify <script> payloads in URL are HTML-escaped and strict schema validates input."""
    xss_url = "http://evil.xyz/<script>alert(1)</script>"
    payload = {
        "id": 42,
        "url": xss_url,
        "verdict": "Phishing <script>alert(2)</script>",
        "label": 1,
        "probability": 0.91,
        "risk_score": 85,
        "risk_level": "HIGH",
        "threshold_applied": 0.05,
        "indicators": [
            {
                "name": "XSS <img src=x onerror=alert(1)>",
                "severity": "HIGH",
                "explanation": "Exploit <script>x</script>",
                "social_engineering_tactic": "Urgency"
            }
        ],
        "warning": {
            "headline": "Alert",
            "summary": "Bad <script>y</script>",
            "recommended_actions": ["Block <b>now</b>"]
        }
    }
    html_out = generate_analyst_report_html(payload)
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out

    res = client.post("/api/reports/export-direct", json=payload)
    assert res.status_code == 200
    assert "<script>alert(1)</script>" not in res.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in res.text

    # Invalid payload missing required fields must fail validation (422)
    bad_res = client.post("/api/reports/export-direct", json={"url": "http://example.com"})
    assert bad_res.status_code == 422


def test_offline_mode_skips_html_fetch():
    """Ensure include_html=True does NOT make network calls while OFFLINE_MODE=True and reports flag."""
    with patch("src.features.html_features.requests.get") as mock_get:
        feats = extract_html_features("https://example.com", enable_fetch=True)
        mock_get.assert_not_called()
        assert feats["page_unreachable"] == 1.0

        df = extract_features_single("https://example.com", include_html=True)
        mock_get.assert_not_called()
        assert df.attrs.get("html_skipped_offline") is True

    res = client.post("/api/analyze", json={"url": "https://example.com", "include_html": True})
    assert res.status_code == 200
    assert res.json().get("html_skipped_offline") is True


def test_db_persistence_and_report_export_includes_xai_and_mitre():
    """Verify threshold_applied, top_contributing_features, and mitre_techniques persist & export."""
    res = client.post(
        "/api/analyze",
        json={"url": "http://paypal.com.account-verify.xyz/login.php", "include_html": False},
    )
    assert res.status_code == 200
    data = res.json()
    scan_id = data["id"]
    assert scan_id is not None
    assert len(data.get("top_contributing_features", [])) > 0

    export_res = client.get(f"/api/reports/export/{scan_id}")
    assert export_res.status_code == 200
    assert "Top 5 Contributing Machine Learning Features" in export_res.text
    assert "T1566.002" in export_res.text
    assert "0.05" in export_res.text

    hist_res = client.get("/api/history?limit=5")
    assert hist_res.status_code == 200
    matching = [h for h in hist_res.json()["history"] if h["id"] == scan_id]
    assert len(matching) == 1
    assert len(matching[0]["top_contributing_features"]) > 0
    assert len(matching[0]["mitre_techniques"]) > 0


def test_optional_api_key_authentication(monkeypatch):
    """When API_KEY is unset endpoints stay open; when set X-API-Key is required."""
    # Unset -> open access
    monkeypatch.delenv("API_KEY", raising=False)
    assert client.get("/api/history").status_code == 200

    # Set API_KEY -> protected routes enforce X-API-Key
    monkeypatch.setenv("API_KEY", "test-secret-phase1-key")

    # Protected routes fail with 401 when header missing or wrong
    assert client.get("/api/history").status_code == 401
    assert client.get("/api/history", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.post("/api/feedback", json={"analysis_id": 1, "correct_label": 1}).status_code == 401
    assert client.get("/api/reports/export/1").status_code == 401
    assert client.post("/api/reports/export-direct", json={
        "url": "https://example.com", "verdict": "Legitimate Website",
        "probability": 0.01, "risk_score": 1, "risk_level": "LOW"
    }).status_code == 401

    # Valid header passes auth
    headers = {"X-API-Key": "test-secret-phase1-key"}
    assert client.get("/api/history", headers=headers).status_code == 200
    assert client.post("/api/reports/export-direct", headers=headers, json={
        "url": "https://example.com", "verdict": "Legitimate Website",
        "probability": 0.01, "risk_score": 1, "risk_level": "LOW"
    }).status_code == 200

    # Public scan endpoint stays accessible without API_KEY
    assert client.get("/api/health").status_code == 200
