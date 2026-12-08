"""
Unit tests for Module 5: FastAPI Backend Endpoints.
Tests:
- GET /
- POST /api/analyze (valid and invalid URLs)
- POST /api/analyze/batch
- GET /api/metrics
- GET /api/sample-urls
- GET /api/history
- POST /api/feedback
- GET /api/monitoring
"""
import pytest
from fastapi.testclient import TestClient
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend.main import app

client = TestClient(app)

def test_root_and_health():
    res = client.get("/")
    assert res.status_code == 200
    assert res.json()["status"] == "online"

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"

def test_analyze_phishing_url():
    payload = {
        "url": "http://paypal.account-verify.xyz/login.php",
        "include_html": False
    }
    res = client.post("/api/analyze", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "Phishing Website"
    assert data["risk_score"] >= 50
    assert data["risk_level"] in ["HIGH", "MEDIUM"]
    assert "indicators" in data
    assert "warning" in data
    assert "features" in data
    assert data["id"] is not None

def test_analyze_legitimate_url():
    payload = {
        "url": "https://www.google.com/search?q=cybersecurity",
        "include_html": False
    }
    res = client.post("/api/analyze", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "Legitimate Website"
    assert data["risk_level"] == "LOW"
    assert data["risk_score"] < 40

def test_analyze_invalid_url_rejection():
    # Invalid empty or malformed strings should return 400 or 422
    res = client.post("/api/analyze", json={"url": "not-a-valid-url-at-all"})
    assert res.status_code in [400, 422]

def test_batch_analyze():
    payload = {
        "urls": [
            "http://paypal.account-verify.xyz/login.php",
            "https://www.wikipedia.org"
        ]
    }
    res = client.post("/api/analyze/batch", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["processed_count"] == 2
    assert len(data["results"]) == 2

def test_metrics_endpoint():
    res = client.get("/api/metrics")
    assert res.status_code == 200
    data = res.json()
    assert "champion_model" in data
    assert "selection_justification" in data
    assert "models" in data
    assert "Random Forest" in data["models"]

def test_sample_urls_endpoint():
    res = client.get("/api/sample-urls")
    assert res.status_code == 200
    data = res.json()
    assert "phishing" in data
    assert "legitimate" in data
    assert len(data["phishing"]) >= 10
    assert len(data["legitimate"]) >= 10

def test_history_and_feedback_flow():
    # 1. Analyze a URL to generate an entry
    analyze_res = client.post("/api/analyze", json={"url": "http://example-test-phish.xyz/auth"})
    assert analyze_res.status_code == 200
    scan_id = analyze_res.json()["id"]

    # 2. Check history
    hist_res = client.get("/api/history")
    assert hist_res.status_code == 200
    assert hist_res.json()["count"] >= 1

    # 3. Submit feedback
    fb_res = client.post("/api/feedback", json={"analysis_id": scan_id, "correct_label": 1})
    assert fb_res.status_code == 200
    assert fb_res.json()["status"] == "success"

    # 4. Check monitoring
    mon_res = client.get("/api/monitoring")
    assert mon_res.status_code == 200
    mon_data = mon_res.json()
    assert mon_data["total_scans"] >= 1
    assert mon_data["total_feedback_submissions"] >= 1
