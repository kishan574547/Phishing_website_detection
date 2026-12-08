"""
Tests for Security Analyst Features and Expanded API Endpoints.
"""
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from src.reports.analyst_report import generate_analyst_report_html

client = TestClient(app)


def test_generate_analyst_report_html():
    """Verify standalone HTML report generation renders all required analyst sections."""
    sample_record = {
        "id": 101,
        "url": "http://paypal.com.verify-billing.xyz/auth",
        "verdict": "PHISHING",
        "label": 1,
        "probability": 0.942,
        "risk_score": 88,
        "risk_level": "HIGH",
        "threshold_applied": 0.45,
        "indicators": [
            {
                "id": "IND_BRAND_IN_SUBDOMAIN",
                "name": "Targeted Brand in Subdomain",
                "severity": "CRITICAL",
                "weight": 85.0,
                "explanation": "Targeted brand token in subdomain path.",
                "social_engineering_tactic": "Brand Impersonation"
            }
        ],
        "warning": {
            "headline": "High-Risk Deceptive Website",
            "summary": "This URL exhibits brand spoofing indicators.",
            "recommended_actions": ["Do not submit credentials", "Block domain at firewall"]
        },
        "mitre_techniques": [
            {
                "id": "T1566.002",
                "name": "Spearphishing Link",
                "tactics": ["Initial Access"]
            }
        ],
        "social_engineering_principles": ["Authority", "Trust"],
        "top_contributing_features": [
            {
                "feature": "domain_length",
                "feature_name": "Domain Length",
                "value": 31,
                "direction": "phishing",
                "explanation": "Excessively long domain name"
            }
        ],
        "timestamp": "2026-11-20T18:00:00"
    }

    html = generate_analyst_report_html(sample_record)
    assert "<!DOCTYPE html>" in html
    assert "Security Incident Report" in html
    assert "paypal.com.verify-billing.xyz" in html
    assert "T1566.002" in html
    assert "Authority" in html
    assert "Recommended" in html and "Actions" in html


def test_api_message_scan_endpoint():
    """Verify POST /api/message-scan endpoint returns expected schema."""
    payload = {
        "message": "URGENT: Your account has been suspended! Verify at http://paypal.com-verify.xyz/login immediately."
    }
    response = client.post("/api/message-scan", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "composite_risk_score" in data
    assert "message_risk_verdict" in data
    assert "urgency_fear_cues_found" in data
    assert "urls_scanned" in data
    assert len(data["urls_scanned"]) >= 1


def test_api_export_direct_report():
    """Verify POST /api/reports/export-direct renders HTML report directly."""
    payload = {
        "id": 999,
        "url": "http://test-phish.xyz/signin",
        "verdict": "PHISHING",
        "label": 1,
        "probability": 0.88,
        "risk_score": 80,
        "risk_level": "HIGH",
        "indicators": [],
        "warning": {
            "headline": "Warning",
            "summary": "Suspicious link",
            "recommended_actions": ["Block link"]
        },
        "timestamp": "2026-11-20T18:00:00"
    }
    response = client.post("/api/reports/export-direct", json=payload)
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Security Incident Report" in response.text


def test_api_robustness_endpoint():
    """Verify GET /api/robustness returns adversarial lab telemetry."""
    response = client.get("/api/robustness")
    assert response.status_code == 200
    data = response.json()
    assert "before_stats" in data
    assert "after_stats" in data
    assert "top_weaknesses_identified" in data
    assert "overall_evasion_rate_before" in data
    assert "overall_evasion_rate_after" in data
