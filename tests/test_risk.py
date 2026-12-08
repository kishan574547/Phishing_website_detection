"""
Unit tests for Module 4: Adaptive Risk Scoring, Indicators, and Warnings.
"""
import pytest
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.risk.indicators import detect_indicators
from src.risk.scoring import compute_risk_score
from src.risk.warnings import generate_warning
from src.risk.analyze import analyze_url
from src.data.blocklist import check_threat_intel

def test_threat_intel_blocklist_hit():
    url = "http://paypal-security-update-center.com/login.php"
    match = check_threat_intel(url)
    assert match["match"] is True
    assert match["match_type"] in ["url", "domain"]

def test_threat_intel_override_score():
    # If threat intel matches, score must be pushed to at least 90
    threat_intel = {
        "match": True,
        "match_type": "url",
        "description": "Known phishing vector"
    }
    score, level, breakdown = compute_risk_score(
        probability=0.20,  # Low model probability
        indicators=[{"id": "THREAT_INTEL_MATCH", "weight": 100}],
        threat_intel_match=threat_intel
    )
    assert score >= 90
    assert level == "HIGH"
    assert breakdown["threat_intel_override_applied"] is True

def test_social_engineering_indicators():
    url = "http://paypal.account-verify.xyz/login.php?user=@victim"
    features = {
        "is_https": 0.0,
        "is_ip_address": 0.0,
        "suspicious_tld": 1.0,
        "brand_in_subdomain_or_path": 1.0,
        "num_at": 1.0,
        "suspicious_keyword_count": 3.0,
        "is_punycode": 0.0
    }
    inds = detect_indicators(url, features, threat_intel_match={"match": False})

    # Should detect brand impersonation, insecure http, suspicious tld, @ symbol, credential keywords
    ind_ids = [i["id"] for i in inds]
    assert "BRAND_IMPERSONATION" in ind_ids
    assert "INSECURE_HTTP" in ind_ids
    assert "SUSPICIOUS_TLD" in ind_ids
    assert "AT_SYMBOL_OBFUSCATION" in ind_ids
    assert "CREDENTIAL_HARVESTING_KEYWORDS" in ind_ids

    # Check social engineering tags
    tactics = [i["social_engineering_tactic"] for i in inds]
    assert "Authority Impersonation" in tactics

def test_warning_generation():
    high_warn = generate_warning("HIGH", 92, [{"id": "TEST"}])
    assert high_warn["status"] == "DANGEROUS"
    assert len(high_warn["recommended_actions"]) >= 3

    low_warn = generate_warning("LOW", 12, [])
    assert low_warn["status"] == "SAFE"

def test_analyze_url_full_pipeline():
    phish_url = "http://paypal.com.verify-billing.xyz/signin?auth=account"
    report = analyze_url(phish_url)
    assert report["risk_score"] > 60
    assert report["risk_level"] in ["HIGH", "MEDIUM"]
    assert report["label"] == 1
    assert "indicators" in report
    assert "warning" in report

    legit_url = "https://www.google.com/search?q=cybersecurity"
    report_legit = analyze_url(legit_url)
    assert report_legit["risk_score"] < 40
    assert report_legit["risk_level"] == "LOW"
    assert report_legit["label"] == 0
