"""
Tests for SMS/WhatsApp Message Scanner (Offline NLP & Multi-URL Extraction).
"""
import pytest
from src.risk.message_scanner import scan_message, extract_urls_from_text, analyze_linguistic_cues


def test_extract_urls_from_text():
    """Verify URL regex extracts both scheme and schemeless domains from text."""
    text = (
        "Urgent! Your account is locked. Visit http://paypal.com.verify.xyz/auth "
        "or go to https://secure-login.bank.com/reset now."
    )
    urls = extract_urls_from_text(text)
    assert len(urls) == 2
    assert "http://paypal.com.verify.xyz/auth" in urls
    assert "https://secure-login.bank.com/reset" in urls


def test_analyze_linguistic_cues_positive():
    """Verify detection of psychological triggers in social engineering message."""
    text = "WARNING: Immediate action required! Your account will be suspended within 24 hours. Verify your account now."
    analysis = analyze_linguistic_cues(text)
    assert analysis["flag_count"] >= 2
    assert analysis["urgency_score"] >= 50
    terms = [f["term"].lower() for f in analysis["flags"]]
    assert any("suspend" in t for t in terms)


def test_analyze_linguistic_cues_benign():
    """Verify legitimate message contains zero urgency triggers."""
    text = "Hey Alex, see you tomorrow at lunch around 12:30 at the cafe."
    analysis = analyze_linguistic_cues(text)
    assert analysis["flag_count"] == 0
    assert analysis["urgency_score"] == 0


def test_scan_message_phishing_smishing():
    """Verify end-to-end smishing detection with high composite score."""
    smishing_text = (
        "URGENT: Your Chase bank profile has been restricted due to suspicious logins. "
        "Verify your identity immediately at http://chase.com-verify-account.xyz/login "
        "or access will be terminated."
    )
    result = scan_message(smishing_text)

    assert result["composite_risk_score"] >= 60
    assert "SMISHING" in result["message_risk_verdict"]
    assert len(result["urgency_fear_cues_found"]) >= 2
    assert len(result["urls_scanned"]) >= 1
    assert result["urls_scanned"][0]["label"] == 1


def test_scan_message_benign():
    """Verify benign communication produces low risk and clean verdict."""
    clean_text = "Hi team, please find the updated project slides at https://www.google.com/presentation."
    result = scan_message(clean_text)

    assert result["composite_risk_score"] < 45
    assert "BENIGN" in result["message_risk_verdict"] or "CLEAN" in result["message_risk_verdict"] or "LOW" in result["message_risk_verdict"]
    assert len(result["urls_scanned"]) == 1
    assert result["urls_scanned"][0]["label"] == 0
