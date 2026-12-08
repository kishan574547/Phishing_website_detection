"""
Tests for Report Fraud feature:
1. Official channels JSON validation (https:// URLs, official .gov.in domains, helpline 1930).
2. Frontend external link safety check (target="_blank" and rel="noopener noreferrer").
3. Evidence summary HTML escaping on malicious URLs/messages.
4. Route check for /api/plus/report-channels.
"""
import re
import sys
from pathlib import Path
from urllib.parse import urlparse
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.main import app
from plus.services.report_channels import build_evidence_summary, load_report_channels

client = TestClient(app)
OFFICIAL_DOMAINS = ("cybercrime.gov.in", "sancharsaathi.gov.in")


def test_report_channels_json_official_urls_and_phone():
    data = load_report_channels()
    assert data["defaultCountry"] == "IN"
    india = data["countries"]["IN"]
    channels = india["channels"]
    assert len(channels) == 4

    url_channels = [c for c in channels if c.get("type") == "url"]
    phone_channels = [c for c in channels if c.get("type") == "phone"]

    assert len(url_channels) == 3
    for ch in url_channels:
        u = ch["url"]
        assert u.startswith("https://"), f"Non-HTTPS official URL: {u}"
        host = urlparse(u).hostname or ""
        assert any(host == dom or host.endswith(f".{dom}") for dom in OFFICIAL_DOMAINS), f"Unexpected domain {host}"
        assert ch.get("lastVerified")

    assert len(phone_channels) == 1
    assert phone_channels[0]["phone"] == "1930"

    resp = client.get("/api/plus/report-channels")
    assert resp.status_code == 200
    assert resp.json()["defaultCountry"] == "IN"


def test_frontend_official_links_have_noopener_noreferrer():
    flow_file = ROOT / "frontend" / "src" / "plus" / "report" / "ReportChannelsFlow.jsx"
    text = flow_file.read_text(encoding="utf-8")
    # Locate the external URL anchor block (not tel: link)
    assert 'href={channel.url}' in text
    external_anchor_matches = re.findall(r"<a\s+[^>]*href=\{channel\.url\}[^>]*>", text, re.DOTALL)
    assert len(external_anchor_matches) == 1
    anchor_tag = external_anchor_matches[0]
    assert 'target="_blank"' in anchor_tag
    assert 'rel="noopener noreferrer"' in anchor_tag


def test_evidence_summary_escapes_html_in_url_and_message():
    xss_url_scan = {
        "url": 'http://evil-phish.xyz/login?next=<script>alert("xss")</script>',
        "verdict": 'Phishing <img src=x onerror=alert(1)>',
        "risk_score": 94,
        "risk_level": "HIGH",
        "indicators": [{"title": '<b>Brand Spoof</b>'}],
        "timestamp": "2026-12-06T23:00:00Z",
    }
    summary = build_evidence_summary(xss_url_scan)
    assert "<script>" not in summary
    assert "<img" not in summary
    assert "<b>" not in summary
    assert "&lt;script&gt;" in summary
    assert "evil-phish.xyz" in summary

    xss_msg_scan = {
        "message_text": "URGENT <iframe src='evil'> Call now",
        "message_risk_verdict": "CRITICAL SMISHING THREAT",
        "composite_risk_score": 88,
        "detected_keywords": ["urgent", "<script>"],
    }
    msg_summary = build_evidence_summary(xss_msg_scan)
    assert "<iframe" not in msg_summary
    assert "<script>" not in msg_summary
    assert "&lt;iframe" in msg_summary

    # Confirm frontend helper also implements escapeHtmlChars
    js_utils = (ROOT / "frontend" / "src" / "plus" / "report" / "reportUtils.js").read_text(encoding="utf-8")
    assert "escapeHtmlChars" in js_utils
    assert "&lt;" in js_utils and "&gt;" in js_utils
