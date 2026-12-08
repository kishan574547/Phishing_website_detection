"""
Phase 3 tests: Offline Email (.eml) Analyzer covering .eml upload, 2MB cap,
header mismatch, display-name brand spoofing, SPF/DKIM/DMARC fails,
double-extension attachments, link text vs href mismatch, HTML XSS safety,
and benign email clearance.
"""
import sys
from pathlib import Path
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.main import app
from plus.config_plus import MAX_EMAIL_UPLOAD_BYTES, PLUS_DATA_DIR

client = TestClient(app)


def test_email_scan_sample_phish_eml_upload():
    sample_path = PLUS_DATA_DIR / "samples" / "sample_phish_paypal.eml"
    assert sample_path.exists()
    with open(sample_path, "rb") as f:
        resp = client.post(
            "/api/plus/email-scan",
            files={"file": ("sample_phish_paypal.eml", f, "message/rfc822")},
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] == "HIGH"
    assert data["html_rendered"] is False
    assert "<script>" not in data["sanitized_plain_text"]
    assert "<script>" not in data["headers"]["subject"]

    checks = {c["id"]: c["status"] for c in data["checks"]}
    assert checks["header_alignment"] == "FAIL"
    assert checks["display_brand_spoof"] == "FAIL"
    assert checks["auth_spf"] == "FAIL"
    assert checks["auth_dkim"] == "FAIL"
    assert checks["auth_dmarc"] == "FAIL"
    assert checks["attachments"] == "FAIL"
    assert checks["link_mismatch"] == "FAIL"
    assert checks["urgency_language"] == "FAIL"
    assert len(data["urls_detected"]) >= 1


def test_email_scan_legitimate_eml_json():
    sample_path = PLUS_DATA_DIR / "samples" / "sample_legit_github.eml"
    raw = sample_path.read_text(encoding="utf-8")
    resp = client.post("/api/plus/email-scan", json={"raw_email": raw})
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] == "LOW"
    checks = {c["id"]: c["status"] for c in data["checks"]}
    assert checks["header_alignment"] == "PASS"
    assert checks["display_brand_spoof"] == "PASS"
    assert checks["auth_spf"] == "PASS"
    assert checks["auth_dkim"] == "PASS"
    assert checks["auth_dmarc"] == "PASS"


def test_email_scan_rejects_oversized_eml():
    big_bytes = b"Subject: Too Big\r\n\r\n" + (b"A" * (MAX_EMAIL_UPLOAD_BYTES + 10))
    resp = client.post(
        "/api/plus/email-scan",
        files={"file": ("oversized.eml", big_bytes, "message/rfc822")},
    )
    assert resp.status_code == 413


def test_email_samples_list_endpoint():
    resp = client.get("/api/plus/email-samples")
    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] >= 3
