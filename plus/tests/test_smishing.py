"""
Phase 2 tests: Indian Smishing & Multilingual Scanner covering all 7 scam packs,
5 language modes (English, Hindi Devanagari, Tamil script, Hinglish, Tanglish),
URL extraction reuse, and benign control handling.
"""
import sys
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.main import app

client = TestClient(app)


@pytest.mark.parametrize(
    "category,text,expected_lang",
    [
        (
            "upi_kyc",
            "URGENT: Your Paytm KYC has expired today. Complete your KYC now: http://paytm-kyc-update.xyz/verify",
            "English",
        ),
        (
            "bank_account_block",
            "सूचना: आपका एसबीआई खाता और नेटबैंकिंग ब्लॉक किया जा रहा है। बैंक खाता बंद हो जाएगा: http://sbi-alert.xyz/pan",
            "Hindi (Devanagari)",
        ),
        (
            "electricity_bill",
            "அவசர அறிவிப்பு: மின் கட்டணம் செலுத்தவில்லை என்பதால் இன்று இரவு மின்சாரம் துண்டிக்கப்படும்: http://tneb-alert.icu/bill",
            "Tamil",
        ),
        (
            "courier_customs",
            "Alert: Aapka parcel customs me fasa hai, jaldi address update kare parcel ke liye: http://customs-in.xyz/pay",
            "Hinglish",
        ),
        (
            "income_tax_refund",
            "Good news: Income tax refund vandhiruku, udane bank details confirm pannunga: http://efiling-tn.xyz/claim",
            "Tanglish",
        ),
        (
            "job_lottery",
            "Work from home part time job! Like YouTube videos and earn Rs 3000 daily via WhatsApp: http://daily-task-wfh.buzz/join",
            "English",
        ),
        (
            "fake_otp",
            "Urgent alert: Share the OTP or install AnyDesk immediately to cancel unauthorized transfer.",
            "English",
        ),
    ],
)
def test_smishing_categories_and_languages(category, text, expected_lang):
    resp = client.post("/api/plus/smishing-scan", json={"message": text})
    assert resp.status_code == 200
    data = resp.json()
    assert data["scam_category"]["id"] == category
    assert expected_lang in data["detected_languages"]
    assert data["composite_risk_score"] >= 50
    assert len(data["matched_phrases"]) >= 1
    assert len(data["matched_tactics"]) >= 1
    assert len(data["psychological_principles"]) >= 1


def test_smishing_benign_message_stays_low_risk():
    resp = client.post(
        "/api/plus/smishing-scan",
        json={"message": "Reminder: Our weekly Python capstone study meeting starts at 4 PM in Lab 3."},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["scam_category"]["id"] == "none"
    assert data["risk_level"] == "LOW"
    assert data["composite_risk_score"] < 34


def test_smishing_samples_endpoint_has_at_least_30_synthetic_samples():
    resp = client.get("/api/plus/smishing-samples")
    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] >= 30
    assert all("[SYNTHETIC]" in s["label"] for s in data["samples"])
