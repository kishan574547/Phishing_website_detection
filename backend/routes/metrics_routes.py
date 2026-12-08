"""
API routes for model performance telemetry and demo benchmark test cases.
"""
import json
from fastapi import APIRouter, HTTPException
from typing import Dict, Any, List
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import METRICS_PATH, REPORTS_DIR

router = APIRouter(prefix="/api", tags=["Model Telemetry"])

# Curated benchmark test URLs (10 phishing examples and 10 legitimate examples) for demo
DEMO_SAMPLE_URLS = {
    "phishing": [
        {
            "name": "PayPal Brand Impersonation in Subdomain",
            "url": "http://paypal.com.account-update.xyz/login.php?cmd=verify",
            "tactic": "Authority Impersonation & Credential Harvesting"
        },
        {
            "name": "Apple ID Billing Verification Phish",
            "url": "https://appleid.apple.com.verify-billing-notice.com/account/login",
            "tactic": "Deceptive Subdomain Mimicry"
        },
        {
            "name": "Chase Online Banking Auth Trap",
            "url": "http://chaseonline-banking-auth.xyz/signin?token=93821",
            "tactic": "Financial Credential Harvesting"
        },
        {
            "name": "Wells Fargo Customer Support Phish",
            "url": "http://wellsfargocustomersupport.top/verify.html",
            "tactic": "Support Impersonation & Suspicious TLD"
        },
        {
            "name": "Raw IP Address Banking Phish",
            "url": "http://192.168.1.100/secure-bank-login/index.html",
            "tactic": "Evasion & Non-DNS Hosting"
        },
        {
            "name": "Binance Crypto Wallet Drainer Phish",
            "url": "http://binance-account-recovery.support-verification.info/auth",
            "tactic": "Urgency & Crypto Asset Theft"
        },
        {
            "name": "Netflix Billing Renewal Lockout",
            "url": "http://netflix-billing-renewal-help.cam/update/card",
            "tactic": "Payment Card Theft & Suspicious TLD"
        },
        {
            "name": "Google Drive Shared Document Phish",
            "url": "https://google-drive-security-auth.cf/document/view?id=992",
            "tactic": "Cloud Credential Harvesting"
        },
        {
            "name": "MetaMask Recovery Seed Phrase Trap",
            "url": "http://metamask-recovery-seed-phrase.click/import/vault.php",
            "tactic": "Private Key / Seed Extraction"
        },
        {
            "name": "Bank of America Account Alert Scam",
            "url": "http://bankofamerica-alert-account-lock.vip/login/index.html",
            "tactic": "Fear-Induced Panic & Urgency"
        }
    ],
    "legitimate": [
        {
            "name": "Google Search Engine",
            "url": "https://www.google.com/search?q=machine+learning+security",
            "category": "Search & Tech"
        },
        {
            "name": "Wikipedia Cybersecurity Article",
            "url": "https://en.wikipedia.org/wiki/Phishing",
            "category": "Reference & Encyclopedia"
        },
        {
            "name": "Official GitHub Repository",
            "url": "https://github.com/scikit-learn/scikit-learn",
            "category": "Developer Platform"
        },
        {
            "name": "Official Chase Bank Portal",
            "url": "https://www.chase.com",
            "category": "Verified Financial Institution"
        },
        {
            "name": "Official PayPal Global Site",
            "url": "https://www.paypal.com/us/home",
            "category": "Verified Payment Provider"
        },
        {
            "name": "Python Software Foundation Documentation",
            "url": "https://docs.python.org/3/library/urllib.parse.html",
            "category": "Technical Documentation"
        },
        {
            "name": "Massachusetts Institute of Technology (MIT)",
            "url": "https://web.mit.edu/education",
            "category": "Academic Institution (.edu)"
        },
        {
            "name": "World Health Organization (WHO)",
            "url": "https://www.who.int/emergencies/disease-outbreak-news",
            "category": "International Organization (.int)"
        },
        {
            "name": "National Aeronautics and Space Administration (NASA)",
            "url": "https://www.nasa.gov/missions",
            "category": "Government Agency (.gov)"
        },
        {
            "name": "Mozilla Developer Network (MDN Web Docs)",
            "url": "https://developer.mozilla.org/en-US/docs/Web/Security",
            "category": "Web Security Reference"
        }
    ]
}

@router.get("/metrics")
def get_model_metrics():
    """Returns stored champion model metrics, confusion matrices, and feature importances."""
    if not METRICS_PATH.exists():
        raise HTTPException(status_code=404, detail="Metrics artifact not found. Please run model training.")
    try:
        with open(METRICS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to read metrics artifact: {e}")

@router.get("/sample-urls")
def get_sample_benchmark_urls():
    """Returns 10 verified phishing and 10 legitimate example URLs for live demo evaluation."""
    return DEMO_SAMPLE_URLS
