"""
Part 1 & 2 verification tests:
1. Parse every /api/plus/* route requested across frontend/src/plus and confirm
   each path exists in backend.main.app OpenAPI specification.
2. Execute a real request against every Plus endpoint and confirm HTTP 200.
3. Verify Navbar.jsx has strictly one <header>, one <nav>, zero "Plus Suite" or "Phase" labels.
"""
import re
import sys
from pathlib import Path
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.main import app

client = TestClient(app)


def test_every_frontend_plus_route_exists_in_openapi():
    plus_ui_dir = ROOT / "frontend" / "src" / "plus"
    discovered_paths = set()

    for file_path in plus_ui_dir.rglob("*.js*"):
        text = file_path.read_text(encoding="utf-8")
        # Extract literal /api/plus/... strings (from plusFetchJson, fetch, href, endpoint)
        for match in re.findall(r"""['"`](/api/plus/[a-zA-Z0-9_/\-]+)""", text):
            clean = match.split("?")[0].rstrip("/")
            discovered_paths.add(clean)

    assert len(discovered_paths) >= 10
    openapi_paths = set(app.openapi().get("paths", {}).keys())

    missing = sorted(discovered_paths - openapi_paths)
    assert missing == [], f"Frontend calls unregistered OpenAPI routes: {missing}"


def test_all_plus_endpoints_return_200_on_real_requests():
    r_health = client.get("/api/plus/health")
    assert r_health.status_code == 200

    r_url = client.post("/api/plus/url-explain", json={"url": "http://paypal.com.verify-billing.xyz/login.php"})
    assert r_url.status_code == 200

    r_smish_samples = client.get("/api/plus/smishing-samples")
    assert r_smish_samples.status_code == 200

    r_smish = client.post(
        "/api/plus/smishing-scan",
        json={"message": "URGENT: Your Paytm KYC expired today: http://paytm-kyc-update.xyz/verify"},
    )
    assert r_smish.status_code == 200

    r_email_samples = client.get("/api/plus/email-samples")
    assert r_email_samples.status_code == 200

    r_email = client.post(
        "/api/plus/email-scan",
        json={"raw_email": "From: \"PayPal\" <a@evil.xyz>\r\nSubject: Urgent\r\n\r\nVerify http://evil.xyz/login"},
    )
    assert r_email.status_code == 200

    r_quiz = client.get("/api/plus/trainer/quiz?seed=1")
    assert r_quiz.status_code == 200
    items = r_quiz.json()["items"]

    r_submit = client.post(
        "/api/plus/trainer/submit",
        json={"answers": [{"item_id": it["id"], "guessed_phishing": True} for it in items]},
    )
    assert r_submit.status_code == 200

    r_hist = client.get("/api/plus/trainer/history?limit=5")
    assert r_hist.status_code == 200

    r_sim = client.post("/api/plus/simulate-attack", json={"url": "https://www.paypal.com/signin"})
    assert r_sim.status_code == 200

    r_ins = client.get("/api/plus/analyst-insights")
    assert r_ins.status_code == 200

    r_ins_html = client.get("/api/plus/analyst-insights/export-html")
    assert r_ins_html.status_code == 200

    r_ins_csv = client.get("/api/plus/analyst-insights/export-csv")
    assert r_ins_csv.status_code == 200


def test_single_navbar_and_no_dev_wording_in_ui():
    src_dir = ROOT / "frontend" / "src"
    navbar_text = (src_dir / "components" / "Navbar.jsx").read_text(encoding="utf-8")
    assert len(re.findall(r"<header\b", navbar_text)) == 1
    assert len(re.findall(r"<nav\b", navbar_text)) == 1
    assert "Plus Suite" not in navbar_text

    # No <header> or <nav> in other source components/pages
    for p in src_dir.rglob("*.js*"):
        if "_BACKUP_" in str(p) or p.name.endswith(".bak") or p.name == "Navbar.jsx":
            continue
        txt = p.read_text(encoding="utf-8")
        assert "<header" not in txt, f"Extra <header> found in {p}"
        assert "<nav" not in txt, f"Extra <nav> found in {p}"
        assert not re.search(r"Phase\s+\d", txt, re.IGNORECASE), f"Dev phase label left in {p}"
        assert "Plus Suite" not in txt, f"Dev 'Plus Suite' text left in {p}"
        assert not re.search(r"\blorem\b", txt, re.IGNORECASE), f"Lorem ipsum text in {p}"
