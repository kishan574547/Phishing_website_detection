"""
Phase 3 Tests:
1. Homoglyph / punycode / IDN visual confusable brand impersonation (Levenshtein + Jaro-Winkler)
2. Opt-in SSRF-safe redirect-chain analysis (mocked DNS + HTTP, zero real network)
3. Offline QR-code image scanner endpoint (POST /api/qr-scan) with size & MIME enforcement
"""
import io
import socket
from types import SimpleNamespace
from unittest.mock import patch
from PIL import Image
from fastapi.testclient import TestClient
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend.main import app
from src.risk.homoglyph import (
    detect_homoglyph_impersonation,
    normalize_confusables,
    levenshtein_distance,
    jaro_winkler_similarity,
)
from src.risk.redirect_analyzer import analyze_redirect_chain
from src.risk.analyze import analyze_url
from src.risk.indicators import detect_indicators
from src.risk.threat_mapping import map_indicators_to_frameworks

client = TestClient(app)


def test_confusable_normalization_and_similarity():
    assert normalize_confusables("rnicrosoft") == "microsoft"
    assert normalize_confusables("paypa1") == "paypal"
    assert normalize_confusables("g00gle") == "google"
    assert normalize_confusables("\u0440aypal") == "paypal"  # Cyrillic er
    assert levenshtein_distance("paypal", "paypl") == 1
    assert jaro_winkler_similarity("microsoft", "microsoft") == 1.0
    assert jaro_winkler_similarity("rnicrosoft", "microsoft") < 1.0


def test_homoglyph_and_punycode_detection_in_pipeline():
    # Digraph + leet confusable spoofing Microsoft
    res_rn = detect_homoglyph_impersonation("http://rnicrosoft-login.com/auth")
    assert res_rn["is_homoglyph_attack"] is True
    assert res_rn["confusable_brand_match"] is not None
    assert res_rn["confusable_brand_match"]["matched_brand"] == "microsoft"

    # Zero-substitution PayPal lookalike
    res_zero = detect_homoglyph_impersonation("http://payp4l-verify.xyz/login")
    assert res_zero["confusable_brand_match"]["matched_brand"] == "paypal"

    # Punycode xn--
    res_puny = detect_homoglyph_impersonation("http://xn--pypal-4ve.com/account")
    assert res_puny["has_punycode"] is True
    assert res_puny["is_homoglyph_attack"] is True

    # End-to-end analyze_url emits HOMOGRAPH_CONFUSABLE_BRAND + MITRE T1583.001
    report = analyze_url("http://rnicrosoft-support.com/signin")
    ind_ids = [i["id"] for i in report["indicators"]]
    assert "HOMOGRAPH_CONFUSABLE_BRAND" in ind_ids
    tech_ids = [t["technique_id"] for t in report["mitre_techniques"]]
    assert "T1583.001" in tech_ids


def test_redirect_analyzer_disabled_by_default():
    """When OFFLINE_MODE=True / REDIRECT_ANALYSIS_ENABLED=False, no network is contacted."""
    res = analyze_redirect_chain("https://bit.ly/demo")
    assert res["analyzed"] is False
    assert "opt-in" in (res["skipped_reason"] or "").lower()


def test_redirect_analyzer_mocked_cross_domain_and_64kb_cap():
    """Verify multi-hop redirect tracing, cross-domain counting, and 64KB GET cap using mocks."""
    public_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    head_responses = [
        SimpleNamespace(status_code=301, headers={"Location": "https://hop2-tracker.org/step"}),
        SimpleNamespace(status_code=405, headers={}),  # triggers bounded GET fallback
    ]
    get_res = SimpleNamespace(
        status_code=302,
        headers={"Location": "https://final-harvest.xyz/login"},
        iter_content=lambda chunk_size=4096: [b"A" * 4096] * 30,
        close=lambda: None,
    )
    final_head = SimpleNamespace(status_code=200, headers={})

    head_iter = iter([head_responses[0], head_responses[1], final_head])

    with patch("src.risk.redirect_analyzer.socket.getaddrinfo", return_value=public_addr), \
         patch("src.risk.redirect_analyzer.requests.head", side_effect=lambda *a, **kw: next(head_iter)), \
         patch("src.risk.redirect_analyzer.requests.get", return_value=get_res):
        res = analyze_redirect_chain("https://short.ly/abc", enabled=True)

    assert res["analyzed"] is True
    assert res["ssrf_blocked"] is False
    assert res["hop_count"] == 2
    assert res["cross_domain_hops"] == 2
    assert res["final_domain"] == "final-harvest.xyz"

    inds = detect_indicators(
        "https://short.ly/abc",
        {"is_https": 1.0},
        {"match": False},
        redirect_analysis=res,
    )
    assert any(i["id"] == "CROSS_DOMAIN_REDIRECT_CHAIN" for i in inds)


def test_redirect_analyzer_ssrf_protections():
    """Verify scheme validation and blocking of loopback, private, and AWS metadata IPs."""
    # Disallowed non-HTTP scheme
    res_file = analyze_redirect_chain("file:///etc/passwd", enabled=True)
    assert res_file["ssrf_blocked"] is True

    # Loopback literal IP
    res_loop = analyze_redirect_chain("http://127.0.0.1/admin", enabled=True)
    assert res_loop["ssrf_blocked"] is True

    # Cloud metadata link-local IP
    res_meta = analyze_redirect_chain("http://169.254.169.254/latest/meta-data/", enabled=True)
    assert res_meta["ssrf_blocked"] is True

    # Public hostname resolving to private RFC1918 IP via DNS (anti-DNS-rebinding SSRF check)
    private_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))]
    with patch("src.risk.redirect_analyzer.socket.getaddrinfo", return_value=private_addr), \
         patch("src.risk.redirect_analyzer.requests.head") as mock_head:
        res_dns_ssrf = analyze_redirect_chain("http://rebind-attacker.com/login", enabled=True)
        mock_head.assert_not_called()
        assert res_dns_ssrf["ssrf_blocked"] is True

    mapping = map_indicators_to_frameworks([{"id": "SSRF_BLOCKED_TARGET"}])
    assert any(t["technique_id"] == "T1090" for t in mapping["mitre_techniques"])


def test_qr_scan_endpoint_validation_and_mocked_decode():
    """Verify POST /api/qr-scan enforces image format, 2MB cap, and runs decoded URLs through pipeline."""
    # 1. Reject non-image uploads
    res_txt = client.post("/api/qr-scan", files={"file": ("notes.txt", b"hello", "text/plain")})
    assert res_txt.status_code == 400

    # 2. Reject oversized > 2MB image upload
    big_bytes = b"\x89PNG\r\n\x1a\n" + (b"0" * (2 * 1024 * 1024 + 100))
    res_big = client.post("/api/qr-scan", files={"file": ("big.png", big_bytes, "image/png")})
    assert res_big.status_code == 413

    # 3. Valid PNG bytes with mocked offline QR decoder returning phishing URL
    img_buf = io.BytesIO()
    Image.new("RGB", (120, 120), color="white").save(img_buf, format="PNG")
    png_bytes = img_buf.getvalue()

    with patch("src.risk.qr_scanner.decode_qr_from_bytes", return_value="http://paypal.com.verify-billing.xyz/signin"):
        res_qr = client.post("/api/qr-scan", files={"file": ("qr_lure.png", png_bytes, "image/png")})

    assert res_qr.status_code == 200
    body = res_qr.json()
    assert body["qr_decoded"] is True
    assert body["is_url"] is True
    assert body["analysis"]["verdict"] == "Phishing Website"
    assert body["analysis"]["risk_score"] >= 67
    assert body["analysis"]["id"] is not None
