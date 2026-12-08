"""
Feature Parity & Bounds Safety Tests for Native C Engine.
Compares C engine outputs against Python implementation across diverse URL structures.
"""
import pytest
from src.features.c_engine_wrapper import extract_features_via_c, is_c_engine_available
from src.features.lexical import extract_lexical_features as py_extract_lexical

TEST_URLS = [
    "https://www.google.com/search?q=cybersecurity+threats",
    "http://paypal.account-verify.xyz/login.php?user=@secure",
    "http://192.168.1.100:8080/bank/login.html",
    "https://appleid.apple.com.verify-billing-notice.com/account",
    "http://xn--pypal-4ve.com/account/security",
    "http://update-system.xyz/@secure.bankofamerica.com/login",
    "http://legit-cdn.com//login//account//verification.html",
    "https://chase.com/personal-banking",
    "http://bit.ly/secure-account-redirect"
]

def test_c_engine_is_built():
    """Verifies that c_engine.exe exists and is accessible."""
    assert is_c_engine_available(), "C engine binary (c_engine.exe) should be compiled and present."

@pytest.mark.parametrize("url", TEST_URLS)
def test_c_engine_feature_parity(url):
    """
    Verifies that numeric features extracted by C engine match
    Python extract_lexical_features within strict tolerance.
    """
    c_res = extract_features_via_c(url)
    assert c_res["engine"] == "C99_bounds_safe_lexical_engine"
    c_features = c_res["features"]
    py_features = py_extract_lexical(url)

    # Common core features
    core_features = [
        "url_length", "hostname_length", "path_length",
        "num_dots", "num_hyphens", "num_underscores", "num_at",
        "num_question_marks", "num_equals", "num_ampersands", "num_percent",
        "num_digits", "is_ip_address", "is_shortener",
        "suspicious_keyword_count", "shannon_entropy", "digit_to_letter_ratio",
        "has_double_slash_in_path", "suspicious_tld", "is_punycode",
        "brand_in_subdomain_or_path"
    ]

    for feat in core_features:
        assert feat in c_features, f"Missing {feat} in C features"
        assert feat in py_features, f"Missing {feat} in Python features"
        # Tolerance check
        if feat in ["shannon_entropy", "digit_to_letter_ratio"]:
            assert c_features[feat] == pytest.approx(py_features[feat], abs=0.05), (
                f"Feature '{feat}' mismatch on {url}: C={c_features[feat]}, Py={py_features[feat]}"
            )
        else:
            assert c_features[feat] == pytest.approx(py_features[feat], abs=0.01), (
                f"Feature '{feat}' mismatch on {url}: C={c_features[feat]}, Py={py_features[feat]}"
            )

def test_c_engine_bounds_safety():
    """Tests extreme lengths and malformed inputs to ensure bounds safety without crashing."""
    # Extremely long URL > 3000 chars
    long_url = "http://example.com/padding?" + ("token=abcdef1234567890&" * 150)
    res = extract_features_via_c(long_url)
    assert res is not None
    assert "features" in res
    assert res["features"]["url_length"] > 2000

    # Unusual characters
    funky_url = "http://bad.domain.xyz/path/with spaces and %20%25%ff?param=<script>"
    res_funky = extract_features_via_c(funky_url)
    assert res_funky is not None
    assert "features" in res_funky

