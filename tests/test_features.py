"""
Unit tests for Module 2: Multi-Layer Feature Extraction (Lexical, Domain, HTML, and Builder).
"""
import pytest
import pandas as pd
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.features.lexical import extract_lexical_features, calculate_shannon_entropy
from src.features.domain import extract_domain_features
from src.features.html_features import extract_html_features, DEFAULT_HTML_FEATURES
from src.features.build_features import (
    extract_features_single,
    get_feature_names,
    LEXICAL_FEATURE_NAMES,
    DOMAIN_FEATURE_NAMES
)

def test_shannon_entropy():
    # Constant string should have entropy 0
    assert calculate_shannon_entropy("aaaaaa") == 0.0
    # Diverse string should have positive entropy
    ent = calculate_shannon_entropy("a1b2c3d4!@#$")
    assert ent > 2.5

def test_lexical_features_extraction():
    url = "http://paypal.com.account-update.xyz/login.php?cmd=verify#sec"
    feats = extract_lexical_features(url)

    # Check that all lexical keys exist
    for key in LEXICAL_FEATURE_NAMES:
        assert key in feats, f"Missing lexical feature: {key}"

    assert feats["num_dots"] >= 3
    assert feats["num_hyphens"] >= 1
    assert feats["suspicious_keyword_count"] >= 2  # 'update', 'login', 'verify'
    assert feats["suspicious_tld"] == 1.0  # .xyz is suspicious
    assert feats["brand_in_subdomain_or_path"] == 1.0  # paypal in subdomain of account-update.xyz

def test_ip_address_detection():
    ip_url = "http://192.168.1.100/secure-bank-login"
    feats = extract_lexical_features(ip_url)
    assert feats["is_ip_address"] == 1.0

    domain_url = "https://www.google.com"
    feats_legit = extract_lexical_features(domain_url)
    assert feats_legit["is_ip_address"] == 0.0

def test_punycode_detection():
    puny_url = "http://xn--pypal-4ve.com/account"
    feats = extract_lexical_features(puny_url)
    assert feats["is_punycode"] == 1.0

def test_domain_features_extraction():
    url = "https://sub.paypal-portal.xyz:8080/path?redirect=http://evil.com"
    feats = extract_domain_features(url, enable_network=False)

    for key in DOMAIN_FEATURE_NAMES:
        assert key in feats, f"Missing domain feature: {key}"

    assert feats["is_https"] == 1.0
    assert feats["has_custom_port"] == 1.0  # Port 8080
    assert feats["redirect_count_indicator"] >= 1.0
    # Without network, safe fallbacks must be returned
    assert feats["domain_age_days"] == -1.0
    assert feats["dns_record_exists"] == -1.0

def test_html_features_fallback():
    # When disabled, returns safe defaults
    feats = extract_html_features("http://example-fake-nonexistent-domain.xyz", enable_fetch=False)
    assert feats["page_unreachable"] == 1.0
    assert feats["num_forms"] == 0.0

def test_build_features_single_consistency():
    url = "http://paypal.com.verify-account.top/login"
    df = extract_features_single(url, include_html=False)

    assert isinstance(df, pd.DataFrame)
    assert len(df) == 1
    expected_cols = get_feature_names(include_html=False)
    assert list(df.columns) == expected_cols
    # No NaN values allowed
    assert df.isna().sum().sum() == 0
