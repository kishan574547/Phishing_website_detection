"""
Tests for Adversarial Mutation Generator and Evaluator.
Validates string-level mutation coverage across all 10 evasion categories.
"""
import pytest
from src.adversarial.mutation_generator import generate_adversarial_suite, TECHNIQUE_GENERATORS, SEED_TARGETS
from src.adversarial.evaluator import evaluate_adversarial_suite


def test_mutation_generator_produces_all_techniques():
    """Verify all 10 mutation categories are generated."""
    variants = generate_adversarial_suite()
    assert len(variants) > 200, f"Expected >200 variants, got {len(variants)}"

    expected_techniques = {
        "typosquatting",
        "homograph_punycode",
        "subdomain_stuffing",
        "at_symbol_credential",
        "long_url_padding",
        "hyphen_digit_insertion",
        "path_keyword_stuffing",
        "shortener_wrappers",
        "percent_encoding",
        "ip_in_host"
    }

    found_techniques = {v["technique"] for v in variants}
    missing = expected_techniques - found_techniques
    assert not missing, f"Missing mutation categories: {missing}"


def test_mutation_variants_have_required_fields():
    """Verify each mutation variant contains non-empty metadata and valid URL structure."""
    variants = generate_adversarial_suite()
    brands = {t["brand"] for t in SEED_TARGETS}
    for v in variants:
        assert v["technique"] in TECHNIQUE_GENERATORS, f"Unknown technique {v['technique']}"
        assert v["target_brand"] in brands, f"Unknown brand {v['target_brand']}"
        assert v["url"].startswith(("http://", "https://")), f"Malformed URL: {v['url']}"


def test_ip_in_host_covers_all_radices():
    """Verify IP in host mutations generate dotted-decimal, DWORD, and hex/octal variants."""
    variants = generate_adversarial_suite()
    ip_variants = [v for v in variants if v["technique"] == "ip_in_host"]
    assert len(ip_variants) >= 40

    urls = [v["url"] for v in ip_variants]
    # Standard dotted
    assert any("192.168." in u for u in urls)
    # DWORD integer
    assert any("3232235876" in u for u in urls)
    # Hex
    assert any("0xc0" in u for u in urls)
    # Octal
    assert any("0300" in u for u in urls)


def test_evaluator_slice():
    """Test evaluation on a representative slice of variants."""
    variants = generate_adversarial_suite()[:10]
    df, stats, top_weaknesses = evaluate_adversarial_suite(variants)

    assert len(df) == 10
    assert len(stats) > 0
    for tech, data in stats.items():
        assert "total_tested" in data
        assert "detected" in data
        assert "evaded" in data
        assert "evasion_rate_pct" in data
        assert 0.0 <= data["evasion_rate_pct"] <= 100.0

    assert isinstance(top_weaknesses, list)
