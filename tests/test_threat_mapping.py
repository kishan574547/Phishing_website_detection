"""
Tests for Threat Mapping to MITRE ATT&CK and Social Engineering Principles.
"""
import pytest
from src.risk.threat_mapping import (
    map_indicators_to_frameworks,
    MITRE_TECHNIQUE_MAP
)


def test_threat_mapping_mitre_techniques():
    """Verify known indicator IDs map to correct MITRE ATT&CK techniques."""
    indicators = [
        {"id": "IP_ADDRESS_HOST", "name": "IP Address in Hostname"},
        {"id": "SUSPICIOUS_TLD", "name": "High-Risk TLD"},
        {"id": "BRAND_IMPERSONATION", "name": "Brand Spoofing in Subdomain"},
        {"id": "AT_SYMBOL_OBFUSCATION", "name": "At-Symbol Authentication Spoof"},
    ]

    result = map_indicators_to_frameworks(indicators)

    assert "mitre_techniques" in result
    assert "social_engineering_principles" in result
    assert "attack_technique_tags" in result

    tech_ids = [t["technique_id"] for t in result["mitre_techniques"]]
    # IP host maps to T1566.002
    assert "T1566.002" in tech_ids
    # Suspicious TLD maps to T1583.001
    assert "T1583.001" in tech_ids
    # At-symbol maps to T1204.001
    assert "T1204.001" in tech_ids


def test_threat_mapping_social_engineering_principles():
    """Verify social engineering psychological principles are mapped."""
    indicators = [
        {"id": "URGENCY_KEYWORDS", "name": "Urgent Action Keywords"},
        {"id": "BRAND_IMPERSONATION", "name": "Targeted Brand Name Used"},
    ]

    result = map_indicators_to_frameworks(indicators)
    principles = result["social_engineering_principles"]

    assert "Urgency" in principles
    assert "Authority" in principles or "Trust" in principles


def test_threat_mapping_empty_indicators():
    """Verify empty indicators produce clean structure without errors."""
    result = map_indicators_to_frameworks([])
    assert isinstance(result["mitre_techniques"], list)
    assert len(result["mitre_techniques"]) == 0
    assert isinstance(result["attack_technique_tags"], list)
    assert len(result["attack_technique_tags"]) == 0
