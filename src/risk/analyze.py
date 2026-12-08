"""
End-to-End URL Threat and Social Engineering Analysis Pipeline.
Combines:
1. Historical Threat Intelligence Blocklist Lookups
2. Multi-Layer Feature Extraction
3. Machine Learning Inference Model
4. Behavioral & Structural Indicator Detection
5. Adaptive Multi-Factor Risk Scoring
6. User-Facing Warning Advisory Generation
"""
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Optional

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.data.blocklist import check_threat_intel
from src.models.predict import predict_url
from src import config as app_config
from src.risk.indicators import detect_indicators
from src.risk.homoglyph import detect_homoglyph_impersonation
from src.risk.redirect_analyzer import analyze_redirect_chain
from src.risk.threat_mapping import map_indicators_to_frameworks
from src.risk.scoring import compute_risk_score
from src.risk.warnings import generate_warning
from src.utils.helpers import normalize_url, is_valid_url
from src.utils.logger import get_logger

logger = get_logger("url_analyzer")

def analyze_url(
    url: str,
    include_html: bool = False,
    enable_network: bool = False,
    enable_redirect: bool = False
) -> Dict[str, Any]:
    """
    Performs full security analysis for a single URL.
    Returns complete report dictionary.
    """
    if not is_valid_url(url):
        raise ValueError(f"Invalid URL supplied: '{url}'. Please provide a valid web address.")

    normalized = normalize_url(url)

    # 1. Threat Intel Check
    threat_intel = check_threat_intel(normalized)

    # 2. ML Prediction & Feature Extraction
    ml_result = predict_url(normalized, include_html=include_html, enable_network=enable_network)
    label = ml_result["label"]
    prob = ml_result["probability"]
    features = ml_result["features"]

    # 2b. Homoglyph / IDN confusable check (always offline) + Opt-In Redirect Chain Analysis
    homoglyph_info = detect_homoglyph_impersonation(normalized)
    redirect_allowed = bool((enable_redirect or app_config.REDIRECT_ANALYSIS_ENABLED) and (not app_config.OFFLINE_MODE))
    redirect_info = analyze_redirect_chain(normalized, enabled=redirect_allowed)

    # 3. Detect Indicators & Social Engineering Tactics
    indicators = detect_indicators(
        normalized,
        features,
        threat_intel,
        redirect_analysis=redirect_info,
        homoglyph_analysis=homoglyph_info,
    )

    # 3b. MITRE ATT&CK & Social Engineering Framework Mapping
    framework_mapping = map_indicators_to_frameworks(indicators)

    # 4. Adaptive Risk Scoring
    risk_score, risk_level, breakdown = compute_risk_score(prob, indicators, threat_intel)

    # If risk_score is high or threat intel matches, force verdict label to 1 (phishing)
    final_verdict_label = 1 if (risk_score >= 50 or threat_intel.get("match")) else 0
    verdict_text = "Phishing Website" if final_verdict_label == 1 else "Legitimate Website"

    # 5. Warning Advisory
    warning = generate_warning(risk_level, risk_score, indicators)

    return {
        "url": normalized,
        "verdict": verdict_text,
        "label": final_verdict_label,
        "probability": prob,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "threat_intel_match": threat_intel,
        "indicators": indicators,
        "warning": warning,
        "scoring_breakdown": breakdown,
        "features": features,
        "threshold_applied": ml_result.get("threshold_applied", 0.45),
        "html_skipped_offline": ml_result.get("html_skipped_offline", False),
        "homoglyph_analysis": homoglyph_info,
        "redirect_analysis": redirect_info,
        "top_contributing_features": ml_result.get("top_contributing_features", []),
        "mitre_techniques": framework_mapping.get("mitre_techniques", []),
        "social_engineering_principles": framework_mapping.get("social_engineering_principles", []),
        "attack_technique_tags": framework_mapping.get("attack_technique_tags", []),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

if __name__ == "__main__":
    test_urls = [
        "http://paypal.account-verify.xyz/login.php",
        "https://www.google.com/search?q=cybersecurity",
        "http://chaseonline-banking-auth.xyz/signin"
    ]
    for u in test_urls:
        report = analyze_url(u)
        print(f"\nReport for {u}:")
        print(f"  Score: {report['risk_score']} ({report['risk_level']}) | Verdict: {report['verdict']}")
        print(f"  Indicators: {len(report['indicators'])}")
        print(f"  Headline: {report['warning']['headline']}")
