"""
Adaptive Risk Scoring Engine.
Computes an explainable composite risk score (0-100) combining:
1. ML Model Phishing Probability (65%)
2. Rule-Based Heuristic Indicators (35%)
3. Threat Intelligence Blocklist Override (>= 90-95 points)
Categorizes into Low (0-33), Medium (34-66), and High (67-100) risk bands.
"""
from typing import Dict, Any, List, Tuple
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import RISK_WEIGHTS, RISK_THRESHOLDS

def compute_risk_score(
    probability: float,
    indicators: List[Dict[str, Any]],
    threat_intel_match: Dict[str, Any]
) -> Tuple[int, str, Dict[str, Any]]:
    """
    Computes final risk score (0-100), risk level (Low, Medium, High),
    and mathematical breakdown for complete transparency.
    """
    prob_weight = RISK_WEIGHTS.get("model_prob_weight", 0.65)
    heur_weight = RISK_WEIGHTS.get("heuristic_weight", 0.35)
    threat_override = RISK_WEIGHTS.get("threat_intel_override", 95.0)

    # 1. Model component (0 to 100 * prob_weight)
    model_score = float(probability * 100.0)
    weighted_model = model_score * prob_weight

    # 2. Heuristic component (sum of indicator weights, clamped to 100 max)
    # Ignore threat intel indicator in the heuristic sum because it has an override rule
    heuristic_points = sum(
        ind.get("weight", 10.0) for ind in indicators
        if ind.get("id") != "THREAT_INTEL_MATCH"
    )
    clamped_heuristic = min(100.0, float(heuristic_points))
    weighted_heuristic = clamped_heuristic * heur_weight

    # 3. Base composite score
    composite_score = weighted_model + weighted_heuristic

    # 4. Threat Intel Override
    is_threat_intel_hit = threat_intel_match and threat_intel_match.get("match", False)
    if is_threat_intel_hit:
        final_score = max(composite_score, threat_override)
    else:
        final_score = composite_score

    # Clamp strictly between 0 and 100
    integer_risk_score = int(round(max(0.0, min(100.0, final_score))))

    # 5. Risk category determination
    if integer_risk_score <= RISK_THRESHOLDS["LOW"]["max"]:
        risk_level = "LOW"
    elif integer_risk_score <= RISK_THRESHOLDS["MEDIUM"]["max"]:
        risk_level = "MEDIUM"
    else:
        risk_level = "HIGH"

    breakdown = {
        "raw_model_probability": round(probability, 4),
        "model_contribution": round(weighted_model, 2),
        "heuristic_points_raw": round(heuristic_points, 2),
        "heuristic_contribution": round(weighted_heuristic, 2),
        "threat_intel_override_applied": bool(is_threat_intel_hit),
        "weights_config": {
            "model_prob_weight": prob_weight,
            "heuristic_weight": heur_weight,
            "threat_intel_override": threat_override
        }
    }

    return integer_risk_score, risk_level, breakdown

if __name__ == "__main__":
    pass
