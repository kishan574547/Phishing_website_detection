"""
Phase 5b: Defensive Attack Simulator Service.
Imports the existing src.adversarial.mutation_generator unchanged, generates
string-level evasion mutations for a user-supplied URL, and evaluates how well
the existing analyze_url detector catches each synthetic mutation.
Zero network traffic; zero operational phishing artifacts generated.
"""
import re
from typing import Any, Dict, List
import tldextract

from src.adversarial.mutation_generator import generate_adversarial_suite
from src.risk.analyze import analyze_url
from src.utils.helpers import is_valid_url, normalize_url


_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def run_live_attack_simulation(url: str) -> Dict[str, Any]:
    """
    Generate string-level adversarial mutations from a user URL and evaluate
    detection vs evasion rates live across all 10 techniques.
    """
    if not is_valid_url(url):
        raise ValueError(f"Invalid URL supplied: '{url}'.")

    normalized = normalize_url(url)
    ext = _EXTRACTOR(normalized)
    raw_brand = re.sub(r"[^a-z0-9]", "", (ext.domain or "").lower())
    brand = raw_brand if len(raw_brand) >= 3 else "securebrand"
    reg_domain = f"{ext.domain}.{ext.suffix}".strip(".") if ext.suffix else (ext.domain or "example.com")

    target = {
        "brand": brand,
        "domain": reg_domain,
        "url": normalized,
    }
    mutants = generate_adversarial_suite(targets=[target])

    variants: List[Dict[str, Any]] = []
    tech_stats: Dict[str, Dict[str, Any]] = {}
    detected_count = 0

    for item in mutants:
        tech = item["technique"]
        mutant_url = item["url"]
        if tech not in tech_stats:
            tech_stats[tech] = {"technique": tech, "total": 0, "detected": 0, "missed": 0}

        try:
            res = analyze_url(mutant_url, include_html=False, enable_network=False, enable_redirect=False)
            is_detected = bool(res.get("label") == 1 or res.get("risk_score", 0) >= 50)
            verdict = res.get("verdict", "Analyzed")
            risk_score = int(res.get("risk_score", 0))
            risk_level = res.get("risk_level", "Low Risk")
        except Exception as exc:
            is_detected = False
            verdict = f"Parse Rejected ({exc})"
            risk_score = 0
            risk_level = "Error"

        tech_stats[tech]["total"] += 1
        if is_detected:
            detected_count += 1
            tech_stats[tech]["detected"] += 1
        else:
            tech_stats[tech]["missed"] += 1

        variants.append(
            {
                "technique": tech,
                "url": mutant_url,
                "detected": is_detected,
                "verdict": verdict,
                "risk_score": risk_score,
                "risk_level": risk_level,
            }
        )

    total_variants = len(variants)
    missed_count = total_variants - detected_count
    evasion_rate_pct = round((missed_count / total_variants) * 100.0, 2) if total_variants else 0.0

    technique_breakdown = []
    for stat in tech_stats.values():
        t_tot = stat["total"]
        ev_pct = round((stat["missed"] / t_tot) * 100.0, 2) if t_tot else 0.0
        technique_breakdown.append({**stat, "evasion_rate_pct": ev_pct})
    technique_breakdown.sort(key=lambda x: (-x["evasion_rate_pct"], x["technique"]))

    return {
        "source_url": normalized,
        "target_brand": brand,
        "total_variants": total_variants,
        "detected_count": detected_count,
        "missed_count": missed_count,
        "evasion_rate_pct": evasion_rate_pct,
        "detection_rate_pct": round(100.0 - evasion_rate_pct, 2),
        "technique_summary": technique_breakdown,
        "variants": variants,
        "ethics_notice": (
            "DEFENSIVE ETHICS SCOPE (ETHICS.md): All variants are synthetic, string-level mutations "
            "tested strictly offline against your local detector. Zero live phishing content is generated, "
            "and zero external domains are contacted."
        ),
    }
