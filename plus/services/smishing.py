"""
Phase 2: Indian Smishing & Multilingual Threat Scanner Service.
Reuses existing src.risk.message_scanner.scan_message for URL extraction
and baseline cues, then enriches with Indian scam packs (UPI/KYC, Banks,
Electricity Bill, Courier/Customs, ITR Refund, Job/Lottery, Fake OTP) across
English, Hindi (Devanagari), Tamil script, Hinglish, and Tanglish.
"""
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

from src.risk.message_scanner import scan_message
from plus.config_plus import PLUS_DATA_DIR


PATTERNS_PATH: Path = PLUS_DATA_DIR / "smishing_patterns.json"
_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_TAMIL_RE = re.compile(r"[\u0B80-\u0BFF]")


@lru_cache(maxsize=1)
def load_smishing_data() -> Dict[str, Any]:
    """Load offline Indian smishing patterns and synthetic samples."""
    with open(PATTERNS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def get_smishing_samples() -> List[Dict[str, Any]]:
    """Return clearly labeled [SYNTHETIC] multi-language Indian smishing test samples."""
    return list(load_smishing_data().get("synthetic_samples", []))


def _detect_scripts_and_languages(text: str, matched_phrases: List[Dict[str, Any]]) -> List[str]:
    langs: List[str] = []
    if _DEVANAGARI_RE.search(text):
        langs.append("Hindi (Devanagari)")
    if _TAMIL_RE.search(text):
        langs.append("Tamil")
    for m in matched_phrases:
        lang = m.get("language")
        if lang and lang not in langs:
            langs.append(lang)
    if re.search(r"[A-Za-z]", text) and not langs:
        langs.append("English")
    return langs


def scan_indian_smishing(message: str) -> Dict[str, Any]:
    """
    Analyze SMS/WhatsApp text reusing scan_message() and overlaying Indian
    multilingual scam pack detection and exact non-overlapping phrase spans.
    """
    clean_text = (message or "").strip()
    if len(clean_text) < 2:
        raise ValueError("Message text must contain at least 2 characters.")

    base = scan_message(clean_text)
    data = load_smishing_data()

    raw_matches: List[Dict[str, Any]] = []
    category_hits: Dict[str, Dict[str, Any]] = {}
    tactic_map: Dict[str, Dict[str, Any]] = {}
    lowered = clean_text.lower()

    for cat in data.get("categories", []):
        cat_id = cat["id"]
        cat_name = cat["name"]
        boost = int(cat.get("severity_boost", 40))

        for tactic_obj in cat.get("tactics", []):
            tactic_name = tactic_obj["tactic"]
            principle = tactic_obj["psychological_principle"]

            for pat in tactic_obj.get("patterns", []):
                phrase = pat["phrase"]
                lang = pat.get("language", "English")
                start_idx = 0
                needle = phrase.lower()
                while True:
                    pos = lowered.find(needle, start_idx)
                    if pos == -1:
                        break
                    end_pos = pos + len(needle)
                    raw_matches.append(
                        {
                            "phrase": clean_text[pos:end_pos],
                            "start": pos,
                            "end": end_pos,
                            "category_id": cat_id,
                            "category_name": cat_name,
                            "tactic": tactic_name,
                            "psychological_principle": principle,
                            "language": lang,
                        }
                    )
                    if cat_id not in category_hits:
                        category_hits[cat_id] = {
                            "id": cat_id,
                            "name": cat_name,
                            "hit_count": 0,
                            "severity_boost": boost,
                        }
                    category_hits[cat_id]["hit_count"] += 1

                    if tactic_name not in tactic_map:
                        tactic_map[tactic_name] = {
                            "tactic": tactic_name,
                            "category_id": cat_id,
                            "category_name": cat_name,
                            "psychological_principle": principle,
                            "matched_phrases": [],
                        }
                    if clean_text[pos:end_pos] not in tactic_map[tactic_name]["matched_phrases"]:
                        tactic_map[tactic_name]["matched_phrases"].append(clean_text[pos:end_pos])

                    start_idx = end_pos

    # Sort matches by start position, prefer longer span on overlap, keep non-overlapping for inline highlight
    raw_matches.sort(key=lambda m: (m["start"], -(m["end"] - m["start"])))
    non_overlapping: List[Dict[str, Any]] = []
    last_end = -1
    for m in raw_matches:
        if m["start"] >= last_end:
            non_overlapping.append(m)
            last_end = m["end"]

    # Determine primary scam category
    sorted_cats = sorted(
        category_hits.values(),
        key=lambda c: (c["hit_count"], c["severity_boost"]),
        reverse=True,
    )
    primary_category = (
        sorted_cats[0]
        if sorted_cats
        else {"id": "none", "name": "No Indian Scam Pattern Matched", "hit_count": 0, "severity_boost": 0}
    )

    # Combine base score with Indian scam pack boost
    base_score = int(base.get("composite_risk_score", 0))
    indian_boost = 0
    if sorted_cats:
        max_cat_boost = max(c["severity_boost"] for c in sorted_cats)
        multi_hit_bonus = min(35, len(non_overlapping) * 12)
        indian_boost = min(90, max_cat_boost + multi_hit_bonus)

    any_phish_url = any(u.get("label") == 1 for u in base.get("url_analyses", []))
    final_score = min(100, max(base_score, indian_boost, 90 if (any_phish_url and sorted_cats) else 0))

    if any_phish_url or final_score >= 67:
        verdict = "CRITICAL INDIAN SMISHING THREAT"
        risk_level = "HIGH"
        advice = "DO NOT click links, share OTPs, dial USSD forwarding codes, or install remote-access apps. Verify directly via your official bank/utility app."
    elif final_score >= 34 or len(non_overlapping) >= 1:
        verdict = "SUSPICIOUS INDIAN SMISHING LURE"
        risk_level = "MEDIUM"
        advice = "Treat with caution. Independently confirm KYC, bill, tax, or parcel alerts through official government or bank portals."
    else:
        verdict = base.get("verdict", "BENIGN / LOW RISK MESSAGE")
        risk_level = base.get("risk_level", "LOW")
        advice = base.get("recommended_action", "No suspicious smishing triggers detected.")

    detected_languages = _detect_scripts_and_languages(clean_text, non_overlapping)

    return {
        "message_text": clean_text,
        "scam_category": primary_category,
        "all_categories": sorted_cats,
        "detected_languages": detected_languages,
        "matched_tactics": list(tactic_map.values()),
        "matched_phrases": non_overlapping,
        "psychological_principles": list({t["psychological_principle"] for t in tactic_map.values()}),
        "urls_detected": base.get("urls_detected", []),
        "url_analyses": base.get("url_analyses", []),
        "base_linguistic_cues": base.get("linguistic_cues", []),
        "composite_risk_score": final_score,
        "risk_level": risk_level,
        "verdict": verdict,
        "recommended_action": advice,
    }
