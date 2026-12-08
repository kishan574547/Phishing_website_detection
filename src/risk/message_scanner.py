"""
Bulk SMS and WhatsApp Message Threat Scanner.
Extracts embedded URLs, analyzes linguistic urgency/fear cues,
and evaluates each URL through the detector to identify smishing and social engineering traps.
Operates 100% offline without external network dependencies.
"""
import re
from typing import List, Dict, Any
from urllib.parse import urlparse
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.risk.analyze import analyze_url
from src.utils.helpers import is_valid_url, normalize_url
from src.utils.logger import get_logger

logger = get_logger("message_scanner")

# Linguistic cues categorized by psychological social engineering vectors
URGENCY_PATTERNS = [
    r"\b(immediate|immediately|urgent|urgently|hurry|act now|action required|warning)\b",
    r"\b(within \d{1,2} (hours?|mins?|minutes?)|expires? (today|soon|in \d+))\b",
    r"\b(last chance|final notice|deadline|time[- ]sensitive|limited time|24 hours?)\b"
]

FEAR_PATTERNS = [
    r"\b(suspend(ed)?|lock(ed)?|block(ed)?|frozen|disabled|terminat(ed)?|restrict(ed)?)\b",
    r"\b(unauthorized (access|transaction|activity)|security alert|breach|compromised)\b",
    r"\b(legal action|lawsuit|arrest|police|court|fined?|penalty|irs|tax fraud)\b",
    r"\b(unusual activity|suspicious login|fraud detected|failed delivery)\b"
]

CREDENTIAL_FINANCIAL_PATTERNS = [
    r"\b(verify your (identity|account|details|password|ssn|pin))\b",
    r"\b(update (payment|billing|card|banking|credit card))\b",
    r"\b(claim (refund|prize|reward|grant|lottery|crypto|cash))\b",
    r"\b(package (held|redelivery|unpaid fee|shipping fee))\b"
]

# Regex for extracting URLs from arbitrary text
URL_REGEX = re.compile(
    r"""(?i)\b((?:https?://|www\d{0,3}[.]|[a-z0-9.\-]+[.][a-z]{2,8}/)(?:[^\s()<>]+|\(([^\s()<>]+|(\([^\s()<>]+\)))*\))+(?:\(([^\s()<>]+|(\([^\s()<>]+\)))*\)|[^\s`!()\[\]{};:'".,<>?«»“”‘’]))""",
    re.VERBOSE
)

def extract_urls_from_text(text: str) -> List[str]:
    """Extracts and normalizes all web URLs embedded within an SMS or chat message."""
    if not text:
        return []
    matches = URL_REGEX.findall(text)
    extracted = []
    for match in matches:
        raw_match = match[0] if isinstance(match, tuple) else match
        # Clean trailing punctuation
        clean = raw_match.rstrip(".,;!?)\"'")
        norm = normalize_url(clean)
        if is_valid_url(norm) and norm not in extracted:
            extracted.append(norm)
    return extracted

def analyze_linguistic_cues(text: str) -> Dict[str, Any]:
    """Analyzes text for psychological social engineering pressure (Urgency, Fear, Credential Grabbing)."""
    text_lower = text.lower()
    flags = []
    urgency_points = 0

    # 1. Check Urgency
    for pattern in URGENCY_PATTERNS:
        matches = re.findall(pattern, text_lower)
        if matches:
            matched_phrase = matches[0] if isinstance(matches[0], str) else matches[0][0]
            flags.append({
                "category": "Urgency",
                "term": matched_phrase,
                "weight": 25,
                "explanation": f"Imposes artificial time pressure ('{matched_phrase}') to prompt hasty user action."
            })
            urgency_points += 25
            break

    # 2. Check Fear / Intimidation
    for pattern in FEAR_PATTERNS:
        matches = re.findall(pattern, text_lower)
        if matches:
            matched_phrase = matches[0] if isinstance(matches[0], str) else matches[0][0]
            flags.append({
                "category": "Fear & Intimidation",
                "term": matched_phrase,
                "weight": 35,
                "explanation": f"Leverages threat of loss or disruption ('{matched_phrase}') to trigger panic."
            })
            urgency_points += 35
            break

    # 3. Check Credential & Financial Solicitations
    for pattern in CREDENTIAL_FINANCIAL_PATTERNS:
        matches = re.findall(pattern, text_lower)
        if matches:
            matched_phrase = matches[0] if isinstance(matches[0], str) else matches[0][0]
            flags.append({
                "category": "Credential / Financial Solicitation",
                "term": matched_phrase,
                "weight": 30,
                "explanation": f"Solicits sensitive credentials, payment details, or personal information ('{matched_phrase}')."
            })
            urgency_points += 30
            break

    clamped_points = min(100, urgency_points)
    return {
        "flags": flags,
        "urgency_score": clamped_points,
        "flag_count": len(flags)
    }

def scan_message(text: str) -> Dict[str, Any]:
    """
    Scans a raw SMS, WhatsApp, or email message:
    1. Extracts all embedded URLs.
    2. Runs each URL through the multi-layer detector.
    3. Detects psychological social engineering lures.
    4. Computes composite threat verdict and tactical advice.
    """
    clean_text = text.strip() if text else ""
    cues = analyze_linguistic_cues(clean_text)
    urls = extract_urls_from_text(clean_text)

    url_reports = []
    max_url_score = 0
    any_phishing_url = False

    for u in urls:
        try:
            report = analyze_url(u)
            url_reports.append(report)
            if report["risk_score"] > max_url_score:
                max_url_score = report["risk_score"]
            if report["label"] == 1:
                any_phishing_url = True
        except Exception as e:
            logger.warning(f"Error scanning URL {u} from message: {e}")
            continue

    # Composite Message Risk Score
    # 60% max URL risk + 40% linguistic urgency cues
    if urls:
        composite_score = int(round(0.60 * max_url_score + 0.40 * cues["urgency_score"]))
    else:
        # If no URLs, rely purely on social engineering cues (e.g. advance fee fraud / gift card lures)
        composite_score = int(round(0.50 * cues["urgency_score"]))

    if any_phishing_url or composite_score >= 67:
        verdict = "CRITICAL SMISHING THREAT"
        risk_level = "HIGH"
        action = "DO NOT CLICK ANY LINKS OR REPLY. Immediately report and block the sender. The message exhibits targeted social engineering credential harvesting patterns."
    elif composite_score >= 34 or cues["flag_count"] >= 2:
        verdict = "SUSPICIOUS MESSAGE"
        risk_level = "MEDIUM"
        action = "EXERCISE CAUTION. The message uses urgent or coercive phrasing. Verify through an independent official channel before clicking."
    else:
        verdict = "BENIGN / LOW RISK MESSAGE"
        risk_level = "LOW"
        action = "No significant social engineering traps or malicious URLs detected."

    flags_terms = [f["term"] for f in cues["flags"]]
    return {
        "message_text": clean_text,
        "message_length": len(clean_text),
        "urls_detected": urls,
        "url_count": len(urls),
        "url_analyses": url_reports,
        "urls_scanned": url_reports,
        "linguistic_cues": cues["flags"],
        "urgency_fear_cues_found": cues["flags"],
        "detected_keywords": flags_terms,
        "urgency_score": cues["urgency_score"],
        "composite_risk_score": composite_score,
        "risk_level": risk_level,
        "verdict": verdict,
        "message_risk_verdict": verdict,
        "recommended_action": action,
        "advice": action
    }

if __name__ == "__main__":
    test_msg = (
        "URGENT: Your Chase Bank account has been temporarily locked due to unauthorized activity! "
        "Please verify your credentials within 24 hours to prevent permanent closure: "
        "http://chase.com.auth-verify.top/signin"
    )
    res = scan_message(test_msg)
    print("Message Scan Result:")
    print("  Verdict:", res["verdict"])
    print("  Composite Risk Score:", res["composite_risk_score"])
    print("  URLs Found:", res["urls_detected"])
    print("  Cues Found:", [f["category"] for f in res["linguistic_cues"]])
    print("  Action:", res["recommended_action"])
