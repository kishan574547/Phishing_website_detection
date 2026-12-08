"""
Threat & Social Engineering Indicators Detection Module.
Identifies suspicious structural patterns and maps them to known social engineering tactics:
- Authority Impersonation
- Credential Harvesting
- Deceptive URL Structure
- Urgency / Fear & Evasion
"""
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import SUSPICIOUS_TLDS, TARGETED_BRANDS, SUSPICIOUS_KEYWORDS
from src.risk.homoglyph import detect_homoglyph_impersonation
from src.utils.helpers import extract_registered_domain, normalize_url

def detect_indicators(
    url: str,
    features: Dict[str, float],
    threat_intel_match: Dict[str, Any],
    redirect_analysis: Optional[Dict[str, Any]] = None,
    homoglyph_analysis: Optional[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    """
    Evaluates rule-based indicators and maps each finding to severity and social engineering tactics.
    """
    indicators = []
    norm_url = normalize_url(url)
    parsed = urlparse(norm_url)
    hostname = (parsed.hostname or "").lower()
    reg_domain = extract_registered_domain(norm_url)

    # 1. Threat Intel Blocklist Match (Critical Override)
    if threat_intel_match and threat_intel_match.get("match"):
        indicators.append({
            "id": "THREAT_INTEL_MATCH",
            "name": "Known Malicious (Threat Intel Match)",
            "severity": "CRITICAL",
            "weight": 100.0,
            "explanation": f"Matched cataloged phishing threat in live threat feeds: {threat_intel_match.get('description')}",
            "social_engineering_tactic": "Active Cyber Attack Campaign"
        })

    # 2. Brand Impersonation in Subdomain, Path, or Affixed Host
    if features.get("brand_in_subdomain_or_path", 0.0) == 1.0 or features.get("subdomain_mismatch", 0.0) == 1.0:
        impersonated_brand = None
        for brand in TARGETED_BRANDS:
            if (brand in hostname or brand in parsed.path.lower()) and brand not in reg_domain:
                impersonated_brand = brand
                break
            elif brand in reg_domain and reg_domain != f"{brand}.com" and reg_domain != f"{brand}.org":
                impersonated_brand = brand
                break
        brand_name = impersonated_brand.title() if impersonated_brand else "Recognized Organization"
        indicators.append({
            "id": "BRAND_IMPERSONATION",
            "name": "Targeted Brand Impersonation & Typosquatting",
            "severity": "HIGH",
            "weight": 35.0,
            "explanation": f"The URL mimics {brand_name} in its hostname, subdomain, or path, but is registered under an unrelated domain ('{reg_domain}').",
            "social_engineering_tactic": "Authority Impersonation"
        })

    # 3. IP Address Used Instead of Domain Name (Dotted Decimal, DWORD Integer, Hex, Octal)
    if features.get("is_ip_address", 0.0) == 1.0:
        indicators.append({
            "id": "IP_ADDRESS_HOST",
            "name": "Raw IP Address / Non-Standard Host",
            "severity": "HIGH",
            "weight": 40.0,
            "explanation": "The URL uses an IP address (dotted decimal, integer DWORD, octal, or hex) instead of a registered domain to bypass DNS domain reputation filters.",
            "social_engineering_tactic": "Evasion & Stealth Hosting"
        })

    # 4. Insecure HTTP Protocol
    if features.get("is_https", 1.0) == 0.0:
        indicators.append({
            "id": "INSECURE_HTTP",
            "name": "Unencrypted Connection (No HTTPS)",
            "severity": "MEDIUM",
            "weight": 15.0,
            "explanation": "The site does not provide SSL/TLS encryption. Sensitive data (passwords, credit cards) can be intercepted in transit.",
            "social_engineering_tactic": "Lack of Cryptographic Authenticity"
        })

    # 5. Suspicious / High-Abuse TLD
    if features.get("suspicious_tld", 0.0) == 1.0:
        indicators.append({
            "id": "SUSPICIOUS_TLD",
            "name": "High-Abuse Top-Level Domain",
            "severity": "HIGH",
            "weight": 20.0,
            "explanation": f"The domain uses a TLD known for cheap registration and disproportionately high abuse/spam rates.",
            "social_engineering_tactic": "Disposable Infrastructure"
        })

    # 6. '@' Symbol in URL
    if features.get("num_at", 0.0) > 0:
        indicators.append({
            "id": "AT_SYMBOL_OBFUSCATION",
            "name": "URL Userinfo '@' Obfuscation",
            "severity": "HIGH",
            "weight": 25.0,
            "explanation": "The URL contains an '@' character. Browsers interpret text prior to '@' as credentials, routing traffic to the destination after the symbol.",
            "social_engineering_tactic": "Deceptive URL Redirection"
        })

    # 7. Punycode / Homograph & Confusable Brand Look-Alike Attack
    homo = homoglyph_analysis if homoglyph_analysis is not None else detect_homoglyph_impersonation(norm_url)
    if features.get("is_punycode", 0.0) == 1.0 or homo.get("has_punycode") or homo.get("has_non_ascii_homoglyph"):
        indicators.append({
            "id": "PUNYCODE_HOMOGRAPH",
            "name": "Punycode / Unicode Homograph Domain",
            "severity": "HIGH",
            "weight": 30.0,
            "explanation": f"The hostname uses punycode ('xn--') or non-ASCII homoglyph characters (decoded: '{homo.get('decoded_hostname', hostname)}') to visually counterfeit legitimate domains.",
            "social_engineering_tactic": "Visual Deception & Typosquatting"
        })

    confusable = homo.get("confusable_brand_match")
    if confusable:
        brand_title = str(confusable.get("matched_brand", "brand")).title()
        indicators.append({
            "id": "HOMOGRAPH_CONFUSABLE_BRAND",
            "name": f"Visual Confusable Look-Alike Impersonating {brand_title}",
            "severity": "HIGH",
            "weight": 40.0,
            "explanation": (
                f"Hostname token '{confusable.get('suspicious_token')}' normalizes to '{confusable.get('normalized_token')}', "
                f"matching '{confusable.get('matched_brand')}' (Jaro-Winkler={confusable.get('jaro_winkler')}, Levenshtein={confusable.get('levenshtein_distance')})."
            ),
            "social_engineering_tactic": "Visual Deception & Brand Spoofing"
        })

    # 8. Excessive Suspicious Keywords (Credential Harvesting)
    kw_count = features.get("suspicious_keyword_count", 0.0)
    if kw_count >= 2:
        indicators.append({
            "id": "CREDENTIAL_HARVESTING_KEYWORDS",
            "name": "Multiple Credential Harvesting Keywords",
            "severity": "MEDIUM",
            "weight": 15.0,
            "explanation": f"Found {int(kw_count)} security/authentication terms (e.g. login, verify, secure, account) signaling credential harvesting traps.",
            "social_engineering_tactic": "Credential Harvesting & Urgency"
        })

    # 9. Excessive Open Redirects / Double Slash in Path
    if features.get("has_double_slash_in_path", 0.0) == 1.0 or features.get("redirect_count_indicator", 0.0) > 0:
        indicators.append({
            "id": "DECEPTIVE_REDIRECT_CHAIN",
            "name": "Open Redirect / Obfuscated Path Sequence",
            "severity": "MEDIUM",
            "weight": 15.0,
            "explanation": "The URL contains consecutive slashes or embedded redirection parameters typically used in open redirect abuse.",
            "social_engineering_tactic": "Trust Hijacking & Redirection"
        })

    # 10. URL Shortener Masking Destination (High-Risk Social Engineering Vector)
    if features.get("is_shortener", 0.0) == 1.0:
        path_lower = parsed.path.lower()
        has_brand_in_slug = any(b in path_lower for b in TARGETED_BRANDS)
        has_kw_in_slug = any(kw in path_lower for kw in SUSPICIOUS_KEYWORDS)
        if has_brand_in_slug or has_kw_in_slug:
            indicators.append({
                "id": "URL_SHORTENER_MASK",
                "name": "URL Shortener Concealing Targeted Brand/Action",
                "severity": "CRITICAL",
                "weight": 75.0,
                "explanation": "The URL leverages a shortener service with brand or authentication tokens embedded in the path, concealing an active redirection exploit.",
                "social_engineering_tactic": "Destination Concealment & Authority Hijacking"
            })
        else:
            indicators.append({
                "id": "URL_SHORTENER_MASK",
                "name": "Known URL Shortener Service (Destination Concealed)",
                "severity": "HIGH",
                "weight": 55.0,
                "explanation": "The URL uses a public URL shortener, concealing the ultimate destination server and origin headers. High risk in smishing and phishing communications.",
                "social_engineering_tactic": "Destination Concealment"
            })

    # 11. Custom Port
    if features.get("has_custom_port", 0.0) == 1.0:
        indicators.append({
            "id": "NON_STANDARD_PORT",
            "name": "Non-Standard Web Port",
            "severity": "MEDIUM",
            "weight": 10.0,
            "explanation": "The URL specifies a non-standard port outside typical HTTP(80) or HTTPS(443) services.",
            "social_engineering_tactic": "Evasion & Shadow Hosting"
        })

    # 12. Opt-in Redirect Chain & SSRF findings
    if redirect_analysis and redirect_analysis.get("analyzed"):
        if redirect_analysis.get("ssrf_blocked"):
            indicators.append({
                "id": "SSRF_BLOCKED_TARGET",
                "name": "Internal / Restricted Network Redirect Blocked (Anti-SSRF)",
                "severity": "CRITICAL",
                "weight": 60.0,
                "explanation": redirect_analysis.get("blocked_reason") or "Redirect resolved to restricted private/loopback IP range.",
                "social_engineering_tactic": "Internal Network Probing / SSRF Pivot"
            })
        elif redirect_analysis.get("cross_domain_hops", 0) >= 1 or redirect_analysis.get("hop_count", 0) >= 2:
            indicators.append({
                "id": "CROSS_DOMAIN_REDIRECT_CHAIN",
                "name": "Multi-Hop Cross-Domain Redirect Chain",
                "severity": "HIGH",
                "weight": 35.0,
                "explanation": (
                    f"Detected {redirect_analysis.get('hop_count')} HTTP redirect hop(s) including "
                    f"{redirect_analysis.get('cross_domain_hops')} cross-domain jump(s), ending at '{redirect_analysis.get('final_domain')}'."
                ),
                "social_engineering_tactic": "Destination Cloaking & Open Redirect Abuse"
            })

    return indicators

if __name__ == "__main__":
    pass
