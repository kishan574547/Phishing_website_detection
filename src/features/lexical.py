"""
Layer A: Lexical Feature Extraction.
Extracts 21 static lexical and syntactic characteristics from the URL string alone,
without performing network I/O or DNS lookups.
"""
import re
import math
import urllib.parse
from typing import Dict, Any
from urllib.parse import urlparse
import tldextract
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import SUSPICIOUS_KEYWORDS, SUSPICIOUS_TLDS, TARGETED_BRANDS, SHORTENER_DOMAINS
from src.utils.helpers import normalize_url

_tld_extractor = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())

# Precompile regexes for performance
_IPV4_REGEX = re.compile(r"^(\d{1,3}\.){3}\d{1,3}(:\d+)?$")
_IPV6_REGEX = re.compile(r"^\[?[a-fA-F0-9:]+\]?(:\d+)?$")

def calculate_shannon_entropy(text: str) -> float:
    """Calculates Shannon entropy of a string (measure of character randomness)."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return float(round(entropy, 4))

def extract_lexical_features(url: str) -> Dict[str, float]:
    """
    Extracts comprehensive lexical features from URL.
    Returns a dict with 21 numeric features.
    """
    norm_url = normalize_url(url)
    try:
        parsed = urlparse(norm_url)
    except Exception:
        parsed = urlparse("")

    hostname = (parsed.hostname or parsed.netloc or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    # tldextract breakdown
    ext = _tld_extractor(norm_url)
    subdomain = ext.subdomain.lower()
    domain = ext.domain.lower()
    tld = ext.suffix.lower()
    reg_domain = (getattr(ext, "top_domain_under_public_suffix", "") or (f"{domain}.{tld}" if tld else domain)).lower()

    # 1-3. Lengths
    url_length = float(len(norm_url))
    hostname_length = float(len(hostname))
    path_length = float(len(path))

    # 4-12. Special character counts
    num_dots = float(norm_url.count("."))
    num_hyphens = float(norm_url.count("-"))
    num_underscores = float(norm_url.count("_"))
    num_at = float(norm_url.count("@"))
    num_question_marks = float(norm_url.count("?"))
    num_equals = float(norm_url.count("="))
    num_ampersands = float(norm_url.count("&"))
    num_percent = float(norm_url.count("%"))
    num_digits = float(sum(c.isdigit() for c in norm_url))

    # 13. Subdomain count
    subdomain_parts = [p for p in subdomain.split(".") if p]
    subdomain_count = float(len(subdomain_parts))

    # 14. IP address host (supporting dotted decimal, IPv6, DWORD integer IP, hex, and octal notations)
    is_ip = 0.0
    if _IPV4_REGEX.match(hostname) or _IPV6_REGEX.match(hostname):
        is_ip = 1.0
    elif hostname.isdigit() and (0 <= int(hostname) <= 4294967295):
        is_ip = 1.0
    elif hostname.lower().startswith("0x"):
        is_ip = 1.0
    elif any(part.startswith("0") and len(part) > 1 and part.isdigit() for part in hostname.split(".")):
        is_ip = 1.0

    # 15. URL shortener usage
    is_shortener = 1.0 if any(reg_domain == s or hostname == s for s in SHORTENER_DOMAINS) else 0.0

    # 16. Suspicious keyword count in URL (evaluating both raw and percent-decoded forms)
    decoded_url = urllib.parse.unquote(norm_url).lower()
    suspicious_keyword_count = float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in decoded_url))

    # 17. Shannon entropy
    entropy = calculate_shannon_entropy(norm_url)

    # 18. Digit to letter ratio
    num_letters = sum(c.isalpha() for c in norm_url)
    digit_letter_ratio = float(round(num_digits / (num_letters + 1e-5), 4))

    # 19. Double slash in path (obfuscated redirection)
    has_double_slash_path = 1.0 if ("//" in path) else 0.0

    # 20. Suspicious TLD reputation flag
    suspicious_tld_flag = 1.0 if (tld in SUSPICIOUS_TLDS) else 0.0

    # 21. Punycode / Homograph indicator
    is_punycode = 1.0 if ("xn--" in hostname) else 0.0

    # 22. Brand impersonation in subdomain, path, or affixed domain
    brand_impersonation = 0.0
    for brand in TARGETED_BRANDS:
        brand_in_domain_affix = (brand in domain and domain != brand)
        if (brand in subdomain or brand in path or brand_in_domain_affix) and (domain != brand):
            brand_impersonation = 1.0
            break

    return {
        "url_length": url_length,
        "hostname_length": hostname_length,
        "path_length": path_length,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_underscores": num_underscores,
        "num_at": num_at,
        "num_question_marks": num_question_marks,
        "num_equals": num_equals,
        "num_ampersands": num_ampersands,
        "num_percent": num_percent,
        "num_digits": num_digits,
        "subdomain_count": subdomain_count,
        "is_ip_address": is_ip,
        "is_shortener": is_shortener,
        "suspicious_keyword_count": suspicious_keyword_count,
        "shannon_entropy": entropy,
        "digit_to_letter_ratio": digit_letter_ratio,
        "has_double_slash_in_path": has_double_slash_path,
        "suspicious_tld": suspicious_tld_flag,
        "is_punycode": is_punycode,
        "brand_in_subdomain_or_path": brand_impersonation
    }

if __name__ == "__main__":
    test_phish = "http://paypal.account-verify.xyz/login.php?user=@secure"
    features = extract_lexical_features(test_phish)
    print(f"Features for {test_phish}:")
    for k, v in features.items():
        print(f"  {k}: {v}")
