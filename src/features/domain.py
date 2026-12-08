"""
Layer B: Domain and Network Feature Extraction.
Extracts protocol, port, subdomain mismatch, redirect indicators,
and network/WHOIS properties with strict timeout handling and safe fallback defaults (-1).
"""
import socket
import ssl
from datetime import datetime
from typing import Dict, Any, Optional
from urllib.parse import urlparse
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.utils.helpers import normalize_url, extract_registered_domain
from src.config import TARGETED_BRANDS, OFFLINE_MODE, WHOIS_FEATURE_ENABLED

# Optional python-whois wrapped in try/except as specified
try:
    import whois
    WHOIS_AVAILABLE = True
except Exception:
    WHOIS_AVAILABLE = False

def extract_domain_features(url: str, enable_network: bool = False, timeout: int = 2) -> Dict[str, float]:
    """
    Extracts domain-level and network indicators:
    - is_https (1 or 0)
    - has_custom_port (1 or 0)
    - subdomain_mismatch (1 or 0)
    - redirect_count_indicator (count of redirect cues in query/path)
    - domain_age_days (-1 on fallback / failure)
    - registration_length_days (-1 on fallback / failure)
    - dns_record_exists (1, 0, or -1 on network disabled)
    - ssl_cert_valid (1, 0, or -1 on network disabled)
    """
    norm = normalize_url(url)
    try:
        parsed = urlparse(norm)
    except Exception:
        parsed = urlparse("")

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    hostname = (parsed.hostname or "").lower()
    port = parsed.port

    # 1. HTTPS usage
    is_https = 1.0 if scheme == "https" else 0.0

    # 2. Port in URL (non-standard 80/443)
    has_custom_port = 1.0 if (port is not None and port not in (80, 443)) else 0.0

    # 3. Subdomain vs Registered Domain Mismatch
    # If the subdomain mentions a major brand/service that doesn't match the registered domain
    reg_domain = extract_registered_domain(norm)
    subdomain_parts = hostname.replace("." + reg_domain, "").split(".") if reg_domain in hostname else []
    subdomain_str = " ".join(subdomain_parts)
    
    subdomain_mismatch = 0.0
    for brand in TARGETED_BRANDS:
        if brand in subdomain_str and brand not in reg_domain:
            subdomain_mismatch = 1.0
            break

    # 4. Redirect-count indicator (cues in query/path indicating open redirect chains)
    query_str = (parsed.query or "").lower()
    path_str = (parsed.path or "").lower()
    redirect_keys = ["redirect=", "url=", "dest=", "return=", "link=", "goto=", "r="]
    redirect_count = float(sum(1 for rk in redirect_keys if (rk in query_str or rk in path_str)))

    # Fallback network defaults
    domain_age_days = -1.0
    registration_length_days = -1.0
    dns_record_exists = -1.0
    ssl_cert_valid = -1.0

    allow_network = enable_network and (not OFFLINE_MODE)

    if allow_network and hostname and not hostname.replace(".", "").isdigit():
        # A. DNS Record Lookup
        try:
            socket.setdefaulttimeout(timeout)
            socket.gethostbyname(hostname)
            dns_record_exists = 1.0
        except Exception:
            dns_record_exists = 0.0

        # B. SSL Certificate Check
        if is_https:
            try:
                ctx = ssl.create_default_context()
                ctx.timeout = timeout
                with socket.create_connection((hostname, 443), timeout=timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert()
                        ssl_cert_valid = 1.0 if cert else 0.0
            except Exception:
                ssl_cert_valid = 0.0

        # C. Domain Age via WHOIS (only if explicitly enabled by config)
        if WHOIS_AVAILABLE and WHOIS_FEATURE_ENABLED and reg_domain:
            try:
                w = whois.whois(reg_domain)
                creation = w.creation_date
                expiration = w.expiration_date
                if isinstance(creation, list):
                    creation = creation[0]
                if isinstance(expiration, list):
                    expiration = expiration[0]

                if isinstance(creation, datetime):
                    now = datetime.now()
                    domain_age_days = max(0.0, float((now - creation).days))
                    if isinstance(expiration, datetime):
                        registration_length_days = max(0.0, float((expiration - creation).days))
            except Exception:
                domain_age_days = -1.0
                registration_length_days = -1.0

    return {
        "is_https": is_https,
        "has_custom_port": has_custom_port,
        "subdomain_mismatch": subdomain_mismatch,
        "redirect_count_indicator": redirect_count,
        "domain_age_days": domain_age_days,
        "registration_length_days": registration_length_days,
        "dns_record_exists": dns_record_exists,
        "ssl_cert_valid": ssl_cert_valid
    }

if __name__ == "__main__":
    res = extract_domain_features("https://www.google.com/search?q=test")
    print("Google domain features:", res)
