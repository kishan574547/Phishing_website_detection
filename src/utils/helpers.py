"""
Helper utilities for URL parsing, normalization, and validation.
"""
import re
from urllib.parse import urlparse
import tldextract

# Pre-instantiate tldextract with offline snapshot
_extractor = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())

def normalize_url(url: str) -> str:
    """
    Normalizes a given URL string:
    - Strips leading/trailing whitespace
    - Adds http:// scheme if missing or scheme is ill-formed
    - Lowercases scheme and netloc/host
    - Preserves path casing and query parameters
    """
    if not isinstance(url, str):
        return ""
    url = url.strip()
    if not url:
        return ""

    # Detect if scheme is missing
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        path = parsed.path
        if not path and not parsed.netloc:
            # Handle malformed corner cases like http:///xyz
            return ""
        # Reconstruct normalized URL
        normalized = f"{scheme}://{netloc}{path}"
        if parsed.query:
            normalized += f"?{parsed.query}"
        if parsed.fragment:
            normalized += f"#{parsed.fragment}"
        return normalized
    except Exception:
        return url.strip()

def extract_registered_domain(url: str) -> str:
    """
    Extracts the registered domain (e.g., example.com from sub.example.com/login).
    If it's an IP address or unable to extract, falls back to hostname.
    """
    normalized = normalize_url(url)
    try:
        ext = _extractor(normalized)
        top_domain = getattr(ext, "top_domain_under_public_suffix", "") or (f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain)
        if top_domain:
            return top_domain.lower()
        parsed = urlparse(normalized)
        host = (parsed.hostname or parsed.netloc or "").split(":")[0]
        return host.lower() if host else "unknown_domain"
    except Exception:
        return "unknown_domain"

def extract_hostname(url: str) -> str:
    """
    Extracts the full hostname/netloc (including subdomains) without port.
    """
    normalized = normalize_url(url)
    try:
        parsed = urlparse(normalized)
        host = parsed.hostname or parsed.netloc
        if host and ":" in host:
            host = host.split(":")[0]
        return (host or "").lower()
    except Exception:
        return ""

def is_valid_url(url: str) -> bool:
    """
    Checks if a string is a minimally valid URL with a hostname.
    """
    if not isinstance(url, str) or not url.strip():
        return False
    norm = normalize_url(url)
    try:
        parsed = urlparse(norm)
        host = parsed.hostname or parsed.netloc
        if not host:
            return False
        # Host must contain at least one dot or be localhost/valid IP (including DWORD integer and hex representations)
        if "." not in host and host != "localhost":
            is_int_ip = host.isdigit() and (0 <= int(host) <= 4294967295)
            is_hex_ip = host.lower().startswith("0x")
            if not (is_int_ip or is_hex_ip):
                return False
        return True
    except Exception:
        return False
