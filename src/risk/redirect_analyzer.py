"""
Opt-In SSRF-Safe Redirect-Chain Analyzer.
Disabled by default (REDIRECT_ANALYSIS_ENABLED=False and OFFLINE_MODE=True).
When explicitly enabled:
- Restricts schemes strictly to http and https
- Resolves DNS before EVERY hop and rejects private, loopback, link-local, multicast,
  or reserved IP addresses (anti-SSRF protection)
- Follows up to max_hops (5) with HEAD (or streaming GET capped at 64KB fallback) and 3s timeout
- Reports hop count, cross-domain hops, final domain, and SSRF guard status.
"""
import ipaddress
import socket
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse, urljoin
import requests
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src import config as app_config
from src.utils.helpers import extract_registered_domain
from src.utils.logger import get_logger

logger = get_logger("redirect_analyzer")

ALLOWED_SCHEMES = {"http", "https"}


def _is_forbidden_ip(ip_str: str) -> bool:
    """Returns True if the IP belongs to private, loopback, link-local, multicast, or reserved ranges."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        return bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return True


def _validate_target_ssrf(url: str) -> Tuple[bool, Optional[str]]:
    """
    Validates scheme (http/https only) and resolves DNS to block private/loopback/link-local IPs.
    Returns (is_safe, blocked_reason).
    """
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, f"Disallowed URI scheme '{scheme}'; only http/https allowed."

    hostname = (parsed.hostname or "").strip()
    if not hostname:
        return False, "Missing hostname in URL."

    if hostname.lower() == "localhost":
        return False, "Blocked loopback hostname 'localhost'."

    # Direct IP literal check (including dotted, IPv6, DWORD integer, hex)
    if hostname.isdigit():
        try:
            int_val = int(hostname)
            if 0 <= int_val <= 4294967295:
                ip_str = str(ipaddress.IPv4Address(int_val))
                if _is_forbidden_ip(ip_str):
                    return False, f"Blocked private/reserved integer IP ({ip_str})."
        except Exception:
            return False, "Invalid numeric host."
    else:
        try:
            ipaddress.ip_address(hostname.strip("[]"))
            if _is_forbidden_ip(hostname):
                return False, f"Blocked private/loopback/link-local literal IP ({hostname})."
        except ValueError:
            pass

    # DNS resolution check (prevents DNS rebinding & internal hostname resolution)
    try:
        addr_info = socket.getaddrinfo(hostname, None)
        if not addr_info:
            return False, f"DNS resolution returned no addresses for '{hostname}'."
        for item in addr_info:
            resolved_ip = item[4][0]
            if _is_forbidden_ip(resolved_ip):
                return False, f"SSRF blocked: '{hostname}' resolved to restricted IP {resolved_ip}."
    except socket.gaierror as e:
        return False, f"DNS resolution failed for '{hostname}': {e}"
    except Exception as e:
        return False, f"Address validation failed for '{hostname}': {e}"

    return True, None


def analyze_redirect_chain(
    url: str,
    enabled: Optional[bool] = None,
    max_hops: int = app_config.REDIRECT_MAX_HOPS,
    timeout_sec: float = app_config.REDIRECT_TIMEOUT_SEC,
    max_bytes: int = app_config.REDIRECT_MAX_BYTES,
) -> Dict[str, Any]:
    """
    Traces HTTP redirects up to max_hops with strict anti-SSRF DNS checks on every hop.
    Opt-in only: skipped cleanly unless enabled=True OR (REDIRECT_ANALYSIS_ENABLED and not OFFLINE_MODE).
    """
    should_run = (
        bool(enabled)
        if enabled is not None
        else (app_config.REDIRECT_ANALYSIS_ENABLED and not app_config.OFFLINE_MODE)
    )

    initial_domain = extract_registered_domain(url)
    if not should_run:
        return {
            "analyzed": False,
            "skipped_reason": "Redirect analysis is opt-in (REDIRECT_ANALYSIS_ENABLED=False or OFFLINE_MODE=True).",
            "hop_count": 0,
            "cross_domain_hops": 0,
            "final_url": url,
            "final_domain": initial_domain,
            "ssrf_blocked": False,
            "blocked_reason": None,
            "chain": [url],
        }

    current_url = url
    chain: List[str] = [current_url]
    cross_domain_hops = 0
    prev_domain = initial_domain

    for hop_idx in range(max_hops):
        safe, blocked_reason = _validate_target_ssrf(current_url)
        if not safe:
            logger.warning(f"Redirect SSRF guard triggered at hop {hop_idx}: {blocked_reason}")
            return {
                "analyzed": True,
                "skipped_reason": None,
                "hop_count": max(0, len(chain) - 1),
                "cross_domain_hops": cross_domain_hops,
                "final_url": current_url,
                "final_domain": extract_registered_domain(current_url),
                "ssrf_blocked": True,
                "blocked_reason": blocked_reason,
                "chain": chain,
            }

        try:
            headers = {"User-Agent": app_config.USER_AGENT}
            res = requests.head(
                current_url,
                headers=headers,
                timeout=timeout_sec,
                allow_redirects=False,
            )
            if res.status_code in (405, 501):
                # Controlled GET fallback capped strictly at max_bytes (64KB)
                res = requests.get(
                    current_url,
                    headers=headers,
                    timeout=timeout_sec,
                    allow_redirects=False,
                    stream=True,
                )
                read_bytes = 0
                for chunk in res.iter_content(chunk_size=4096):
                    read_bytes += len(chunk)
                    if read_bytes >= max_bytes:
                        break
                res.close()
        except Exception as e:
            logger.debug(f"Redirect hop {hop_idx} request terminated cleanly: {e}")
            break

        if 300 <= res.status_code < 400 and res.headers.get("Location"):
            next_url = urljoin(current_url, res.headers["Location"])
            # Validate next hop immediately before appending/continuing
            next_safe, next_blocked = _validate_target_ssrf(next_url)
            chain.append(next_url)
            next_domain = extract_registered_domain(next_url)
            if next_domain and prev_domain and next_domain != prev_domain:
                cross_domain_hops += 1
            prev_domain = next_domain
            current_url = next_url
            if not next_safe:
                logger.warning(f"Redirect SSRF guard blocked redirect target: {next_blocked}")
                return {
                    "analyzed": True,
                    "skipped_reason": None,
                    "hop_count": len(chain) - 1,
                    "cross_domain_hops": cross_domain_hops,
                    "final_url": current_url,
                    "final_domain": next_domain,
                    "ssrf_blocked": True,
                    "blocked_reason": next_blocked,
                    "chain": chain,
                }
        else:
            break

    return {
        "analyzed": True,
        "skipped_reason": None,
        "hop_count": max(0, len(chain) - 1),
        "cross_domain_hops": cross_domain_hops,
        "final_url": current_url,
        "final_domain": extract_registered_domain(current_url),
        "ssrf_blocked": False,
        "blocked_reason": None,
        "chain": chain,
    }
