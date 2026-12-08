"""
Phase 1: Explainable URL Visualizer Service.
Wraps the existing src.risk.analyze.analyze_url without modifying it,
returning segment-level risk ratings, a 3-sentence plain-language summary,
and a brand-vs-real-domain comparison.
"""
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import tldextract

from src.config import SHORTENER_DOMAINS, SUSPICIOUS_KEYWORDS, SUSPICIOUS_TLDS, TARGETED_BRANDS
from src.risk.analyze import analyze_url
from src.risk.homoglyph import detect_homoglyph_impersonation


_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_IP_HOST_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^\d{6,12}$|^0x[0-9a-f]+$", re.IGNORECASE)


def _find_brand_hits(text: str) -> List[str]:
    lowered = (text or "").lower()
    return [b for b in TARGETED_BRANDS if b in lowered]


def _evaluate_segments(url: str, analysis: Dict[str, Any]) -> Dict[str, Any]:
    parsed = urlparse(url)
    ext = _EXTRACTOR(url)

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc
    has_userinfo = "@" in netloc
    host = (parsed.hostname or "").lower()
    is_ip = bool(_IP_HOST_RE.match(host))

    subdomain = "" if is_ip else (ext.subdomain or "")
    domain_core = host if is_ip else (ext.domain or "")
    tld = "" if is_ip else (ext.suffix or "").lower()
    registered_domain = host if is_ip else (f"{domain_core}.{tld}" if tld else domain_core)
    path = parsed.path or "/"
    query = parsed.query or ""

    homoglyph = detect_homoglyph_impersonation(url)
    homoglyph_brand = homoglyph.get("matched_brand")
    verdict_is_phish = analysis.get("label", 0) == 1

    # 1. Scheme evaluation
    if scheme == "https":
        scheme_risk = "safe"
        scheme_reason = "Uses HTTPS TLS encryption (note: HTTPS alone does not prove site legitimacy)."
    elif scheme == "http":
        scheme_risk = "dangerous" if verdict_is_phish else "suspicious"
        scheme_reason = "Unencrypted HTTP transport allows traffic interception and is commonly paired with credential traps."
    else:
        scheme_risk = "dangerous"
        scheme_reason = f"Non-standard or unsafe URI scheme '{scheme or 'unknown'}'."

    # 2. Subdomain evaluation
    sub_brands = _find_brand_hits(subdomain)
    if has_userinfo:
        sub_risk = "dangerous"
        sub_reason = "Contains '@' credential deception in authority section, masking true destination host."
    elif sub_brands and all(b not in domain_core for b in sub_brands):
        sub_risk = "dangerous"
        sub_reason = f"Embeds trusted brand name(s) ({', '.join(sub_brands)}) in subdomain while hosting on an unrelated domain."
    elif subdomain and (subdomain.count(".") >= 1 or any(k in subdomain.lower() for k in SUSPICIOUS_KEYWORDS)):
        sub_risk = "suspicious"
        sub_reason = "Uses multi-level or security-themed subdomain tokens designed to appear authoritative."
    elif subdomain:
        sub_risk = "safe"
        sub_reason = f"Standard subdomain prefix '{subdomain}'."
    else:
        sub_risk = "safe"
        sub_reason = "No deceptive subdomain nesting present."

    # 3. Registered domain evaluation
    domain_brands = _find_brand_hits(domain_core)
    if is_ip:
        dom_risk = "dangerous"
        dom_reason = f"Uses raw numeric/multi-radix IP address '{host}' instead of a verifiable registered domain."
    elif homoglyph.get("is_impersonation") and homoglyph_brand:
        dom_risk = "dangerous"
        dom_reason = (
            f"Visual homoglyph / confusable spoof targeting '{homoglyph_brand}' "
            f"(method: {homoglyph.get('technique', 'confusable')})."
        )
    elif "xn--" in registered_domain:
        dom_risk = "dangerous"
        dom_reason = "Internationalized Punycode (xn--) domain can mask non-ASCII lookalike characters."
    elif registered_domain in SHORTENER_DOMAINS:
        dom_risk = "suspicious"
        dom_reason = f"URL shortener '{registered_domain}' conceals the true landing destination."
    elif domain_brands and domain_core not in TARGETED_BRANDS and any(
        b in domain_core and b != domain_core for b in domain_brands
    ):
        dom_risk = "dangerous"
        dom_reason = f"Combines brand '{domain_brands[0]}' with extra lure words in registered domain '{registered_domain}'."
    elif domain_core.count("-") >= 2 or len(domain_core) > 25:
        dom_risk = "suspicious"
        dom_reason = "Multiple hyphens or unusually long domain label often seen in disposable phishing kits."
    elif analysis.get("threat_intel_match", {}).get("match"):
        dom_risk = "dangerous"
        dom_reason = "Exact domain matches local verified threat intelligence blocklist."
    else:
        dom_risk = "safe"
        dom_reason = f"Registered host '{registered_domain or host}' shows clean structural form."

    # 4. TLD evaluation
    tld_top = tld.split(".")[-1] if tld else ""
    if is_ip:
        tld_risk = "dangerous"
        tld_reason = "No Top-Level Domain present because destination uses a direct IP host."
    elif tld_top in SUSPICIOUS_TLDS:
        tld_risk = "dangerous"
        tld_reason = f"High-abuse TLD '.{tld}' frequently used in automated low-cost phishing campaigns."
    elif not tld:
        tld_risk = "suspicious"
        tld_reason = "Missing standard public suffix TLD."
    else:
        tld_risk = "safe"
        tld_reason = f"Standard public suffix '.{tld}' with low intrinsic TLD abuse baseline."

    # 5. Path evaluation
    path_lower = path.lower()
    path_kw_hits = [k for k in SUSPICIOUS_KEYWORDS if k in path_lower]
    path_brand_hits = _find_brand_hits(path_lower)
    if path_brand_hits and domain_core not in path_brand_hits:
        path_risk = "dangerous"
        path_reason = f"Path contains brand/lure terms ({', '.join(path_brand_hits[:3])}) unrelated to the host domain."
    elif len(path_kw_hits) >= 2 or any(ext_tok in path_lower for ext_tok in (".php", ".exe", ".scr", ".zip")):
        path_risk = "suspicious" if len(path_kw_hits) < 2 and not verdict_is_phish else "dangerous"
        path_reason = f"Path contains credential/executable cues ({', '.join(path_kw_hits[:3]) or 'script extension'})."
    elif len(path_kw_hits) == 1:
        path_risk = "suspicious"
        path_reason = f"Path contains sensitive workflow keyword '{path_kw_hits[0]}'."
    else:
        path_risk = "safe"
        path_reason = "Clean URL path without credential-harvesting lures."

    # 6. Query evaluation
    q_lower = query.lower()
    q_kw_hits = [k for k in ("token", "verify", "cmd", "redirect", "next", "url", "auth", "password", "otp") if k in q_lower]
    if not query:
        q_risk = "safe"
        q_reason = "No query parameters supplied."
    elif "http" in q_lower or len(query) > 90 or len(q_kw_hits) >= 2:
        q_risk = "dangerous" if ("http" in q_lower or verdict_is_phish) else "suspicious"
        q_reason = "Long or redirect/credential-style query string parameters often carry tracking tokens or open-redirect payloads."
    elif q_kw_hits:
        q_risk = "suspicious"
        q_reason = f"Query references session/verification parameter ({', '.join(q_kw_hits[:2])})."
    else:
        q_risk = "safe"
        q_reason = "Standard short query string parameters."

    segments: List[Dict[str, str]] = [
        {"key": "scheme", "label": "Scheme", "value": scheme or "(none)", "risk": scheme_risk, "reason": scheme_reason},
        {"key": "subdomain", "label": "Subdomain", "value": subdomain or "(none)", "risk": sub_risk, "reason": sub_reason},
        {"key": "registered_domain", "label": "Registered Domain", "value": registered_domain or host, "risk": dom_risk, "reason": dom_reason},
        {"key": "tld", "label": "TLD", "value": f".{tld}" if tld else "(none)", "risk": tld_risk, "reason": tld_reason},
        {"key": "path", "label": "Path", "value": path, "risk": path_risk, "reason": path_reason},
        {"key": "query", "label": "Query", "value": f"?{query}" if query else "(none)", "risk": q_risk, "reason": q_reason},
    ]

    # Brand vs real-domain comparison
    claimed_brand: Optional[str] = homoglyph_brand
    detection_method = "none"
    if claimed_brand:
        detection_method = "confusable_homoglyph"
    elif sub_brands:
        claimed_brand = sub_brands[0]
        detection_method = "subdomain_impersonation"
    elif domain_brands:
        claimed_brand = domain_brands[0]
        detection_method = "verified_official_brand" if domain_core == claimed_brand else "typosquat_or_combo_domain"
    elif path_brand_hits:
        claimed_brand = path_brand_hits[0]
        detection_method = "path_brand_stuffing"

    official_expected = f"{claimed_brand}.com" if claimed_brand else None
    mismatch = bool(
        claimed_brand
        and (
            is_ip
            or detection_method in {"confusable_homoglyph", "subdomain_impersonation", "typosquat_or_combo_domain", "path_brand_stuffing"}
            or (domain_core != claimed_brand)
        )
    )

    if mismatch and claimed_brand:
        brand_explanation = (
            f"The URL references '{claimed_brand}', yet the true accountable host is '{registered_domain or host}' "
            f"(not official '{official_expected}')."
        )
    elif claimed_brand:
        brand_explanation = (
            f"The registered domain '{registered_domain}' directly matches the referenced brand '{claimed_brand}'."
        )
    else:
        brand_explanation = (
            f"No major impersonated brand token detected; actual destination host resolves to '{registered_domain or host}'."
        )

    brand_comparison = {
        "claimed_brand": claimed_brand,
        "official_domain_expected": official_expected,
        "actual_registered_domain": registered_domain or host,
        "mismatch": mismatch,
        "detection_method": detection_method,
        "similarity_score": round(float(homoglyph.get("similarity", 1.0 if claimed_brand else 0.0)), 4),
        "explanation": brand_explanation,
    }

    return {
        "segments": segments,
        "brand_comparison": brand_comparison,
        "parsed_parts": {
            "scheme": scheme,
            "subdomain": subdomain,
            "registered_domain": registered_domain or host,
            "tld": tld,
            "path": path,
            "query": query,
            "is_ip": is_ip,
        },
    }


def _build_three_sentence_summary(
    analysis: Dict[str, Any],
    segments: List[Dict[str, str]],
    brand_comparison: Dict[str, Any],
) -> str:
    """Construct an exact 3-sentence plain-language explanation."""
    risk_score = int(round(float(analysis.get("risk_score", 0))))
    risk_level = analysis.get("risk_level", "Low Risk")
    verdict = analysis.get("verdict", "Legitimate Website")
    prob_pct = round(float(analysis.get("probability", 0.0)) * 100.0, 1)

    dangerous_segs = [s for s in segments if s["risk"] == "dangerous"]
    suspicious_segs = [s for s in segments if s["risk"] == "suspicious"]
    highlighted = dangerous_segs or suspicious_segs

    # Sentence 1: Verdict & score
    if analysis.get("label", 0) == 1 or risk_score >= 50:
        s1 = (
            f"This URL is classified as {verdict} ({risk_level}, score {risk_score}/100) "
            f"with a calibrated phishing probability of {prob_pct}%."
        )
    else:
        s1 = (
            f"This URL appears safe as a {verdict} ({risk_level}, score {risk_score}/100) "
            f"with a low phishing likelihood of {prob_pct}%."
        )

    # Sentence 2: Specific structural/brand reason
    if brand_comparison.get("mismatch") and brand_comparison.get("claimed_brand"):
        s2 = (
            f"It mimics '{brand_comparison['claimed_brand']}' while actually routing traffic to "
            f"'{brand_comparison['actual_registered_domain']}', a classic social engineering deception."
        )
    elif highlighted:
        top = highlighted[0]
        s2 = f"Its primary warning signal lies in the {top['label']} segment: {top['reason']}"
    else:
        s2 = "All inspected segments (scheme, domain structure, TLD, path, and query) follow clean baseline patterns."

    # Sentence 3: Recommended defensive action
    if risk_score >= 67:
        s3 = "Do not open this link or submit credentials, and escalate the indicator for blocklisting."
    elif risk_score >= 34:
        s3 = "Verify the destination domain independently through official bookmarks before taking any action."
    else:
        s3 = "No immediate structural red flags were detected, though standard verification practices always apply."

    return f"{s1} {s2} {s3}"


def explain_url_visual(url: str) -> Dict[str, Any]:
    """
    Analyze a URL using the existing pipeline cleanly and produce a rich
    visual explainer payload for Phase 1.
    """
    analysis = analyze_url(url, include_html=False, enable_network=False, enable_redirect=False)
    normalized_url = analysis["url"]
    seg_info = _evaluate_segments(normalized_url, analysis)
    summary = _build_three_sentence_summary(
        analysis,
        seg_info["segments"],
        seg_info["brand_comparison"],
    )

    return {
        "url": normalized_url,
        "verdict": analysis["verdict"],
        "label": analysis["label"],
        "risk_score": analysis["risk_score"],
        "risk_level": analysis["risk_level"],
        "probability": analysis["probability"],
        "url_segments": seg_info["segments"],
        "why_flagged_summary": summary,
        "brand_comparison": seg_info["brand_comparison"],
        "safe_preview": {
            **seg_info["parsed_parts"],
            "offline_static_only": True,
            "indicators": analysis.get("indicators", []),
            "top_contributing_features": analysis.get("top_contributing_features", []),
            "mitre_techniques": analysis.get("mitre_techniques", []),
            "social_engineering_principles": analysis.get("social_engineering_principles", []),
        },
    }
