"""
Phase 3: Offline Email Analyzer Service.
Parses raw RFC822 / .eml bytes offline with Python stdlib email module.
Checks From/Reply-To/Return-Path mismatches, display-name brand spoofing,
Authentication-Results (SPF/DKIM/DMARC), risky/double attachment extensions,
link-text vs href spoofing, urgency cues, and runs extracted URLs through
the existing analyze_url pipeline. Escapes / strips HTML strictly.
"""
import html
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from src.config import TARGETED_BRANDS
from src.risk.analyze import analyze_url
from src.risk.message_scanner import analyze_linguistic_cues, extract_urls_from_text
from src.utils.helpers import is_valid_url, normalize_url
from plus.config_plus import PLUS_DATA_DIR


SAMPLES_DIR: Path = PLUS_DATA_DIR / "samples"
INDIAN_TRUST_BRANDS = ["sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "indiapost", "incometax"]
ALL_PROTECTED_BRANDS = sorted(set(TARGETED_BRANDS + INDIAN_TRUST_BRANDS))

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".js", ".vbs", ".vbe", ".bat", ".cmd", ".ps1",
    ".hta", ".iso", ".img", ".lnk", ".jar", ".msi", ".dll",
    ".html", ".htm", ".svg", ".zip", ".rar", ".7z", ".xlsm", ".docm",
}

_AUTH_RES_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)", re.IGNORECASE)
_DOMAIN_LIKE_RE = re.compile(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.IGNORECASE)


class _SafeHTMLInspector(HTMLParser):
    """Extracts sanitized visible text and <a href> links without ever executing or outputting raw HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self.text_chunks: List[str] = []
        self.links: List[Dict[str, str]] = []
        self._in_a = False
        self._current_href = ""
        self._current_anchor_text: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in {"script", "style", "iframe", "object", "embed", "noscript"}:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            self._in_a = True
            self._current_href = attr_map.get("href", "").strip()
            self._current_anchor_text = []
        elif t in {"p", "br", "div", "li", "tr"}:
            self.text_chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in {"script", "style", "iframe", "object", "embed", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if t == "a" and self._in_a:
            anchor = " ".join("".join(self._current_anchor_text).split())
            if self._current_href:
                self.links.append({"href": self._current_href, "anchor_text": anchor})
            self._in_a = False
            self._current_href = ""
            self._current_anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if data:
            self.text_chunks.append(data)
            if self._in_a:
                self._current_anchor_text.append(data)


def _extract_email_domain(raw_header: str) -> Tuple[str, str, str]:
    """Return (display_name, email_address, domain) from an RFC822 address header."""
    display, addr = parseaddr(raw_header or "")
    addr = addr.strip().lower()
    domain = addr.split("@", 1)[1] if "@" in addr else ""
    return display.strip(), addr, domain


def _strip_all_tags(text: str) -> str:
    parser = _SafeHTMLInspector()
    parser.feed(text or "")
    parser.close()
    raw_plain = "".join(parser.text_chunks)
    # Collapse excessive blank lines and strip any stray angle brackets
    cleaned = re.sub(r"\n{3,}", "\n\n", raw_plain).strip()
    return cleaned.replace("<", "").replace(">", "")


def _parse_auth_results(headers_all: List[str]) -> Dict[str, str]:
    joined = " ; ".join(headers_all or [])
    results = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}
    for proto, outcome in _AUTH_RES_RE.findall(joined):
        p = proto.lower()
        if p in results and results[p] == "missing":
            results[p] = outcome.lower()
    return results


def _registered_host(url_str: str) -> str:
    try:
        parsed = urlparse(normalize_url(url_str))
        return (parsed.hostname or "").lower().lstrip("www.")
    except Exception:
        return ""


def _check_attachments(msg: Any) -> Dict[str, Any]:
    attachments: List[Dict[str, Any]] = []
    risky_hits: List[str] = []
    double_ext_hits: List[str] = []

    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue
        clean_name = Path(filename.strip()).name
        lower_name = clean_name.lower()
        suffixes = Path(lower_name).suffixes
        last_ext = suffixes[-1] if suffixes else ""
        is_double = len(suffixes) >= 2 and suffixes[-1] in RISKY_EXTENSIONS
        is_risky = last_ext in RISKY_EXTENSIONS or is_double

        if is_risky:
            risky_hits.append(clean_name)
        if is_double:
            double_ext_hits.append(clean_name)

        attachments.append(
            {
                "filename": html.escape(clean_name, quote=True),
                "content_type": html.escape(part.get_content_type() or "application/octet-stream", quote=True),
                "risky": is_risky,
                "double_extension": is_double,
            }
        )

    return {
        "attachments": attachments,
        "risky_hits": risky_hits,
        "double_ext_hits": double_ext_hits,
    }


def analyze_email_bytes(raw_bytes: bytes) -> Dict[str, Any]:
    """Parse raw .eml bytes offline and execute full email phishing heuristics + URL ML scans."""
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Empty email content provided.")

    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    from_hdr = str(msg.get("From", "") or "")
    reply_to_hdr = str(msg.get("Reply-To", "") or "")
    return_path_hdr = str(msg.get("Return-Path", "") or "")
    subject_raw = str(msg.get("Subject", "") or "(No Subject)")

    from_display, from_addr, from_domain = _extract_email_domain(from_hdr)
    _, reply_addr, reply_domain = _extract_email_domain(reply_to_hdr)
    _, rp_addr, rp_domain = _extract_email_domain(return_path_hdr)

    # Extract plain text, HTML stripped text, and <a href> link pairs
    plain_parts: List[str] = []
    html_links: List[Dict[str, str]] = []
    html_stripped_parts: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            disp = str(part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            ctype = (part.get_content_type() or "").lower()
            try:
                content = part.get_content()
            except Exception:
                payload_bytes = part.get_payload(decode=True) or b""
                content = payload_bytes.decode("utf-8", errors="replace")
            if not isinstance(content, str):
                continue
            if ctype == "text/plain":
                plain_parts.append(content)
            elif ctype == "text/html":
                inspector = _SafeHTMLInspector()
                inspector.feed(content)
                inspector.close()
                html_links.extend(inspector.links)
                html_stripped_parts.append("".join(inspector.text_chunks).strip())
    else:
        ctype = (msg.get_content_type() or "").lower()
        try:
            content = msg.get_content()
        except Exception:
            payload_bytes = msg.get_payload(decode=True) or b""
            content = payload_bytes.decode("utf-8", errors="replace")
        if isinstance(content, str):
            if ctype == "text/html":
                inspector = _SafeHTMLInspector()
                inspector.feed(content)
                inspector.close()
                html_links.extend(inspector.links)
                html_stripped_parts.append("".join(inspector.text_chunks).strip())
            else:
                plain_parts.append(content)

    combined_plain = "\n\n".join(plain_parts or html_stripped_parts)
    if not combined_plain.strip():
        # Fallback to decoded raw text if pasted snippet had minimal headers
        combined_plain = raw_bytes.decode("utf-8", errors="replace")

    # Strictly strip HTML tags so raw email HTML is never rendered downstream
    sanitized_plain_text = _strip_all_tags(combined_plain)
    sanitized_subject = _strip_all_tags(subject_raw)

    # 1. From / Reply-To / Return-Path Mismatch Check
    mismatch_reasons: List[str] = []
    if from_domain and reply_domain and from_domain != reply_domain:
        mismatch_reasons.append(f"From ({from_domain}) != Reply-To ({reply_domain})")
    if from_domain and rp_domain and from_domain != rp_domain:
        mismatch_reasons.append(f"From ({from_domain}) != Return-Path ({rp_domain})")
    header_mismatch = len(mismatch_reasons) > 0

    # 2. Display-Name Brand Spoofing
    disp_lower = from_display.lower()
    matched_disp_brands = [b for b in ALL_PROTECTED_BRANDS if b in disp_lower]
    display_spoof = bool(
        matched_disp_brands
        and from_domain
        and not any(b in from_domain for b in matched_disp_brands)
    )

    # 3. Authentication-Results (SPF / DKIM / DMARC)
    auth_headers = [str(h) for h in msg.get_all("Authentication-Results", [])]
    auth_res = _parse_auth_results(auth_headers)

    # 4. Attachments & Double Extensions
    att_info = _check_attachments(msg)

    # 5. Link text vs href mismatch
    link_mismatches: List[Dict[str, str]] = []
    extracted_urls: List[str] = []
    for link_pair in html_links:
        href = link_pair["href"]
        anchor = link_pair["anchor_text"]
        norm_href = normalize_url(href)
        if is_valid_url(norm_href) and norm_href not in extracted_urls:
            extracted_urls.append(norm_href)

        anchor_dom_match = _DOMAIN_LIKE_RE.search(anchor)
        if anchor_dom_match:
            claimed_host = anchor_dom_match.group(1).lower().lstrip("www.")
            actual_host = _registered_host(href)
            if claimed_host and actual_host and claimed_host != actual_host and not actual_host.endswith(f".{claimed_host}"):
                link_mismatches.append(
                    {
                        "claimed_text": html.escape(anchor, quote=True),
                        "actual_href": html.escape(href, quote=True),
                        "claimed_host": html.escape(claimed_host, quote=True),
                        "actual_host": html.escape(actual_host, quote=True),
                    }
                )

    # Also extract URLs from plain text body + subject
    for u in extract_urls_from_text(f"{sanitized_subject}\n{combined_plain}"):
        if u not in extracted_urls:
            extracted_urls.append(u)

    # Run extracted URLs through existing pipeline (capped at 15 URLs)
    url_analyses: List[Dict[str, Any]] = []
    max_url_score = 0
    any_phishing_url = False
    for u in extracted_urls[:15]:
        try:
            u_res = analyze_url(u, include_html=False, enable_network=False, enable_redirect=False)
            url_analyses.append(u_res)
            max_url_score = max(max_url_score, int(u_res.get("risk_score", 0)))
            if u_res.get("label") == 1:
                any_phishing_url = True
        except Exception:
            continue

    # 6. Urgency / Psychological Wording
    cues = analyze_linguistic_cues(f"{sanitized_subject}\n{sanitized_plain_text}")
    urgency_hits = [f["term"] for f in cues.get("flags", [])]

    # Build explicit Pass / Fail checks table
    checks = [
        {
            "id": "header_alignment",
            "name": "From / Reply-To / Return-Path Alignment",
            "status": "FAIL" if header_mismatch else "PASS",
            "detail": (
                f"Header domain mismatch detected: {'; '.join(mismatch_reasons)}"
                if header_mismatch
                else f"Sender domains aligned ({from_domain or 'not specified'})."
            ),
        },
        {
            "id": "display_brand_spoof",
            "name": "Display-Name Brand Spoofing",
            "status": "FAIL" if display_spoof else "PASS",
            "detail": (
                f"Display name '{from_display}' references brand '{matched_disp_brands[0]}' not present in sender domain '{from_domain}'."
                if display_spoof
                else "No deceptive brand mismatch between display name and sender domain."
            ),
        },
        {
            "id": "auth_spf",
            "name": "SPF Authentication",
            "status": "PASS" if auth_res["spf"] == "pass" else ("WARN" if auth_res["spf"] == "missing" else "FAIL"),
            "detail": f"Authentication-Results SPF status: {auth_res['spf'].upper()}",
        },
        {
            "id": "auth_dkim",
            "name": "DKIM Signature",
            "status": "PASS" if auth_res["dkim"] == "pass" else ("WARN" if auth_res["dkim"] == "missing" else "FAIL"),
            "detail": f"Authentication-Results DKIM status: {auth_res['dkim'].upper()}",
        },
        {
            "id": "auth_dmarc",
            "name": "DMARC Policy",
            "status": "PASS" if auth_res["dmarc"] == "pass" else ("WARN" if auth_res["dmarc"] == "missing" else "FAIL"),
            "detail": f"Authentication-Results DMARC status: {auth_res['dmarc'].upper()}",
        },
        {
            "id": "attachments",
            "name": "Attachment & Double-Extension Check",
            "status": "FAIL" if att_info["risky_hits"] else "PASS",
            "detail": (
                f"Risky attachment(s) detected: {', '.join(att_info['risky_hits'])}"
                + (f" (Double extensions: {', '.join(att_info['double_ext_hits'])})" if att_info["double_ext_hits"] else "")
                if att_info["risky_hits"]
                else "No executable or double-extension attachments found."
            ),
        },
        {
            "id": "link_mismatch",
            "name": "Link Text vs. Href Mismatch",
            "status": "FAIL" if link_mismatches else "PASS",
            "detail": (
                f"{len(link_mismatches)} deceptive hyperlink(s) masking actual destination domain."
                if link_mismatches
                else "No deceptive anchor-text vs href domain mismatches detected."
            ),
        },
        {
            "id": "urgency_language",
            "name": "Social Engineering Urgency Wording",
            "status": "FAIL" if urgency_hits else "PASS",
            "detail": (
                f"Detected coercion/urgency cues: {', '.join(urgency_hits)}"
                if urgency_hits
                else "No manipulative urgency or fear triggers detected."
            ),
        },
    ]

    # Composite Email Risk Score (0-100)
    penalty = 0
    if header_mismatch:
        penalty += 22
    if display_spoof:
        penalty += 25
    for proto in ("spf", "dkim", "dmarc"):
        if auth_res[proto] in {"fail", "softfail", "permerror", "temperror"}:
            penalty += 12
        elif auth_res[proto] == "none":
            penalty += 6
    if att_info["risky_hits"]:
        penalty += 25
    if att_info["double_ext_hits"]:
        penalty += 15
    if link_mismatches:
        penalty += 25
    if urgency_hits:
        penalty += min(20, len(urgency_hits) * 10)

    heuristic_score = min(100, penalty)
    composite_score = min(
        100,
        max(
            heuristic_score,
            int(round(0.55 * max_url_score + 0.45 * heuristic_score)) if url_analyses else heuristic_score,
            90 if (any_phishing_url and (header_mismatch or display_spoof or link_mismatches)) else 0,
        ),
    )

    if composite_score >= 67 or (any_phishing_url and penalty >= 25):
        verdict = "PHISHING EMAIL DETECTED"
        risk_level = "HIGH"
    elif composite_score >= 34:
        verdict = "SUSPICIOUS EMAIL"
        risk_level = "MEDIUM"
    else:
        verdict = "LEGITIMATE / LOW RISK EMAIL"
        risk_level = "LOW"

    # Escape header strings so reflected XSS payloads in headers are rendered harmlessly
    return {
        "verdict": verdict,
        "risk_score": composite_score,
        "risk_level": risk_level,
        "headers": {
            "subject": html.escape(sanitized_subject, quote=True),
            "from": html.escape(from_hdr, quote=True),
            "reply_to": html.escape(reply_to_hdr, quote=True),
            "return_path": html.escape(return_path_hdr, quote=True),
            "from_domain": html.escape(from_domain, quote=True),
            "reply_to_domain": html.escape(reply_domain, quote=True),
            "return_path_domain": html.escape(rp_domain, quote=True),
            "authentication_results": auth_res,
        },
        "checks": [
            {
                **c,
                "detail": html.escape(c["detail"], quote=True),
            }
            for c in checks
        ],
        "attachments": att_info["attachments"],
        "link_mismatches": link_mismatches,
        "urls_detected": [html.escape(u, quote=True) for u in extracted_urls],
        "url_analyses": url_analyses,
        "urgency_cues": [
            {**f, "term": html.escape(str(f.get("term", "")), quote=True), "explanation": html.escape(str(f.get("explanation", "")), quote=True)}
            for f in cues.get("flags", [])
        ],
        "sanitized_plain_text": html.escape(sanitized_plain_text[:8000], quote=True),
        "html_rendered": False,
    }


def list_email_samples() -> List[Dict[str, str]]:
    """Return built-in synthetic .eml sample metadata & content from plus/data/samples/."""
    samples: List[Dict[str, str]] = []
    if not SAMPLES_DIR.exists():
        return samples
    for path in sorted(SAMPLES_DIR.glob("*.eml")):
        samples.append(
            {
                "filename": path.name,
                "label": f"[SYNTHETIC] {path.stem.replace('sample_', '').replace('_', ' ').title()}",
                "raw_email": path.read_text(encoding="utf-8", errors="replace"),
            }
        )
    return samples
