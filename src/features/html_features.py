"""
Layer C: HTML and Webpage Feature Extraction (Defensive & Optional).
Safely inspects static DOM structure without executing JavaScript or downloading binaries.
Enforces strict timeouts (3s), size caps (500KB), and safe default vectors with a 'page_unreachable' flag.
"""
from typing import Dict, Any
from urllib.parse import urlparse, urljoin
import requests
from bs4 import BeautifulSoup
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src import config as app_config
from src.config import REQUEST_TIMEOUT, REQUEST_SIZE_CAP_BYTES, USER_AGENT, TARGETED_BRANDS
from src.utils.helpers import normalize_url, extract_registered_domain
from src.utils.logger import get_logger

logger = get_logger("html_feature_extractor")

# Default feature vector for unreachable or non-fetched pages
DEFAULT_HTML_FEATURES = {
    "page_unreachable": 1.0,
    "num_forms": 0.0,
    "num_password_fields": 0.0,
    "has_external_form_action": 0.0,
    "external_link_ratio": 0.0,
    "num_iframes": 0.0,
    "num_hidden_elements": 0.0,
    "has_mouseover_or_rightclick_prevention": 0.0,
    "has_external_favicon": 0.0,
    "title_brand_domain_mismatch": 0.0,
    "num_external_resources": 0.0,
    "has_meta_refresh": 0.0
}

def extract_html_features(url: str, enable_fetch: bool = False) -> Dict[str, float]:
    """
    Safely retrieves and parses webpage HTML if enable_fetch=True and OFFLINE_MODE=False.
    Returns numeric feature dictionary. Never executes code or downloads payloads.
    """
    if not enable_fetch or app_config.OFFLINE_MODE:
        if enable_fetch and app_config.OFFLINE_MODE:
            logger.info(f"Skipped live HTML DOM fetch for {url} because OFFLINE_MODE=True.")
        return dict(DEFAULT_HTML_FEATURES)

    norm_url = normalize_url(url)
    reg_domain = extract_registered_domain(norm_url)

    try:
        headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml"}
        # Stream response to strictly enforce byte size cap without downloading huge files
        res = requests.get(norm_url, headers=headers, timeout=REQUEST_TIMEOUT, stream=True, allow_redirects=True)
        content_type = res.headers.get("Content-Type", "").lower()
        if "text/html" not in content_type and "application/xhtml" not in content_type:
            # Not an HTML page (e.g. binary or image), do not parse
            return dict(DEFAULT_HTML_FEATURES)

        raw_bytes = bytearray()
        for chunk in res.iter_content(chunk_size=4096):
            raw_bytes.extend(chunk)
            if len(raw_bytes) > REQUEST_SIZE_CAP_BYTES:
                break
        
        html_text = raw_bytes.decode("utf-8", errors="ignore")
        soup = BeautifulSoup(html_text, "html.parser")

        # 1. Forms and passwords
        forms = soup.find_all("form")
        num_forms = float(len(forms))
        
        passwords = soup.find_all("input", {"type": "password"})
        num_password_fields = float(len(passwords))

        # 2. External form actions
        has_ext_action = 0.0
        for form in forms:
            action = form.get("action", "").strip()
            if not action or action.startswith("#") or action.lower().startswith("javascript:"):
                has_ext_action = 1.0
                break
            action_url = urljoin(norm_url, action)
            action_domain = extract_registered_domain(action_url)
            if action_domain and reg_domain and action_domain != reg_domain:
                has_ext_action = 1.0
                break

        # 3. External link ratio
        links = soup.find_all("a", href=True)
        total_links = len(links)
        ext_links = 0
        for a in links:
            href = a.get("href", "").strip()
            if href.startswith("http://") or href.startswith("https://"):
                link_domain = extract_registered_domain(href)
                if link_domain and reg_domain and link_domain != reg_domain:
                    ext_links += 1
        ext_link_ratio = float(round(ext_links / (total_links + 1e-5), 4)) if total_links > 0 else 0.0

        # 4. Iframes
        iframes = soup.find_all("iframe")
        num_iframes = float(len(iframes))

        # 5. Hidden elements
        hidden_inputs = soup.find_all("input", {"type": "hidden"})
        hidden_style = soup.find_all(lambda tag: tag.has_attr("style") and ("display:none" in tag["style"].replace(" ", "").lower() or "visibility:hidden" in tag["style"].replace(" ", "").lower()))
        num_hidden = float(len(hidden_inputs) + len(hidden_style))

        # 6. Mouseover / Right-click disabling scripts
        html_lower = html_text.lower()
        has_evasion_script = 1.0 if (
            "event.button==2" in html_lower or
            "contextmenu" in html_lower or
            "onmouseover" in html_lower
        ) else 0.0

        # 7. Favicon external domain
        has_ext_favicon = 0.0
        fav_icon = soup.find("link", rel=lambda x: x and "icon" in x.lower())
        if fav_icon and fav_icon.get("href"):
            fav_url = urljoin(norm_url, fav_icon["href"])
            fav_domain = extract_registered_domain(fav_url)
            if fav_domain and reg_domain and fav_domain != reg_domain:
                has_ext_favicon = 1.0

        # 8. Title brand vs domain mismatch
        title_tag = soup.find("title")
        title_text = (title_tag.string or "").lower() if title_tag else ""
        title_mismatch = 0.0
        for brand in TARGETED_BRANDS:
            if brand in title_text and brand not in reg_domain:
                title_mismatch = 1.0
                break

        # 9. External resources count (scripts, css, images)
        res_tags = soup.find_all(["script", "link", "img"])
        ext_resources = 0
        for tag in res_tags:
            src = tag.get("src") or tag.get("href") or ""
            if src.startswith("http://") or src.startswith("https://"):
                r_domain = extract_registered_domain(src)
                if r_domain and reg_domain and r_domain != reg_domain:
                    ext_resources += 1
        num_ext_resources = float(ext_resources)

        # 10. Meta refresh redirect
        meta_refresh = soup.find("meta", attrs={"http-equiv": lambda x: x and x.lower() == "refresh"})
        has_meta_refresh = 1.0 if meta_refresh is not None else 0.0

        return {
            "page_unreachable": 0.0,
            "num_forms": num_forms,
            "num_password_fields": num_password_fields,
            "has_external_form_action": has_ext_action,
            "external_link_ratio": ext_link_ratio,
            "num_iframes": num_iframes,
            "num_hidden_elements": num_hidden,
            "has_mouseover_or_rightclick_prevention": has_evasion_script,
            "has_external_favicon": has_ext_favicon,
            "title_brand_domain_mismatch": title_mismatch,
            "num_external_resources": num_ext_resources,
            "has_meta_refresh": has_meta_refresh
        }
    except Exception as e:
        logger.debug(f"Failed to fetch HTML for {url}: {e}")
        return dict(DEFAULT_HTML_FEATURES)

if __name__ == "__main__":
    pass
