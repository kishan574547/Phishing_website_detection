"""
Homoglyph, Punycode (IDN), and Visual Confusable Brand-Impersonation Detector.
100% offline deterministic analysis:
- Decodes punycode ('xn--') labels via stdlib IDNA codec
- Normalizes Unicode Cyrillic/Greek confusables & ASCII digraph tricks (rn->m, vv->w, 0->o, 1->l, etc.)
- Evaluates similarity against TARGETED_BRANDS using Levenshtein ratio and Jaro-Winkler similarity.
"""
import re
from typing import Dict, Any, List, Tuple
from urllib.parse import urlparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import TARGETED_BRANDS
from src.utils.helpers import normalize_url, extract_registered_domain

# Unicode Cyrillic/Greek and diacritic lookalikes -> ASCII canonical characters
UNICODE_CONFUSABLE_MAP: Dict[str, str] = {
    "\u0430": "a",  # Cyrillic small a
    "\u0435": "e",  # Cyrillic small ie
    "\u043e": "o",  # Cyrillic small o
    "\u0440": "p",  # Cyrillic small er
    "\u0441": "c",  # Cyrillic small es
    "\u0443": "y",  # Cyrillic small u
    "\u0445": "x",  # Cyrillic small ha
    "\u0455": "s",  # Cyrillic small dze
    "\u0456": "i",  # Cyrillic small i
    "\u0458": "j",  # Cyrillic small je
    "\u043a": "k",  # Cyrillic small ka
    "\u043c": "m",  # Cyrillic small em
    "\u043d": "h",  # Cyrillic small en
    "\u0442": "t",  # Cyrillic small te
    "\u03b1": "a",  # Greek alpha
    "\u03bf": "o",  # Greek omicron
    "\u03c1": "p",  # Greek rho
    "\u03b5": "e",  # Greek epsilon
    "\u03b9": "i",  # Greek iota
    "\u03ba": "k",  # Greek kappa
    "\u0131": "i",  # Latin dotless i
    "\u00e0": "a", "\u00e1": "a", "\u00e2": "a", "\u00e4": "a",
    "\u00e8": "e", "\u00e9": "e", "\u00ea": "e", "\u00eb": "e",
    "\u00ec": "i", "\u00ed": "i", "\u00ee": "i", "\u00ef": "i",
    "\u00f2": "o", "\u00f3": "o", "\u00f4": "o", "\u00f6": "o",
    "\u00f9": "u", "\u00fa": "u", "\u00fb": "u", "\u00fc": "u",
}

# ASCII character substitution / leet / digraph confusables
ASCII_CONFUSABLE_DIGRAPHS: List[Tuple[str, str]] = [
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("ii", "u"),
]

ASCII_LEET_MAP: Dict[str, str] = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
    "!": "i",
}


def decode_idna_hostname(hostname: str) -> Tuple[str, bool]:
    """Decodes an ACE/punycode hostname label-by-label cleanly offline."""
    if not hostname:
        return "", False
    has_punycode = "xn--" in hostname.lower()
    decoded_labels = []
    for label in hostname.split("."):
        if label.lower().startswith("xn--"):
            try:
                decoded_labels.append(label.encode("ascii").decode("idna"))
            except Exception:
                decoded_labels.append(label)
        else:
            decoded_labels.append(label)
    return ".".join(decoded_labels), has_punycode


def normalize_confusables(text: str) -> str:
    """Maps Unicode homoglyphs, digraphs (rn->m, vv->w), and leet digits (0->o, 1->l) to ASCII."""
    lowered = text.lower()
    out_chars = [UNICODE_CONFUSABLE_MAP.get(ch, ch) for ch in lowered]
    s = "".join(out_chars)
    for src, dst in ASCII_CONFUSABLE_DIGRAPHS:
        s = s.replace(src, dst)
    s = "".join(ASCII_LEET_MAP.get(ch, ch) for ch in s)
    return s


def levenshtein_distance(a: str, b: str) -> int:
    """Computes iterative Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def jaro_winkler_similarity(s1: str, s2: str, prefix_weight: float = 0.1) -> float:
    """Computes Jaro-Winkler similarity score in [0.0, 1.0]."""
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 0.0

    match_dist = max(0, max(len1, len2) // 2 - 1)
    s1_matches = [False] * len1
    s2_matches = [False] * len2
    matches = 0
    transpositions = 0

    for i in range(len1):
        start = max(0, i - match_dist)
        end = min(i + match_dist + 1, len2)
        for j in range(start, end):
            if s2_matches[j] or s1[i] != s2[j]:
                continue
            s1_matches[i] = True
            s2_matches[j] = True
            matches += 1
            break

    if matches == 0:
        return 0.0

    k = 0
    for i in range(len1):
        if not s1_matches[i]:
            continue
        while not s2_matches[k]:
            k += 1
        if s1[i] != s2[k]:
            transpositions += 1
        k += 1

    jaro = (
        (matches / len1) +
        (matches / len2) +
        ((matches - transpositions / 2.0) / matches)
    ) / 3.0

    # Winkler prefix scale (max 4 chars)
    prefix = 0
    for c1, c2 in zip(s1[:4], s2[:4]):
        if c1 == c2:
            prefix += 1
        else:
            break
    return round(jaro + prefix * prefix_weight * (1.0 - jaro), 4)


def detect_homoglyph_impersonation(url: str) -> Dict[str, Any]:
    """
    Inspects URL hostname for punycode IDN tags, non-ASCII homoglyphs,
    and high-similarity visual confusables against TARGETED_BRANDS.
    """
    norm = normalize_url(url)
    try:
        parsed = urlparse(norm)
        raw_host = (parsed.hostname or "").lower()
    except Exception:
        raw_host = ""

    decoded_host, has_punycode = decode_idna_hostname(raw_host)
    has_non_ascii = any(ord(ch) > 127 for ch in raw_host) or any(ord(ch) > 127 for ch in decoded_host)
    reg_domain = extract_registered_domain(norm)

    # Split host into tokens (dot and hyphen separated labels, excluding final TLD if >1 label)
    labels = [lbl for lbl in decoded_host.split(".") if lbl]
    candidate_labels = labels[:-1] if len(labels) > 1 else labels
    tokens: List[str] = []
    for lbl in candidate_labels:
        tokens.append(lbl)
        for sub in re.split(r"[-_]", lbl):
            if len(sub) >= 3:
                tokens.append(sub)

    best_match = None
    best_jw = 0.0
    best_lev_dist = 999

    for token in tokens:
        norm_tok = normalize_confusables(token)
        # Skip exact match on official <brand>.com/.org/.net root domain
        for brand in TARGETED_BRANDS:
            if token == brand and (reg_domain.startswith(f"{brand}.")):
                continue

            # Compare both normalized-confusable token and raw token
            for candidate in (norm_tok, token):
                if len(candidate) < 4:
                    continue
                jw = jaro_winkler_similarity(candidate, brand)
                dist = levenshtein_distance(candidate, brand)
                is_confusable_exact = (norm_tok == brand and token != brand)
                is_near_edit = (len(brand) >= 5 and dist <= 2 and jw >= 0.85) or (len(brand) == 4 and dist == 1 and jw >= 0.85)
                is_high_jw = (jw >= 0.88 and abs(len(candidate) - len(brand)) <= 2)

                if is_confusable_exact or is_near_edit or is_high_jw:
                    if jw > best_jw or (jw == best_jw and dist < best_lev_dist):
                        best_jw = jw
                        best_lev_dist = dist
                        best_match = {
                            "matched_brand": brand,
                            "suspicious_token": token,
                            "normalized_token": norm_tok,
                            "jaro_winkler": round(jw, 4),
                            "levenshtein_distance": int(dist),
                            "used_confusable_normalization": is_confusable_exact,
                        }

    return {
        "has_punycode": bool(has_punycode),
        "has_non_ascii_homoglyph": bool(has_non_ascii),
        "decoded_hostname": decoded_host,
        "confusable_brand_match": best_match,
        "is_homoglyph_attack": bool(best_match is not None or has_punycode or has_non_ascii),
    }
