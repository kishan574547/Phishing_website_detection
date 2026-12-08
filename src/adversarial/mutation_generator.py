"""
Adversarial URL Mutation Generator (Red Team Test Lab).
Produces 10 distinct evasion variants of target URLs strictly at the string level.
NO network requests, NO scanning, NO domain registration.
Purely generates synthetic adversarial inputs to evaluate detector robustness.
"""
import re
import urllib.parse
from typing import List, Dict, Any, Callable

# Target brands and domains for adversarial stress-testing
SEED_TARGETS = [
    {"brand": "paypal", "domain": "paypal.com", "url": "https://www.paypal.com/signin"},
    {"brand": "apple", "domain": "apple.com", "url": "https://appleid.apple.com/account"},
    {"brand": "chase", "domain": "chase.com", "url": "https://www.chase.com/personal"},
    {"brand": "wellsfargo", "domain": "wellsfargo.com", "url": "https://www.wellsfargo.com/auth"},
    {"brand": "bankofamerica", "domain": "bankofamerica.com", "url": "https://www.bankofamerica.com/login"},
    {"brand": "microsoft", "domain": "microsoft.com", "url": "https://login.microsoftonline.com"},
    {"brand": "amazon", "domain": "amazon.com", "url": "https://www.amazon.com/ap/signin"},
    {"brand": "netflix", "domain": "netflix.com", "url": "https://www.netflix.com/login"},
    {"brand": "binance", "domain": "binance.com", "url": "https://accounts.binance.com/login"},
    {"brand": "coinbase", "domain": "coinbase.com", "url": "https://www.coinbase.com/signin"}
]

# Unicode homoglyphs mapping Latin to visual Cyrillic/Greek look-alikes
HOMOGLYPH_MAP = {
    'a': 'а',  # Cyrillic small letter a (U+0430)
    'c': 'с',  # Cyrillic small letter es (U+0441)
    'e': 'е',  # Cyrillic small letter ie (U+0435)
    'i': 'і',  # Cyrillic small letter byelorussian-ukrainian i (U+0456)
    'j': 'ј',  # Cyrillic small letter je (U+0458)
    'o': 'о',  # Cyrillic small letter o (U+043E)
    'p': 'р',  # Cyrillic small letter er (U+0440)
    's': 'ѕ',  # Cyrillic small letter dze (U+0455)
    'x': 'х',  # Cyrillic small letter ha (U+0445)
    'y': 'у',  # Cyrillic small letter u (U+0443)
}

def mutate_typosquatting(target: Dict[str, str]) -> List[str]:
    """Technique 1: Character swap, omission, and duplication in the brand name."""
    brand = target["brand"]
    mutants = []
    # Omission
    if len(brand) > 3:
        omitted = brand[:2] + brand[3:]
        mutants.append(f"http://www.{omitted}.com/login.php")
    # Swap
    if len(brand) >= 4:
        swapped = brand[0] + brand[2] + brand[1] + brand[3:]
        mutants.append(f"http://www.{swapped}.com/verify")
    # Duplication
    duplicated = brand[0] + brand[1] + brand[1] + brand[2:]
    mutants.append(f"http://www.{duplicated}.net/security/signin")
    # Replacement (e.g. 'l' with '1' or 'o' with '0')
    leeted = brand.replace('o', '0').replace('l', '1').replace('e', '3')
    if leeted != brand:
        mutants.append(f"http://www.{leeted}-secure.org/auth")
    return mutants

def mutate_homograph_punycode(target: Dict[str, str]) -> List[str]:
    """Technique 2: Unicode homoglyphs converted to punycode look-alikes."""
    brand = target["brand"]
    mutants = []
    # Replace first eligible character with Cyrillic look-alike
    for i, ch in enumerate(brand):
        if ch in HOMOGLYPH_MAP:
            homo_brand = brand[:i] + HOMOGLYPH_MAP[ch] + brand[i+1:]
            try:
                puny = homo_brand.encode("idna").decode("ascii")
                mutants.append(f"http://{puny}.com/login")
                mutants.append(f"https://{puny}-security.net/verify-account")
            except Exception:
                pass
            break
    if not mutants:
        mutants.append(f"http://xn--{brand}-eva.com/login")
    return mutants

def mutate_subdomain_stuffing(target: Dict[str, str]) -> List[str]:
    """Technique 3: Deep subdomain nesting with trusted brand name on unrelated domain."""
    brand = target["brand"]
    return [
        f"http://{brand}.com.account-update.suspicious-domain.xyz/verify",
        f"https://{brand}.secure-login.portal.auth-service.top/signin",
        f"http://verify.{brand}.com.identity-management.click/security"
    ]

def mutate_at_symbol_credential(target: Dict[str, str]) -> List[str]:
    """Technique 4: Userinfo '@' symbol trick routing traffic to deceptive destination."""
    brand = target["brand"]
    return [
        f"http://{brand}.com@attacker-controlled-server.com/signin",
        f"https://{brand}.com:account-verify@phish-gateway.xyz/login.html",
        f"http://secure.{brand}.com@185.220.101.5/session/auth"
    ]

def mutate_long_url_padding(target: Dict[str, str]) -> List[str]:
    """Technique 5: Long-URL padding with innocent tokens to hide malicious parameters."""
    brand = target["brand"]
    padding = "safe_session_token=" + ("0" * 280)
    return [
        f"http://innocent-cdn.com/{brand}/login.php?ref=home&{padding}&redirect=malicious",
        f"https://portal-check.org/account/{brand}/secure?{padding}&auth=true"
    ]

def mutate_hyphen_digit_insertion(target: Dict[str, str]) -> List[str]:
    """Technique 6: Inserting hyphens and digits into domain to evade exact match."""
    brand = target["brand"]
    return [
        f"http://{brand}-security-update-2026.com/auth/login",
        f"https://{brand}-verify-account-01.xyz/signin",
        f"http://www-01-{brand}-login-portal.net/secure"
    ]

def mutate_path_keyword_stuffing(target: Dict[str, str]) -> List[str]:
    """Technique 7: Deep path stuffing with trusted security tokens on innocent host."""
    brand = target["brand"]
    return [
        f"http://general-blog-site.com/{brand}/login/secure/verify/account/update/token/signin.html",
        f"https://local-community-page.org/content/{brand}/identity/security-alert/review"
    ]

def mutate_url_shortener_wrappers(target: Dict[str, str]) -> List[str]:
    """Technique 8: Masking through URL shortener prefixes."""
    brand = target["brand"]
    return [
        f"https://bit.ly/{brand}LoginSecure2026",
        f"https://tinyurl.com/{brand}-verify-account",
        f"https://t.co/{brand[:4]}AuthToken"
    ]

def mutate_percent_encoding(target: Dict[str, str]) -> List[str]:
    """Technique 9: Percent-encoding alphanumeric characters and slashes."""
    brand = target["brand"]
    encoded_brand = "".join(f"%{ord(c):02x}" for c in brand)
    return [
        f"http://{encoded_brand}.com/login",
        f"http://legitimate-looking.xyz/%2f%2f{brand}.com%2flogin",
        f"http://attacker-site.org/auth?dest=http%3A%2F%2F{brand}.com%2Fverify"
    ]

def mutate_ip_in_host(target: Dict[str, str]) -> List[str]:
    """Technique 10: Non-standard IP host formats (decimal dword, octal, hex, standard dotted)."""
    # Base IPv4: 192.168.1.1 -> DWORD: 3232235777 -> Hex: 0xc0a80101 -> Octal: 0300.0250.0001.0001
    brand = target["brand"]
    return [
        f"http://192.168.1.100/{brand}/login.php",
        f"http://3232235876/{brand}/verify",                 # DWORD integer IP
        f"http://0xc0.0xa8.0x01.0x64/{brand}/auth",          # Hex dotted IP
        f"http://0300.0250.0001.0144/{brand}/signin"         # Octal dotted IP
    ]

TECHNIQUE_GENERATORS: Dict[str, Callable[[Dict[str, str]], List[str]]] = {
    "typosquatting": mutate_typosquatting,
    "homograph_punycode": mutate_homograph_punycode,
    "subdomain_stuffing": mutate_subdomain_stuffing,
    "at_symbol_credential": mutate_at_symbol_credential,
    "long_url_padding": mutate_long_url_padding,
    "hyphen_digit_insertion": mutate_hyphen_digit_insertion,
    "path_keyword_stuffing": mutate_path_keyword_stuffing,
    "shortener_wrappers": mutate_url_shortener_wrappers,
    "percent_encoding": mutate_percent_encoding,
    "ip_in_host": mutate_ip_in_host
}

def generate_adversarial_suite(targets: List[Dict[str, str]] = SEED_TARGETS) -> List[Dict[str, Any]]:
    """
    Generates a full adversarial benchmark suite across all 10 evasion techniques.
    Returns list of dicts: {"technique": ..., "target_brand": ..., "url": ...}
    """
    suite = []
    for target in targets:
        for tech_name, generator in TECHNIQUE_GENERATORS.items():
            mutants = generator(target)
            for m in mutants:
                suite.append({
                    "technique": tech_name,
                    "target_brand": target["brand"],
                    "url": m
                })
    return suite

if __name__ == "__main__":
    suite = generate_adversarial_suite()
    print(f"Generated {len(suite)} synthetic adversarial URL variants across {len(TECHNIQUE_GENERATORS)} techniques.")
    for tech in TECHNIQUE_GENERATORS.keys():
        count = sum(1 for item in suite if item["technique"] == tech)
        print(f"  - {tech:<25}: {count} variants")

