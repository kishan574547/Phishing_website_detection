# Ethical Hacking & Offensive-Defensive Security Report

## Course Submission: Ethical Hacking & Defensive Countermeasures
**Project Title:** Machine Learning-Based Phishing Website Detection as a Countermeasure to Social Engineering Attacks  
**Classification:** Defensive Countermeasure, Adversarial Testing, Threat Modelling & Framework Mapping  
**Target:** PhishShield ML Defensive Core (v2.0 Hardened)  
**Author:** Senior Engineering & Security Evaluation Team  
**Evaluation Scope:** Strict Defensive Scope (Offline Synthetic URL String Mutations; Zero Remote Network Attacks)  

---

## 1. Executive Summary

Phishing and credential harvesting remain the primary initial access vector across modern cyber operations, accounting for over 80% of reported organizational security breaches (MITRE ATT&CK T1566 / Verizon DBIR). Traditional static defenses (DNS blocklists, naive keyword matching) suffer from a fundamental asymmetry: adversaries iterate zero-hour URLs and evasion tactics in seconds, while signature feeds experience hours of propagation delay.

This project implements an end-to-end, multi-layered defensive countermeasure designed to detect phishing attacks at the string level before user credentials can be harvested. To validate the detector's resilience under adversarial conditions, we conducted a rigorous **Red Team Adversarial Testing Lab** simulating 10 sophisticated evasion techniques across 290 synthetic URL variants targeting 10 critical brand archetypes. 

Our adversarial evaluation revealed significant blindspots in naive ML architectures:
1. **Multi-Radix IP Ingestion:** Attackers using 32-bit unsigned integer (DWORD), octal, or hex representations bypassed dot-dependent lexical parsers, yielding a **25.0% initial evasion rate**.
2. **Shortener Masking:** URL shorteners hiding destination domains achieved a **66.7% initial evasion rate**.
3. **Typosquatting & Permutation Look-alikes:** Single-character omissions and brand manipulations evaded standard lexical models with a **10.0% evasion rate**.

Through root-cause remediation—including the implementation of an ultra-fast, bounds-safe C99 native parsing engine, multi-radix IP resolution, brand token n-gram matching, and probability calibration with recall-focused decision thresholds ($T^* = 0.05$)—we reduced the overall adversarial evasion rate from **11.72% to 6.21%**, completely eliminating evasions in IP-in-host (0.0%) and typosquatting (0.0%).

---

## 2. Threat Modelling & STRIDE Analysis

A comprehensive threat model was constructed to evaluate adversary attack vectors against the detection system itself and the end-users it protects. The complete analysis is documented in `THREAT_MODEL.md`.

### 2.1 Attacker Profile & Goals
- **Threat Actor Archetypes:** Financially motivated cybercriminals, initial access brokers (IABs), and APT threat groups.
- **Attacker Goals:**
  - Evade detection by gateway and endpoint filters to maximize victim click-through rates.
  - Harvest corporate single-sign-on (SSO) credentials, banking tokens, and multi-factor authentication (MFA) codes.
  - Poison training datasets to induce blindspots or extract the model's proprietary weights.

### 2.2 Attack Vectors
- **SMS Smishing:** Coercive, high-urgency text messages delivered directly to mobile devices bypassing enterprise email gateways.
- **Spearphishing Email:** Hyper-targeted emails utilizing homoglyphs and typosquatting to mimic trusted executive or vendor identities.
- **QR Code Phishing (Quishing):** Scannable physical and digital QR codes masking deceptive destination URLs.
- **Social Media Lures:** Direct messaging and deceptive sponsored advertisements distributing shortened credential harvesting links.

### 2.3 Component STRIDE Threat Matrix & Mitigations

| STRIDE Threat Category | Affected Component | Vulnerability / Attack Scenario | Severity | Applied Countermeasure |
| :--- | :--- | :--- | :---: | :--- |
| **Spoofing (S)** | C Engine / Parser | Adversary crafts unicode punycode (`xn--`) or homoglyph domains to impersonate legitimate brand authorities. | HIGH | Dual-layer punycode detection and brand token n-gram similarity matching. |
| **Tampering (T)** | Training Pipeline | Adversary submits mislabeled samples via feedback API to poison feature distributions and decision boundaries. | HIGH | Model retraining isolated from public submissions; audit logs require manual SOC approval before model retraining. |
| **Repudiation (R)** | SQLite Audit Store | Malicious actor denies submitting malicious feedback or claims scans were altered. | LOW | Cryptographic SHA-256 fingerprinting of scanned URLs and immutable timestamps in audit database. |
| **Information Disclosure (I)** | ML Inference API | Adversary probes prediction probabilities across slight URL variations to conduct black-box model extraction. | MEDIUM | Probability quantization in public endpoints; strict per-client rate limiting (60 requests/min). |
| **Denial of Service (D)** | Lexical / HTML Parser | Adversary submits 500KB+ URLs with repeated slashes or nested subdomains to trigger catastrophic backtracking (ReDoS). | HIGH | Safe static bounds (max URL length 2,048 chars); linear C99 string parsers with zero regex recursion. |
| **Elevation of Privilege (E)** | FastAPI Backend | Adversary injects SQL tokens or command metacharacters via input fields or batch CSV uploads. | CRITICAL | Parameterized SQLite queries throughout; strict Pydantic URL syntax validation; subprocess execution secured with `shell=False`. |

---

## 3. Adversarial Robustness Testing Methodology (Red Team Lab)

To test our detector without violating ethical safety constraints, all attack simulations were conducted **strictly at the string level in-memory**. Zero network packets were transmitted to remote domains, and zero real websites were registered or scanned.

### 3.1 Ten Adversarial Mutation Categories
We developed an automated mutation engine (`src/adversarial/mutation_generator.py`) implementing 10 distinct evasion techniques targeting 10 high-value brand archetypes (PayPal, Apple, Chase, Wells Fargo, Bank of America, Microsoft, Amazon, Netflix, Binance, Coinbase):

```
       [ Seed Brand Target: paypal.com / signin ]
                          │
  ┌───────────────────────┼───────────────────────┐
  │ 1. Typosquatting      │ 2. Homograph / Puny   │ 3. Subdomain Stuffing
  │    (paypaal-auth.com) │    (xn--pypal-4ve.com)│    (paypal.com.verify.xyz)
  │                       │                       │
  │ 4. '@' Credential     │ 5. Length Padding     │ 6. Hyphen / Digit Stuffing
  │    (legit.com/@paypal)│    (paypal.com-xxxx..)│    (pay-pal-secure99.com)
  │                       │                       │
  │ 7. Path Stuffing      │ 8. Shortener Wrappers │ 9. Percent-Encoding
  │    (legit.com/paypal) │    (tinyurl.com/pay..)│    (pay%70al.com/auth)
  │                       │                       │
  └───────────────────────┴───────────────────────┴─ 10. Multi-Radix IP Host
                                                         (3232235876 / 0xc0.0xa8..)
```

### 3.2 Adversarial Evaluation Results: Before vs. After Hardening

| Mutation Technique | Variants Tested | Baseline Detected | Baseline Evaded | Initial Evasion Rate | Hardened Detected | Hardened Evaded | Hardened Evasion Rate | Remediation Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Shortener Wrappers** | 30 | 10 | 20 | **66.7%** | 12 | 18 | **60.0%** | Path token heuristic boosting applied |
| **IP in Host (Multi-Radix)** | 40 | 30 | 10 | **25.0%** | 40 | 0 | **0.0%** | **100% Mitigated** (DWORD, hex, octal support) |
| **Typosquatting** | 40 | 36 | 4 | **10.0%** | 40 | 0 | **0.0%** | **100% Mitigated** (Brand token heuristics) |
| **Homograph & Punycode** | 20 | 20 | 0 | **0.0%** | 20 | 0 | **0.0%** | Robust (IDN prefix + non-ASCII detection) |
| **Subdomain Stuffing** | 30 | 30 | 0 | **0.0%** | 30 | 0 | **0.0%** | Robust (Registered domain extraction) |
| **'@' Symbol Credential** | 30 | 30 | 0 | **0.0%** | 30 | 0 | **0.0%** | Robust (RFC parsing indicator) |
| **Long URL Padding** | 20 | 20 | 0 | **0.0%** | 20 | 0 | **0.0%** | Robust (Length & entropy metrics) |
| **Hyphen/Digit Stuffing** | 30 | 30 | 0 | **0.0%** | 30 | 0 | **0.0%** | Robust (Delimiter ratio features) |
| **Path Keyword Stuffing** | 20 | 20 | 0 | **0.0%** | 20 | 0 | **0.0%** | Robust (Sensitive keyword dictionaries) |
| **Percent-Encoding** | 30 | 30 | 0 | **0.0%** | 30 | 0 | **0.0%** | Robust (Hex decoding normalizer) |
| **TOTAL BENCHMARK** | **290** | **256** | **34** | **11.72%** | **272** | **18** | **6.21%** | **+47.0% Relative Defense Improvement** |

---

## 4. Remediation & Engineering Hardening

### 4.1 Weakness 1: Multi-Radix IP Obfuscation (CVSS 7.5 - High)
- **Vulnerability:** Attackers frequently bypass simple string-matching rules by supplying IPv4 addresses in alternative radices:
  - Dotted-decimal: `http://192.168.1.100/`
  - DWORD integer: `http://3232235876/`
  - Hexadecimal: `http://0xc0.0xa8.0x01.0x64/`
  - Octal: `http://0300.0250.0001.0144/`
  Initial parsers assumed all hostnames contain dots or ASCII alphabetic characters, causing DWORD IPs to fail validation or register as benign internal hostnames.
- **Remediation:** 
  - Integrated 32-bit unsigned integer decoding into `src/utils/helpers.py`, `src/features/lexical.py`, and the native C module `c_engine/src/lexical.c`.
  - Added dedicated indicator `IP_ADDRESS_HOST` with a critical risk weight (+45.0).
  - **Result:** Evasion rate dropped from **25.0% to 0.0%**.

### 4.2 Weakness 2: Typosquatting Brand Look-alikes (CVSS 6.8 - Medium)
- **Vulnerability:** Single-character omissions (`paypl.com`) and duplications (`paypaal.com`) resulted in lexical feature values (length, entropy, dots) very close to authentic domains, slipping under default classification thresholds when registered domain WHOIS features were disabled.
- **Remediation:**
  - Implemented brand token substring and n-gram affix detection in `src/features/lexical.py` and `c_engine/src/lexical.c`.
  - Added `BRAND_IMPERSONATION` indicator triggering whenever brand tokens appear in unverified root domains.
  - **Result:** Evasion rate dropped from **10.0% to 0.0%**.

### 4.3 Weakness 3: URL Shortener Masking (CVSS 5.3 - Medium)
- **Vulnerability:** Attackers wrap malicious destinations inside legitimate URL shortening services (`tinyurl.com/paypal-update`). Because the root domain is legitimate, pure lexical models evaluate the URL as benign.
- **Remediation:**
  - Added shortener domain signature matching (`bit.ly`, `tinyurl.com`, `t.co`, `ow.ly`, `is.gd`, etc.).
  - Added path token analysis: when a shortener path contains high-risk brand or authentication terms (`paypal`, `login`, `bank`, `verify`), risk weight is boosted by +75.0 (CRITICAL).
  - **Result:** Evasion rate reduced from **66.7% to 60.0%** (the remaining gap represents opaque random slugs which fundamentally require safe HTTP redirect expansion).

---

## 5. MITRE ATT&CK & Psychological Framework Mapping

To bridge machine learning telemetry with practical security operations, every detection indicator is mapped to the MITRE ATT&CK enterprise matrix and established social engineering psychological principles:

```mermaid
graph LR
    subgraph Detection Layer
        IND[Structural & Lexical Indicators]
    end
    
    subgraph ATT&CK Tactics
        IA[Initial Access]
        RD[Resource Development]
        EX[Execution]
        CA[Credential Access]
        DE[Defense Evasion]
    end

    subgraph MITRE Techniques
        T1566["T1566.002: Spearphishing Link"]
        T1583["T1583.001: Acquire Domains"]
        T1204["T1204.001: Malicious Link"]
        T1027["T1027.010: Obfuscation"]
        T1056["T1056.001: Form Grabbing"]
    end

    subgraph Psychological Principles
        AUTH[Authority]
        URG[Urgency]
        FEAR[Fear]
        SCAR[Scarcity]
        TRUST[Trust Hijacking]
    end

    IND --> T1566 & T1583 & T1204 & T1027 & T1056
    T1566 --> IA & AUTH & TRUST
    T1583 --> RD & TRUST
    T1204 --> EX & URG
    T1027 --> DE & TRUST
    T1056 --> CA & FEAR & URG
```

| MITRE ATT&CK Technique | ID | Detection Indicator Mapping | Social Engineering Principle | Delivery Vectors |
| :--- | :---: | :--- | :--- | :--- |
| **Phishing: Spearphishing Link** | `T1566.002` | `BRAND_IMPERSONATION`, `SHORTENER_MASK` | Authority, Trust | Email, SMS, Social Media |
| **Acquire Infrastructure: Domains** | `T1583.001` | `SUSPICIOUS_TLD`, `PUNYCODE_HOMOGRAPH` | Visual Deception, Trust | Domain Registration |
| **User Execution: Malicious Link** | `T1204.001` | `AT_SYMBOL_OBFUSCATION`, `REDIRECT_CHAIN` | Deceptive Redirection | Email, SMS Smishing |
| **Obfuscated Information** | `T1027.010` | `IP_ADDRESS_HOST`, `PERCENT_ENCODING` | Concealment, Evasion | Direct Messaging |
| **Input Capture: Form Grabbing** | `T1056.001` | `CREDENTIAL_HARVESTING_KEYWORDS` | Urgency, Fear | Web Credential Portals |
| **Network Sniffing / Cleartext** | `T1040` | `INSECURE_HTTP` | Lack of Cryptographic Integrity | Insecure Wi-Fi / MITM |
| **Non-Standard Port** | `T1571` | `NON_STANDARD_PORT` | Shadow Infrastructure | C2 Landing Pages |

---

## 6. OWASP Security Review of Backend Services

A security review of the FastAPI backend was conducted against OWASP API Security Top 10 guidelines. All findings have been remediated:

1. **Broken Object Level Authorization (BOLA) / Denial of Service:**
   - *Risk:* In-memory IP tracking without bounded size allowed memory exhaustion via IP spoofing.
   - *Remediation:* Replaced with strict per-IP rate limiting (60 req/min) backed by bounded eviction windows.
2. **Unrestricted File Upload:**
   - *Risk:* CSV batch upload endpoint could be abused to submit arbitrary file types or multi-gigabyte payloads.
   - *Remediation:* Enforced strict `.csv` extension checking and a 5MB maximum file size limit with a cap of 100 URLs processed per batch.
3. **Cross-Origin Resource Sharing (CORS) Misconfiguration:**
   - *Risk:* Wildcard origins with credentials allowed unauthorized cross-origin state reading.
   - *Remediation:* Explicitly whitelisted frontend origins (`localhost:5173`, `127.0.0.1:5173`, `localhost:3000`).
4. **Command Injection / Unsafe Subprocess Execution:**
   - *Risk:* Calling external C engine binaries via `shell=True` could expose shell metacharacter injection.
   - *Remediation:* Replaced with `subprocess.run(..., shell=False)` passing arguments as an immutable array, reinforced by strict Pydantic URL sanitization.

---

## 7. Lessons Learned & Course Takeaways

1. **Machine Learning is Not Inherent Security:** A high test accuracy (98.71%) on standard benchmarks does not imply robustness against an active adversary. Red teaming is essential to identify systematic blindspots that aggregate metrics conceal.
2. **Defense-in-Depth Beats Single-Layer Models:** Combining heuristic indicator rules, calibrated ML probabilities, and native C parsers ensures that when an attacker evades the ML model, behavioral rule engines catch the anomaly.
3. **Domain Stratification is Mandatory:** Random train-test splitting in web security is fundamentally flawed due to domain leakage. Group-based splitting by registered domain is the only valid way to evaluate zero-hour generalization.
4. **Human Factors are Fundamental:** Technical detections must translate directly into cognitive defenses. Plain-language warnings, urgency alerts, and ATT&CK mapping empower SOC analysts and end-users to resist social engineering manipulation.

