# Comprehensive Cybersecurity Threat Model (THREAT_MODEL.md)

**System Name:** Machine Learning-Based Phishing Website Detection System  
**Classification:** Defensive Countermeasure to Social Engineering & Credential Harvesting Attacks  
**Standard:** Microsoft STRIDE Threat Modeling Framework & MITRE ATT&CK v14/v15  
**Dual Submission:** Capstone Engineering Project & Ethical Hacking Course  

---

## 1. Executive System Context & Trust Architecture
This threat model analyzes the defensive capabilities, external attack vectors, trust boundaries, and inherent vulnerabilities of the ML-based phishing detection pipeline. The system serves as a frontline countermeasure designed to intercept deceptive URLs before end-user credential compromise occurs.

```mermaid
flowchart TD
    subgraph UntrustedZone ["Untrusted External Zone"]
        Attacker["Adversary / Threat Actor"]
        Victim["Targeted User"]
        Lures["Attack Vectors: SMS Smishing, Email, QR Quishing, Social Media"]
    end

    subgraph TrustBoundary1 ["Trust Boundary 1: Input Ingestion & Validation"]
        APIGateway["FastAPI Backend (Rate Limiter, Sanitizer, CORS)"]
    end

    subgraph TrustBoundary2 ["Trust Boundary 2: Processing & Isolation Sandbox"]
        CEngine["C99 Native Feature Extractor (Subprocess, shell=False)"]
        MLEngine["Calibrated ML Inference & Explainability Engine"]
        Scorer["Multi-Factor Adaptive Risk Engine"]
    end

    subgraph TrustBoundary3 ["Trust Boundary 3: Storage & Model Integrity"]
        DB["SQLite Persistent Audit Log (Parameterized Queries)"]
        ModelStore["Serialized Model Artifacts & Fixed Datasets"]
    end

    Attacker -->|Transmits Lure| Lures
    Lures -->|User / Automated Ingestion| APIGateway
    APIGateway -->|Sanitized URL| CEngine
    APIGateway -->|Sanitized URL| MLEngine
    CEngine -->|Structured Features| Scorer
    MLEngine -->|Calibrated Probability| Scorer
    Scorer -->|Audit Record| DB
    ModelStore -->|Weights & Feature Stats| MLEngine
```

---

## 2. Key Assets & Attacker Motivations

| Asset ID | Asset Description | Security Objective | Impact of Compromise |
|---|---|---|---|
| **A-1** | User Credentials (Passwords, MFA, Session Cookies) | Confidentiality | Complete corporate network or bank account takeover (ATO). |
| **A-2** | Detector Model Integrity (Trained Weights, Thresholds) | Integrity | Adversary crafts evasion attacks or backdoor triggers. |
| **A-3** | Training Dataset & Feeds (`raw_urls.csv`, `train.csv`) | Integrity | Data poisoning causes high false negative rates on specific target brands. |
| **A-4** | Detector Availability (API Endpoints & Scanning Latency) | Availability | Denial of Service blinds SOC analysts and endpoint defenders. |
| **A-5** | Historical Scan Logs (`phishing_history.db`) | Integrity & Confidentiality | Deletion or tampering obscures ongoing threat campaigns and forensics. |

---

## 3. Real-World Attack Vectors & Social Engineering Delivery

### 3.1 SMS Smishing & Instant Messaging (WhatsApp, Telegram)
- **Vector Profile:** Attackers deliver high-urgency SMS alerts ("Your bank account is locked", "Unclaimed package fee") embedding shortened links (`bit.ly`, `tinyurl.com`) or IP-in-host URLs.
- **Cognitive Principles:** Urgency, Fear, Scarcity.
- **Technical Mechanism:** Shorteners mask the destination; mobile displays conceal full hostnames.
- **Detector Defense:** Shortener path de-obfuscation, brand-in-slug detection, and automated message text urgency scanning.

### 3.2 Spearphishing Email (Corporate & Consumer)
- **Vector Profile:** Targeted emails mimicking corporate IT (e.g. "Microsoft 365 Password Expiration") or financial portals using typosquatted domains (`paypa1-security.com`, `chase-online-verify.xyz`).
- **Cognitive Principles:** Authority, Organizational Trust.
- **Technical Mechanism:** Punycode homoglyphs (`xn--...`), deep subdomain stuffing (`paypal.com.verify-billing.xyz`), and `@` userinfo redirection.
- **Detector Defense:** Multi-layer lexical parsing, registered public suffix isolation, and Levenshtein brand distance scoring.

### 3.3 QR Code "Quishing"
- **Vector Profile:** Malicious QR codes placed on physical parking meters, restaurant tables, or embedded in email PDFs to bypass traditional Secure Email Gateways (SEGs).
- **Cognitive Principles:** Convenience, Trust in physical environment.
- **Technical Mechanism:** QR encodes malicious URL directing mobile browser straight to credential capture page.
- **Detector Defense:** Decoded URL endpoint inspection and real-time behavioral heuristic scoring.

### 3.4 Social Media & Watering Hole Lures
- **Vector Profile:** Direct messages or spoofed advertisements offering cryptocurrency rewards or employment opportunities.
- **Cognitive Principles:** Greed, Social Proof, Curiosity.
- **Technical Mechanism:** Obfuscated redirect chains, non-standard web ports (`:8080`), and open redirects.

---

## 4. STRIDE Threat Matrix for Detector Components

The following table evaluates threats against the detector's internal components and specifies concrete engineering mitigations:

| STRIDE Category | Threat Description | Affected Component | Severity | Engineering Mitigation Implemented |
|---|---|---|---|---|
| **Spoofing** | Adversary spoofs client identity or IP to bypass in-memory rate limits. | FastAPI Middleware (`rate_limit_and_timing_middleware`) | Medium | Client IP extraction with `X-Forwarded-For` proxy validation; bounded in-memory sliding window cache with 60s TTL. |
| **Spoofing** | Adversary registers look-alike domain to impersonate trusted authentication service. | Domain & Lexical Parsing | High | Punycode homoglyph detection (`is_punycode`) and registered domain public suffix cross-checking (`top_domain_under_public_suffix`). |
| **Tampering** | Data Poisoning: Adversary injects benign-labeled phishing URLs into public threat feeds to bias model decision boundaries. | Dataset Ingestion Pipeline (`src/data/collect.py`) | High | Strict offline-first mode by default (`OFFLINE_MODE=True`); group-based domain deduplication; fallback to mathematically verified benchmark datasets. |
| **Tampering** | Parameterized SQL Injection: Adversary submits SQL payload in URL query to corrupt SQLite audit table. | SQLite Persistence (`backend/database.py`) | Critical | Strict parameterized SQL queries using `?` placeholders across all `INSERT`, `UPDATE`, and `SELECT` operations. String concatenation forbidden. |
| **Repudiation** | User denies submitting false positive / false negative feedback. | Feedback Endpoint (`/api/feedback`) | Low | Explicit database logging with unique `scan_id`, UTC ISO-8601 timestamps, and immutable original scan records. |
| **Information Disclosure** | Adversary queries API with systematic permutations to reconstruct or steal the ML model (Model Extraction). | Inference API (`/api/analyze`) | Medium | Bounded rate limiting (60 req/min); calibrated probability outputs without exposing raw tree split weights; top 5 features provide explainability without exposing full gradient vectors. |
| **Information Disclosure** | Internal stack traces or directory paths leaked in HTTP 500 error responses. | Exception Handlers | Medium | Global FastAPI exception handlers return generic sanitized error messages (`detail: "Internal analysis error"`), logging full traces to server disk only. |
| **Denial of Service** | Regular Expression Denial of Service (ReDoS) or huge URL buffer overflow attacks. | Lexical Feature Extractor & C Engine | High | Precompiled linear-time regexes; max URL length capped at 2,048 chars in Pydantic schema; bounds-safe `safe_strncpy` with fixed buffer limits (`MAX_URL_LEN 4096`) in C99. |
| **Denial of Service** | File upload memory exhaustion: Attacker posts a multi-gigabyte CSV to `/api/analyze/upload-csv`. | Batch Upload Route | High | Strict 5MB file size cap enforced before reading; stream limit capped at 100 rows per batch. |
| **Elevation of Privilege** | Command Injection: Adversary embeds shell metacharacters (`;`, `&&`, `|`) into URL string to execute arbitrary host commands via C engine subprocess. | Subprocess Wrapper (`c_engine_wrapper.py`) | Critical | Subprocess invoked strictly with `shell=False` and argument array `[C_ENGINE_BIN, "--url", url]`. Pydantic validator explicitly rejects control characters (`\0`, `\r`, `\n`, `;`). |

---

## 5. Security Architecture & Defense-in-Depth Principles
1. **Offline-First Resilience:** In critical infrastructure or isolated air-gapped defensive environments, the detector performs full lexical, heuristic, and ML scoring without making live DNS or HTTP calls to suspected domains.
2. **Bounds-Safe Native Engine:** The high-speed C module uses strict buffer size checking, ensuring memory safety against memory corruption and buffer overflow exploits.
3. **Multi-Factor Scoring (Defense-in-Depth):** High-confidence heuristics (e.g. '@' symbol, homoglyph, raw IP host) prevent zero-day evasion even when statistical ML features receive borderline probabilities.

