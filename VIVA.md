# Technical Viva & Oral Defense Q&A Compendium

## Dual Capstone & Ethical Hacking Evaluation Guide
**Project:** Machine Learning-Based Phishing Website Detection as a Countermeasure to Social Engineering Attacks  
**Coverage:** 25 In-Depth Questions and Answers spanning Machine Learning (10 Q&A), Cybersecurity & Social Engineering (10 Q&A), and Native Systems Engineering & C (5 Q&A).

---

## Part 1: Machine Learning & Modeling (Questions 1 – 10)

### Q1: Why is random train/test splitting fundamentally flawed for phishing URL datasets, and how did you prevent data leakage?
**Answer:**  
In URL datasets, multiple URLs frequently share the exact same root domain (e.g., `login.example.com/auth` and `verify.example.com/account`). A standard random split places different URLs from the same domain into both train and test sets. Since the model memorizes domain-specific lexical traits (such as domain length, specific tokens, or character frequencies), it achieves artificially inflated test accuracy. When deployed on unseen "zero-hour" domains, performance drops drastically.  
To prevent this, we implemented **group-based stratified splitting by registered domain** using `tldextract`. All subdomains belonging to a root domain are assigned strictly to either train, validation, or test. We validated this with a dedicated leakage verification script (`src/data/check_leakage.py`), guaranteeing zero shared domains across all partitions ($|\text{Train} \cap \text{Val}| = 0$, $|\text{Train} \cap \text{Test}| = 0$).

### Q2: What is probability calibration, why does standard Random Forest produce uncalibrated probabilities, and how did you calibrate it?
**Answer:**  
Random Forest outputs probabilities by averaging the fraction of trees voting for the positive class ($\frac{1}{B} \sum_{b=1}^B \hat{y}_b$). Because individual decision trees are prone to extreme predictions (pushing probabilities away from 0 and 1 toward 0.2–0.8 due to bagging and leaf sample minimums), the output values do not reflect true statistical likelihoods (i.e., among URLs assigned probability 0.80, only 65% might actually be phishing).  
We used **Isotonic Regression calibration** (`CalibratedClassifierCV(method='isotonic', cv=3)`). Isotonic calibration fits a non-parametric isotonic (monotonically non-decreasing) step function mapping raw model outputs to true empirical frequencies, dramatically minimizing the Brier score (down to 0.015) while preserving ranking order.

### Q3: Why did you tune the decision threshold away from the default 0.50, and what was your objective function?
**Answer:**  
In defensive cybersecurity, the cost matrix is heavily asymmetric:
- **False Negative (Missed Phishing):** Catastrophic. A user enters credentials, leading to credential theft, account compromise, and corporate network breach.
- **False Positive (Benign Flagged):** Minor inconvenience. A user sees a warning dialog or performs secondary verification.  
Therefore, default $T = 0.50$ is inappropriate. We defined an optimization objective: **Maximize Phishing Recall subject to Precision $\ge 0.90$** ($P_{\text{floor}} = 0.90$). Searching the precision-recall frontier on calibrated validation probabilities identified $T^* = 0.05$, which achieved a **99.67% phishing recall** while maintaining a precision of **95.91%**, significantly suppressing dangerous false negatives.

### Q4: How do you measure and report model overfitting in this architecture?
**Answer:**  
We generate an Overfitting Diagnostic Report (`reports/overfitting_report.md`) evaluating F1-Score, ROC-AUC, and Accuracy across Train, Validation, and Held-Out Test partitions. We quantify the generalization gap as:
$$\Delta_{\text{overfit}} = \text{F1}_{\text{train}} - \text{F1}_{\text{test}}$$
For our champion Random Forest model:
- Train F1: $0.9996$
- Validation F1: $0.9782$
- Test F1: $0.9770$
- Generalization Gap: $\Delta = 0.0226$ ($<2.5\%$).  
Because $\Delta < 5\%$, the model is classified as **Well-Generalizing with minimal overfitting**, proving that regularization hyperparameters (`max_depth=15`, `min_samples_split=4`, `max_features='sqrt'`) successfully prevent memorization.

### Q5: How did you select Random Forest as the champion over Logistic Regression and Decision Trees?
**Answer:**  
We evaluated three architectures across 5-fold cross-validation and held-out test data:
1. **Logistic Regression Pipeline:** Linear boundary, fast inference, but struggled with non-linear feature interactions (such as the conjunction of high entropy with low path length), achieving 94.2% recall.
2. **Decision Tree:** Captured interactions well, but had high variance and lower ROC-AUC (0.9802).
3. **Random Forest:** Ensemble bagging smoothed out variance, achieved the highest test ROC-AUC (**0.9950**), and produced the highest composite evaluation score ($0.40 \cdot \text{Recall} + 0.40 \cdot \text{F1} + 0.20 \cdot \text{AUC} = 0.982$).

### Q6: How do you provide explainability for individual model predictions?
**Answer:**  
We implemented two complementary layers of explainability (`src/models/predict.py`):
1. **Model-Agnostic Top-5 Feature Contributions:** We compute the localized contribution for each feature by multiplying the precomputed global Random Forest feature importances by the standardized z-score deviation of the sample feature from the baseline distribution:
   $$\text{Contribution}_i = \text{Importance}_i \times \frac{x_i - \mu_i}{\sigma_i}$$
   The top 5 positive (phishing) and negative (benign) contributors are returned with human-readable explanations.
2. **Deterministic Rule Attribution:** Specific triggered indicators (e.g. `IP_ADDRESS_HOST`, `BRAND_IMPERSONATION`) explain exactly why risk points were assigned.

### Q7: Why did you balance the dataset using undersampling instead of synthetic oversampling (SMOTE)?
**Answer:**  
SMOTE (Synthetic Minority Over-sampling Technique) creates synthetic data points by performing linear interpolation between feature vectors of neighboring samples in Euclidean space ($\mathbf{x}_{\text{new}} = \mathbf{x}_i + \lambda (\mathbf{x}_{zi} - \mathbf{x}_i)$).  
In web security, features represent discrete syntactical invariants (e.g., number of dots, presence of `@`, boolean flags, or registered TLD length). Linear interpolation creates mathematically impossible synthetic vectors (e.g., fractional dot counts or conflicting protocol flags) that have no real-world URL representation. Undersampling preserves authentic, verified URLs from PhishTank, OpenPhish, and Tranco without introducing synthetic artifacts.

### Q8: What is Shannon Entropy in the context of URLs, and why is it a powerful feature?
**Answer:**  
Shannon Entropy measures the information density and randomness of character sequences:
$$H(X) = -\sum_{i=1}^n P(x_i) \log_2 P(x_i)$$
Legitimate brand URLs typically consist of dictionary words or readable organizational names with lower entropy (around 2.5 to 3.8). Adversaries, by contrast, frequently deploy algorithmically generated domains (DGAs), random hash tokens, and hex-encoded obfuscation strings (`a1f89c02d.xyz`), which yield significantly higher entropy ($H(X) > 4.5$).

### Q9: Why is offline-first engineering mandatory for this security countermeasure?
**Answer:**  
If a defensive scanner requires live external network requests (WHOIS queries, DNS lookups, live HTTP page downloads):
1. **Adversary Alerting:** Querying DNS or fetching the phishing server alerts the adversary that their lure is being scrutinized, triggering immediate takedown or IP-based evasion (cloaking).
2. **Exploitation Risk:** Rendering remote HTML can execute malicious JavaScript, zero-day browser exploits, or drive-by downloads.
3. **Availability & Latency:** WHOIS queries introduce 500ms–2000ms latency, and public DNS limits cause rate-limiting failures.  
Our core lexical engine, C99 module, and rule engine operate **100% offline with zero external network calls**, ensuring sub-5ms scanning speed.

### Q10: How does your risk scoring formula integrate the ML model with heuristic indicators?
**Answer:**  
Our risk engine synthesizes ML and heuristics through an adaptive formula:
$$\text{Risk Score} = \min\Big(100, \max\big(\text{Override}, \; w_m \cdot (P_{\text{calibrated}} \times 100) + w_h \cdot \min(100, \sum \text{Weights})\big)\Big)$$
- If the URL matches a verified threat intelligence feed, $\text{Override} = 95.0$ guarantees an immediate high-risk verdict.
- Otherwise, $w_m = 0.65$ weights the calibrated machine learning probability and $w_h = 0.35$ weights structural heuristic indicators (such as brand spoofing or multi-radix IP hosting), ensuring resilient defense even against ML evasion attempts.

---

## Part 2: Cybersecurity, Ethical Hacking & Threat Analysis (Questions 11 – 20)

### Q11: Explain the difference between standard phishing, spearphishing, and smishing in relation to your system.
**Answer:**  
- **Mass Phishing:** Broad, untargeted spam campaigns using generic lures (e.g., fake lotteries or generic tax refunds).
- **Spearphishing (`T1566.002`):** Highly targeted attacks directed at specific individuals or organizations, impersonating known colleagues, suppliers, or corporate SSO portals. Handled by our brand impersonation and subdomain analysis.
- **Smishing (SMS Phishing):** Phishing attacks delivered over SMS or mobile instant messaging (WhatsApp/Telegram). They leverage short messages with extreme urgency and shortened URLs. Our Phase 4 **SMS/WhatsApp Scanner** specifically parses smishing text, extracts links, and scores psychological urgency cues.

### Q12: How does the Red Team Adversarial Mutation Lab evaluate detector robustness?
**Answer:**  
Rather than testing the detector only on static historical datasets, our Adversarial Lab acts as an automated Red Team. It mutates known legitimate brand targets across 10 distinct obfuscation vectors (typosquatting, homoglyphs, subdomain stuffing, `@` authentication spoof, padding, hyphen insertion, path keyword stuffing, shorteners, percent-encoding, and multi-radix IPs). By running all 290 variants through the detector, we quantify the **evasion rate per technique** ($\frac{\text{Missed}}{\text{Total Tested}}$), exposing specific blindspots for targeted engineering hardening.

### Q13: What was the DWORD IP evasion vulnerability, and how does it work under RFC standards?
**Answer:**  
Under IPv4 standards (RFC 790/3986), an IP address is a 32-bit unsigned integer. While conventionally written in dotted-decimal format (`192.168.1.100`), browsers and operating system sockets natively resolve single 32-bit integers:
$$\text{DWORD} = (192 \times 2^{24}) + (168 \times 2^{16}) + (1 \times 2^8) + 100 = 3232235876$$
An attacker navigates to `http://3232235876/paypal/login`. Most naive phishing detectors search for three dots (`.`) or alphabetic hostnames; finding neither, they fail to recognize the host as an IP address. We hardened both Python and C engines to decode 32-bit integers, hex (`0xc0a80164`), and octal notation, reducing IP evasion from 25.0% to 0.0%.

### Q14: How does the '@' symbol trick work in phishing URLs?
**Answer:**  
According to RFC 3986 Uniform Resource Identifier specification, the syntax of an authority component is:
`http://[userinfo@]host[:port]/path`  
In an attack URL like `http://www.paypal.com@evil-phishing.com/login`, modern browsers treat everything prior to `@` as `userinfo` (username credentials) and route the TCP connection entirely to `evil-phishing.com`. Users glance at the URL, see `paypal.com`, and mistakenly assume it is authentic. Our lexical engine extracts `userinfo` tokens, flags the `@` delimiter, and triggers indicator `AT_SYMBOL_OBFUSCATION` (MITRE `T1204.001`).

### Q15: What is an IDN Homograph attack, and how do punycode strings (`xn--`) prevent or expose them?
**Answer:**  
Adversaries register Internationalized Domain Names (IDNs) containing Cyrillic or Greek characters that look visually identical to Latin letters (e.g., Cyrillic 'а' `U+0430` looks identical to Latin 'a' `U+0061`). To prevent spoofing, DNS standards represent non-ASCII domains in ASCII-compatible encoding prefixed with `xn--` (e.g., `xn--pypal-4ve.com`). Our lexical engine inspects hostnames for the `xn--` prefix and decodes Unicode homoglyphs, mapping them to MITRE technique `T1583.001` (Acquire Infrastructure: Domains).

### Q16: How did you map your detector's indicators to MITRE ATT&CK?
**Answer:**  
We established a deterministic mapping engine (`src/risk/threat_mapping.py`) correlating every indicator with the MITRE ATT&CK v14 enterprise matrix:
- `BRAND_IMPERSONATION`: Maps to **T1566.002** (Phishing: Spearphishing Link) and **T1583.001** (Acquire Domains).
- `IP_ADDRESS_HOST`: Maps to **T1027.010** (Obfuscated Files or Information) and **T1566.002**.
- `AT_SYMBOL_OBFUSCATION`: Maps to **T1204.001** (User Execution: Malicious Link).
- `CREDENTIAL_HARVESTING_KEYWORDS`: Maps to **T1056.001** (Input Capture: Form Grabbing).  
This classification appears directly in API payloads and on the analyst dashboard.

### Q17: What psychological social engineering principles does the system detect in SMS/WhatsApp communications?
**Answer:**  
Social engineering attacks bypass technical scrutiny by triggering cognitive biases:
1. **Urgency & Scarcity:** "Account suspended within 24 hours," "Immediate action required" (triggers hasty action before rational verification).
2. **Fear & Intimidation:** "Legal action," "Unauthorized transaction," "Arrest penalty" (triggers panic and compliance).
3. **Authority & Trust:** Impersonating institutions (IRS, Chase, PayPal, Postal Services).  
Our NLP message scanner uses compiled regular expression dictionaries to isolate these linguistic triggers, computing an independent urgency threat score.

### Q18: What is domain poisoning, and how does your training pipeline defend against it?
**Answer:**  
Data poisoning occurs when an adversary submits mislabeled data (e.g., submitting thousands of phishing URLs labeled as "legitimate" via public feedback APIs) to shift the model's decision boundary and create deliberate blindspots.  
Our architecture enforces strict trust boundaries: user feedback submitted via `/api/feedback` is stored in an isolated SQLite table (`scan_history`). It is never ingested into retraining pipelines automatically. Retraining requires manual SOC analyst validation and verification against authoritative feeds.

### Q19: What OWASP API security issues did you identify in your FastAPI backend, and how were they fixed?
**Answer:**  
During our security audit (documented in `SECURITY_REVIEW.md`):
1. **Rate Limiting Memory Exhaustion:** In-memory client tracking had unbounded dictionary growth. Fixed by implementing bounded IP eviction windows.
2. **Wildcard CORS:** Allowed origins were previously open (`*`) with credentials enabled. Fixed by restricting CORS to explicit trusted origins (`localhost:5173`, `127.0.0.1:5173`).
3. **Denial of Service via Large Uploads:** Fixed by adding a 5MB upload limit and 100-URL batch cap.
4. **Command Injection in C Engine Subprocess:** Ensured `shell=False` with structured argument lists, preventing shell metacharacter execution.

### Q20: What are the strict ethical boundaries of this project?
**Answer:**  
As codified in `ETHICS.md`:
1. **Purely Defensive:** The system never hosts, renders, or delivers phishing kits or deceptive content.
2. **Zero Outbound Scanning:** No live network requests, port scans, or DNS probes are sent to external domains.
3. **String-Level Testing:** All red-team adversarial evaluation variants are generated synthetically in-memory.
4. **Compliance:** Adheres to the Computer Fraud and Abuse Act (CFAA) and responsible vulnerability research standards.

---

## Part 3: Native Systems Engineering & C Module (Questions 21 – 25)

### Q21: Why implement a C module (`c_engine/`) alongside Python, and what specific tasks does it handle?
**Answer:**  
In high-throughput enterprise gateways (such as email servers or DNS firewalls processing tens of thousands of requests per second), Python's interpreted runtime and Global Interpreter Lock (GIL) introduce CPU overhead.  
We built `c_engine` in ANSI C99 to provide:
1. Sub-millisecond RFC 3986 URL parsing (scheme, host, port, path, query, fragment).
2. Native extraction of all 22 lexical features (entropy, character ratios, token counts).
3. Deterministic rule scoring and thresholding.  
It executes in under 0.5 milliseconds per URL with zero external runtime dependencies.

### Q22: How is bounds safety guaranteed in your C engine to prevent buffer overflows?
**Answer:**  
All string operations avoid unsafe legacy C functions (such as `strcpy`, `strcat`, `sprintf`, `gets`). We enforce:
1. **Explicit Buffer Bounds:** Functions accept maximum buffer lengths (`size_t max_len`).
2. **Safe Copying:** Using `strncpy` with explicit null termination:
   ```c
   strncpy(dest, src, max_len - 1);
   dest[max_len - 1] = '\0';
   ```
3. **Index Boundary Checks:** Loops over URL strings verify `i < len && i < MAX_URL_LEN` before memory access.  
Our test suite includes a dedicated memory safety test (`test_c_engine_bounds_safety`) feeding 10,000-character malicious inputs, verifying zero segmentation faults or crashes.

### Q23: How does the Python wrapper communicate with the C module, and what fallback mechanism exists?
**Answer:**  
The wrapper (`src/features/c_engine_wrapper.py`) invokes the compiled executable (`c_engine/c_engine.exe`) using Python's `subprocess.run(..., shell=False, capture_output=True, timeout=2.0)`. URL inputs and extracted features are exchanged via clean JSON payloads across standard streams.  
**Graceful Fallback:** If the C binary is missing, uncompiled on a target platform, or times out, the wrapper automatically logs an alert and falls back seamlessly to the pure-Python implementation (`src/features/lexical.py`), guaranteeing 100% operational uptime.

### Q24: How did you verify feature parity between the C engine and Python implementations?
**Answer:**  
We created a comprehensive parity test suite (`tests/test_c_engine.py`). For 10 diverse benchmark URLs (including standard domains, punycode look-alikes, multi-radix IPs, padded strings, and credentials with `@`), the test extracts all 22 lexical features simultaneously using both the C binary and Python. It asserts mathematical equivalence across all integer and floating-point values (using `pytest.approx(..., abs=1e-3)` for Shannon entropy). All 11 parity test cases pass with zero discrepancies.

### Q25: Why did you avoid external C libraries (like libcurl or PCRE) in `c_engine`?
**Answer:**  
1. **Minimal Attack Surface:** External parsing libraries frequently suffer from memory corruption CVEs (buffer overflows, heap corruption). Writing pure C99 with standard library functions (`<stdio.h>`, `<string.h>`, `<ctype.h>`, `<math.h>`) minimizes dependency vulnerabilities.
2. **Zero Deployment Footprint:** The resulting executable is completely standalone (~40KB), compiling cleanly under GCC, Clang, or MSVC without requiring external `.dll` or `.so` runtimes.
3. **Auditability:** Evaluators and security auditors can inspect the entirety of the C codebase in minutes.

---

## Part 5: Phase 1–5 Hardening, Explainability & Production Engineering

### Q26: How do you enforce `OFFLINE_MODE=True` and prevent accidental SSRF when redirect or HTML inspection is requested?
**Answer:**  
1. **`OFFLINE_MODE=True` Guardrails:** Inside `extract_features_single` (`src/features/build_features.py`) and `extract_html_features` (`src/features/html_features.py`), if `include_html=True` is passed while `OFFLINE_MODE=True`, the network fetch is bypassed and the response includes `html_skipped_offline: true` so the UI displays an explicit notice rather than silently failing.
2. **SSRF-Safe Redirect Tracing (`src/risk/redirect_analyzer.py`):** Opt-in only (`REDIRECT_ANALYSIS_ENABLED=False` by default). Before each redirect hop (maximum 5 hops, 3.0s timeout, 64KB response cap), every hostname is resolved via `socket.getaddrinfo` and verified against `ipaddress` checks to block loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges, link-local (`169.254.0.0/16` metadata IPs), multicast, and non-`http`/`https` schemes (`file://`, `gopher://`). Any blocked target triggers the `SSRF_BLOCKED_TARGET` indicator.

---

### Q27: How did you remediate Stored/Reflected HTML XSS in the Security Analyst Report exporter?
**Answer:**  
Previously, URL strings containing payloads like `<script>alert(1)</script>` were interpolated directly into HTML report templates. In `src/reports/analyst_report.py`, every dynamic field (URL, verdict, indicator descriptions, MITRE techniques, feature names, and timestamps) is wrapped with `html.escape(..., quote=True)` and badge colors are validated against a strict allowlist. Additionally, `POST /api/reports/export-direct` uses the strict `DirectReportRequest` Pydantic schema in `backend/schemas.py` instead of an untyped dictionary. Verified by an automated XSS unit test in `tests/test_phase1_p0.py`.

---

### Q28: How does optional `API_KEY` authentication work without breaking local development?
**Answer:**  
`backend/security.py` implements the `verify_api_key` FastAPI dependency. It reads `os.environ.get("API_KEY", "")` dynamically at request time:
- When `API_KEY` is unset/empty, local development and automated testing stay seamlessly open without forcing token setup.
- When `API_KEY` is configured, protected operational routes (`/api/history`, `/api/feedback`, `/api/reports/export/{scan_id}`, `/api/reports/export-direct`) require an exact `X-API-Key` HTTP header verified with constant-time comparison (`hmac.compare_digest`) to prevent timing side-channel attacks, returning `401 Unauthorized` otherwise.

---

### Q29: Why did you add HistGradientBoosting and MLP Neural Network alongside Random Forest, and how is XGBoost handled?
**Answer:**  
To evaluate diverse model families—linear (`Logistic Regression`), single-tree (`Decision Tree`), bagging ensemble (`Random Forest`), gradient-boosted trees (`XGBoost` with automatic fallback to scikit-learn `HistGradientBoosting`), and deep tabular neural networks (`MLP Neural Network`)—using identical leakage-free domain-grouped splits, 3-fold isotonic probability calibration, and `GridSearchCV`.  
If the optional `xgboost` package is unavailable in an offline environment, `src/models/train.py` deterministically falls back to scikit-learn's histogram gradient booster (`HistGradientBoosting`). All five architectures are benchmarked across Accuracy, Precision, Recall, F1, ROC-AUC, PR-AUC, Training Time, Single-URL p50/p95 Latency, and Zero-Day F1 (`select_best.py`).

---

### Q30: How does your XAI engine support SHAP `TreeExplainer` with a graceful fallback?
**Answer:**  
In `src/models/predict.py`, `_compute_top_features` checks whether the `shap` library is installed and unwraps calibrated tree ensembles (`_unwrap_fitted_tree_estimator`). When `shap` is present, it computes exact TreeSHAP additive feature attributions (`shap.TreeExplainer`) over the 30-dimensional vector. In minimal offline environments without `shap`, it automatically falls back to localized feature contribution scoring ($\text{Importance}_i \times \frac{x_i - \mu_i}{\sigma_i}$), keeping the identical Top-5 response schema (`feature`, `value`, `importance`, `contribution`, `direction`, `method`).

---

### Q31: What is the purpose of your Cross-Dataset / Zero-Day Evaluation and Latency Benchmark?
**Answer:**  
Even leakage-free test splits share the original collection period and TLDs. `src/models/zero_day_eval.py` evaluates all 5 trained models on **50 unseen URLs across 50 unseen registered domains** (`0` overlap with `train.csv`) spanning emerging high-abuse TLDs (`.online`, `.site`, `.shop`, `.club`, `.pro`), DWORD IPs, and punycode traps, plus alternate open-source documentation domains. It also measures 50 timed single-URL inference calls per model to report **p50**, **p95**, and **mean** latency in `reports/zero_day_report.md` and `/api/metrics`. Random Forest achieved **0.9796 Zero-Day F1** (`0.9984` ROC-AUC) vs `0.9130` for HistGradientBoosting, winning the tie-breaker despite equal held-out test scores.

---

### Q32: How does your Homoglyph & Confusable Brand Detector catch visual spoofing like `paypa1` or `rnicrosoft`?
**Answer:**  
`src/risk/homoglyph.py` normalizes registered hosts before comparison against `TARGETED_BRANDS`:
1. Converts internationalized `xn--` punycode domains via IDNA decoding (`encodings.idna`).
2. Replaces common visual homoglyphs and multi-character confusables (Cyrillic/Greek lookalikes, `rn` -> `m`, `vv` -> `w`, `0` -> `o`, `1` -> `l`, `3` -> `e`, `5` -> `s`, `$` -> `s`).
3. Computes **Levenshtein edit distance** and **Jaro-Winkler similarity** against known brands (`paypal`, `microsoft`, `apple`, `chase`, `binance`, etc.). When similarity exceeds threshold without an exact legitimate domain match, it fires the `HOMOGRAPH_CONFUSABLE_BRAND` indicator mapped to MITRE ATT&CK `T1036.005` / `T1566.002`.

---

### Q33: How does the QR Code Scanner defend against "Quishing" safely?
**Answer:**  
Phishing attackers embed malicious URLs in QR codes inside emails and PDFs to bypass text-based URL scanners. `POST /api/qr-scan` (`src/risk/qr_scanner.py`) accepts image uploads up to **2MB** (`.png`, `.jpg`, `.jpeg`, `.webp`, `.bmp`, `.gif` validated by extension, MIME header, and PIL decoding), decodes QR matrices locally using OpenCV `cv2.QRCodeDetector()` (with optional `pyzbar` fallback), and routes any decoded `http`/`https` link directly into the offline ML + indicator pipeline—never opening or fetching external assets.

---

### Q34: How do you prevent feedback poisoning and silent covariate shift in continuous learning?
**Answer:**  
1. **Leakage-Free Safe Retraining (`src/models/retrain_from_feedback.py`):** User corrections stored in `feedback_label` are deduplicated and grouped by registered root domain, explicitly excluding any domain present in held-out `val.csv` or `test.csv`. Candidate models train into `models/candidates/` and **never overwrite** the production champion `models/best_model.joblib` unless a strict held-out test evaluation confirms superior F1/Recall.
2. **Covariate Feature Drift Monitor (`backend/database.py`):** `compute_feature_drift()` compares recent scan feature means (last 100 scans) against baseline training statistics in `models/feature_stats.json` via standardized `z_shift = |mean_recent - mean_train| / std_train`. Drift status (`nominal`, `warning`, `critical`) and top drifting features are surfaced live in `/api/monitoring` and `MonitoringPage.jsx`.

---

### Q35: How is PhishShield packaged for reproducible deployment and CI verification?
**Answer:**  
The repository includes a multi-stage `Dockerfile` (Stage 1 builds the React 19 Vite bundle; Stage 2 compiles `c_engine` with GCC `-std=c99 -O2` and runs Uvicorn serving FastAPI plus static `frontend/dist`), a `docker-compose.yml` service definition with persistent volume mounts for SQLite/data, and a GitHub Actions workflow (`.github/workflows/ci.yml`) that enforces automated verification on push/PR: Python dependency setup, `check_leakage.py` zero-overlap validation, full `pytest tests/ -q`, and `npm run build`.


