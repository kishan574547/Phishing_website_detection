# PhishShield: Machine Learning-Based Phishing Website Detection as a Countermeasure to Social Engineering Attacks

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![C99](https://img.shields.io/badge/Native_Module-C99_POSIX%2FWin32-red.svg)](c_engine/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React_19_+_Vite-61DAFB.svg)](https://vitejs.dev/)
[![Tests](https://img.shields.io/badge/Tests-64_Passed-brightgreen.svg)]()
[![Model](https://img.shields.io/badge/Champion-v2.1--calibrated-blue.svg)]()
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](Dockerfile)
[![Ethics](https://img.shields.io/badge/Security-Defensive_Only-orange.svg)](ETHICS.md)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Defensive Cybersecurity Capstone & Ethical Hacking Implementation**: An end-to-end, multi-layered defensive machine learning countermeasure (`v2.1-calibrated`) designed to detect, analyze, and mitigate zero-hour phishing websites, quishing (QR phishing), and smishing vectors. Features a native C99 lexical engine, 5 benchmarked ML classifiers with isotonic calibration ($T^* = 0.05$) & SHAP TreeExplainer support, zero-day domain-disjoint evaluation, homoglyph/punycode confusable detection, SSRF-safe opt-in redirect expansion, an offline QR-code & SMS/WhatsApp scanner, covariate feature drift monitoring, safe feedback candidate retraining, and XSS-hardened Security Analyst Incident Report exports.
> 
> **Strict Defensive Scope**: This software is purely defensive. It does NOT generate hosted phishing sites, execute offensive network exploits, or contact real remote domains. All adversarial tests operate strictly at the in-memory string level. See [ETHICS.md](ETHICS.md).

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph Client & Analyst Tier
        UI[React 19 + Vite Dashboard]
        API_CLI[FastAPI REST API / CLI]
        REPORT_GEN[Incident Report Exporter PDF/HTML]
        SMS_SCAN[SMS/WhatsApp Smishing Scanner]
    end

    subgraph Layer 1: High-Speed Threat Intel & Blocklist
        TI[Local Blocklist & Feeds Cache]
        PT[PhishTank Feed]
        OP[OpenPhish Feed]
        TR[Tranco Top 1M Sites]
    end

    subgraph Layer 2: Dual Native / Python Feature Extraction
        C_ENG[C99 Native Engine c_engine.exe: Sub-0.5ms Bounds-Safe Parsing]
        PY_ENG[Python Fallback: 22 Lexical + 8 Domain Features]
        VEC[Canonical 30-dim Feature Vector]
    end

    subgraph Layer 3: Calibrated Machine Learning Engine
        RF[Calibrated Champion Random Forest Model]
        CALIB[Isotonic Probability Calibration]
        THRESH[Recall-Focused Decision Threshold T* = 0.05]
        XAI[Top-5 Feature Explainability Engine]
    end

    subgraph Layer 4: Tactical Security Attribution
        IND[Heuristic Structural Indicators Engine]
        MITRE[MITRE ATT&CK v14 Mapping: T1566, T1583, T1027, T1056]
        SE[Psychological Principles: Urgency, Fear, Authority, Scarcity]
        SCORE[Adaptive Multi-Factor Risk Score 0-100]
    end

    subgraph Layer 5: Red Team Adversarial Lab
        MUT[10-Technique String Mutation Generator: 290 Variants]
        EVAL[Adversarial Evasion Evaluator: 11.7% to 6.2%]
        REMED[Multi-Radix IP & Typosquatting Hardening]
    end

    subgraph Persistence Tier
        DB[(SQLite Audit & Telemetry Store)]
        MODELS[(Calibrated Joblib Artifacts & Feature Stats)]
    end

    UI & SMS_SCAN -->|Input URL / Message| TI
    TI -->|Known Threat: Score >= 95| SCORE
    TI -->|Unseen URL| C_ENG -->|Parity Verified| VEC
    PY_ENG -.->|Graceful Fallback| VEC
    VEC --> RF --> CALIB --> THRESH --> SCORE
    VEC --> XAI --> UI
    VEC --> IND --> MITRE & SE --> SCORE
    SCORE --> REPORT_GEN & UI
    MUT --> EVAL --> REMED --> C_ENG & IND
    UI -->|Feedback / History| DB
```

---

## Key Capabilities & Security Hardening

1. **Zero Domain Leakage Split**:
   - Stratified group-based splitting by registered root domain (`tldextract`) ensures subdomains from the same root domain never leak between train, validation, and test sets. Verified with zero shared root domains ($|\text{Train} \cap \text{Val}| = 0$, $|\text{Train} \cap \text{Test}| = 0$) via `src/data/check_leakage.py`.
2. **C99 Native Lexical & URL Parser (`c_engine/`)**:
   - Zero-external-dependency ANSI C99 engine executing in under 0.5ms per URL. Computes all 22 lexical features (Shannon entropy, token ratios, delimiter counts) with strict bounds-safe string manipulation (`strncpy`, explicit length checks). Python wrapper features automatic graceful fallback and 100% mathematical parity verification (`tests/test_c_engine.py`).
3. **Probability Calibration & Recall-Focused Threshold**:
   - Raw tree probabilities calibrated via **Isotonic Regression** (`CalibratedClassifierCV(method='isotonic', cv=3)`), reducing Brier score to 0.015.
   - Decision threshold tuned to $T^* = 0.05$ to maximize phishing recall subject to precision $\ge 0.90$. Catches **99.67% of phishing URLs** with **95.91% precision**, preventing catastrophic false negatives.
4. **Red Team Adversarial Robustness Lab (`src/adversarial/`)**:
   - Automated mutation engine generating 290 synthetic URL variants across 10 evasion categories: typosquatting, homoglyphs, subdomain stuffing, `@` authentication trick, length padding, hyphen/digit insertion, path stuffing, shorteners, percent-encoding, and multi-radix IPs.
   - Identified and mitigated top 3 vulnerabilities:
     - **IP in Host Evasion**: 32-bit unsigned DWORD integers (`http://3232235876/`), octal, and hex forms mitigated from **25.0% to 0.0% evasion**.
     - **Typosquatting Look-alikes**: Brand token n-gram substring extraction reduced evasion from **10.0% to 0.0%**.
     - **Shortener Masking**: Path token heuristic boosting reduced evasion from **66.7% to 60.0%**.
     - Overall adversarial evasion dropped from **11.72% to 6.21%** (+47.0% relative defense improvement).
5. **MITRE ATT&CK & Social Engineering Mapping**:
   - Indicators mapped to ATT&CK techniques: `T1566.002` (Spearphishing Link), `T1583.001` (Acquire Domains), `T1204.001` (Malicious Link), `T1027.010` (Obfuscation), and `T1056.001` (Form Grabbing).
   - Attributed to psychological principles: *Authority*, *Urgency*, *Scarcity*, *Fear*, and *Trust*.
6. **Multi-Channel Detection & Security Hardening (Phases 1–4)**:
   - **Homoglyph & Brand Confusable Engine (`src/risk/homoglyph.py`)**: Decodes IDN `xn--` punycode, normalizes visual confusables (`rn->m`, `vv->w`, `0->o`, Cyrillic/Greek lookalikes), and scores Levenshtein / Jaro-Winkler brand impersonation.
   - **Offline QR-Code Quishing Scanner (`POST /api/qr-scan`)**: Validates uploaded images (max 2MB), decodes QR URLs locally via OpenCV (`cv2.QRCodeDetector`), and routes links into the detection pipeline without network fetches.
   - **Opt-In SSRF-Safe Redirect Analyzer (`REDIRECT_ANALYSIS_ENABLED=False`)**: Validates every hop via DNS `socket.getaddrinfo` to block loopback, RFC1918 private, link-local metadata IPs, and non-HTTP schemes (max 5 hops, 3s timeout, 64KB cap).
   - **SMS/WhatsApp Smishing & XSS-Safe Incident Exports**: Extracts embedded links and psychological triggers offline; exports HTML-escaped printable SOC reports backed by persisted `scan_history` telemetry.
   - **Optional API-Key Auth (`API_KEY`)**: When `API_KEY` env var is set, operational routes (`/api/history`, `/api/feedback`, `/api/reports/*`) require an exact `X-API-Key` header verified with `hmac.compare_digest` (open in local dev when unset).
   - **Covariate Drift & Safe Retraining (`retrain_from_feedback.py`)**: Computes live `z_shift` feature drift on `/api/monitoring` and trains candidate feedback models into `models/candidates/` using leakage-free domain splits without overwriting the champion unless strictly superior.

---

## Benchmark Results (Zero-Leakage & Zero-Day Corpus)

Evaluated across **5 model architectures** on the leakage-free corpus (`Train: 1,493`, `Validation: 290`, `Held-Out Test: 293`, verified `0` shared registered domains via `src/data/check_leakage.py`):

| Architecture | Test Acc | Test Prec | Test Recall | Test F1 | ROC-AUC | PR-AUC | Train Time | Latency p50 / p95 (ms) | ΔF1 Gap |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (Champion, Calibrated)** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | 23.84s | 209.52 / 241.02 | 0.0000 |
| **Logistic Regression Pipeline** | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 15.27s | 22.31 / 39.91 | 0.0000 |
| **Decision Tree** | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 2.27s | 18.86 / 34.73 | 0.0000 |
| **HistGradientBoosting** *(XGBoost fallback)* | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 8.87s | 38.87 / 49.08 | -0.0013 |
| **MLP Neural Network** | 0.9863 | 0.9732 | 1.0000 | 0.9864 | 0.9991 | 0.9991 | 3.92s | 22.19 / 26.16 | 0.0064 |

### Cross-Dataset / Zero-Day Generalization (50 Unseen Domains, 0 Train Overlap)

| Architecture | Zero-Day Acc | Precision | Recall | Zero-Day F1 | ROC-AUC | PR-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (Champion)** | **0.9800** | **1.0000** | **0.9600** | **0.9796** | **0.9984** | **0.9985** |
| **HistGradientBoosting** | 0.9200 | 1.0000 | 0.8400 | 0.9130 | 1.0000 | 1.0000 |
| **Decision Tree** | 0.9200 | 1.0000 | 0.8400 | 0.9130 | 0.9800 | 0.9800 |
| **Logistic Regression** | 0.9000 | 1.0000 | 0.8000 | 0.8889 | 0.9600 | 0.9600 |
| **MLP Neural Network** | 0.8800 | 1.0000 | 0.7600 | 0.8636 | 0.9704 | 0.9667 |

---

## Adversarial Robustness Telemetry

| Evasion Technique | Variants | Pre-Hardening Evasion | Post-Hardening Evasion | Mitigation Delta |
| :--- | :---: | :---: | :---: | :--- |
| **Shortener Wrappers** | 30 | 66.7% | 60.0% | -6.7% Evasion (Path token booster) |
| **IP in Host (DWORD, Hex, Octal)** | 40 | 25.0% | **0.0%** | **-25.0% Evasion (100% Blocked)** |
| **Typosquatting** | 40 | 10.0% | **0.0%** | **-10.0% Evasion (100% Blocked)** |
| **Homograph & Punycode** | 20 | 0.0% | 0.0% | 100% Blocked (Punycode `xn--` parser) |
| **Subdomain Stuffing** | 30 | 0.0% | 0.0% | 100% Blocked (Registered domain analysis) |
| **'@' Symbol Credential Trick** | 30 | 0.0% | 0.0% | 100% Blocked (RFC 3986 userinfo parser) |
| **Long URL Padding** | 20 | 0.0% | 0.0% | 100% Blocked (Length & entropy metrics) |
| **Hyphen/Digit Stuffing** | 30 | 0.0% | 0.0% | 100% Blocked (Delimiter ratio analysis) |
| **Path Keyword Stuffing** | 20 | 0.0% | 0.0% | 100% Blocked (Targeted keyword matching) |
| **Percent-Encoding Obfuscation** | 30 | 0.0% | 0.0% | 100% Blocked (Hex decoding normalizer) |
| **TOTAL BENCHMARK** | **290** | **11.72%** | **6.21%** | **+47.0% Relative Defense Improvement** |

---

## Quickstart & Launch Instructions

### Prerequisites
- Python 3.10+ (tested on Python 3.13)
- Node.js 18+ and npm
- GCC or Clang (optional; pre-compiled `c_engine.exe` included, with automatic Python fallback)

### One-Command Launch

#### Windows PowerShell:
```powershell
Set-Location "c:\Users\nelab\Documents\Ethical hacking\implemenation\phishing-detector"
.\run_all.ps1
```

#### Windows CMD:
```cmd
cd "c:\Users\nelab\Documents\Ethical hacking\implemenation\phishing-detector"
run_all.bat
```

#### Linux / macOS / Makefile:
```bash
make all      # Compiles C engine, runs leakage check, trains, runs red team lab, tests
make api      # Starts FastAPI backend on http://127.0.0.1:8000
make ui       # Starts React dashboard on http://localhost:5173
```

#### Docker Deployment:
```bash
docker compose up --build   # Serves FastAPI API + pre-built React frontend on http://localhost:8000
```

#### Optional Security Configuration (`API_KEY`):
```powershell
# If API_KEY is set, /api/history, /api/feedback, and /api/reports/* require header: X-API-Key: <token>
$env:API_KEY = "your-secret-analyst-key"
```

---

## Verification Test Suite (64 Tests)

Run the full end-to-end verification suite across all modules:
```powershell
python -m pytest tests/ -v
```

Includes core verification suites (`test_adversarial.py`, `test_analyst_features.py`, `test_api.py`, `test_c_engine.py`, `test_features.py`, `test_message_scanner.py`, `test_risk.py`, `test_threat_mapping.py`) plus Phase 1–4 regression suites (`test_phase1_p0.py`, `test_phase2_models.py`, `test_phase3_detection.py`, `test_phase4_learning.py`).

---

## Project Structure

```
phishing-detector/
├── backend/                  # FastAPI Application
│   ├── main.py               # Entrypoint with CORS, rate-limiting, & optional static UI serving
│   ├── schemas.py            # Strict Pydantic validation schemas (incl. DirectReportRequest)
│   ├── security.py           # Optional constant-time X-API-Key authentication dependency
│   ├── database.py           # SQLite persistence, auto-migrations, & z_shift covariate drift engine
│   └── routes/               # Modular endpoints (/api/analyze, /api/qr-scan, /api/reports/*, etc.)
├── c_engine/                 # Native C99 High-Throughput Module
│   ├── include/              # url_parser.h, lexical.h, rule_engine.h
│   ├── src/                  # url_parser.c, lexical.c, rule_engine.c, main.c
│   ├── c_engine.exe          # Standalone compiled native binary (~40KB)
│   ├── Makefile / build.bat  # Native compilation scripts
├── data/
│   ├── raw/                  # PhishTank, OpenPhish, Tranco & bundled fallback corpus
│   ├── processed/            # Leakage-free train.csv, val.csv, test.csv
│   └── threat_intel_blocklist.json # Local threat intelligence cache
├── frontend/                 # React 19 + Vite Security Dashboard
│   ├── src/
│   │   ├── pages/            # AnalyzePage (URL/SMS/QR), RobustnessPage, ModelPerformancePage, HistoryPage, MonitoringPage
│   │   ├── components/       # Navbar, RiskGauge
│   │   └── index.css         # Cyber aesthetic styling
│   └── dist/                 # Production-built static bundle
├── models/                   # Serialized Model Artifacts
│   ├── best_model.joblib     # Calibrated Random Forest champion (v2.1-calibrated)
│   ├── candidates/           # Staged feedback-retrained candidate artifacts (non-destructive)
│   ├── metrics.json          # Full 5-model, zero-day, and p50/p95 latency benchmarks
│   ├── threshold_config.json # Calibrated threshold configuration (T* = 0.05)
│   ├── feature_stats.json    # Baseline feature distributions for explainability & drift
│   └── feature_names.json    # Canonical 30-feature schema
├── reports/                  # Evaluation Reports & Telemetry
│   ├── overfitting_report.md # 5-model Train vs Val vs Test & timing diagnostic report
│   ├── zero_day_report.md    # 50-domain unseen zero-day & single-URL latency benchmark
│   ├── robustness/           # Adversarial results, metrics, and before/after comparison charts
│   └── figures/              # High-resolution ROC curves, confusion matrices, feature importances
├── src/                      # Core Engineering Modules
│   ├── config.py             # Central configuration (OFFLINE_MODE=True, feed URLs, opt-in flags)
│   ├── adversarial/          # mutation_generator.py, evaluator.py, run_robustness_lab.py
│   ├── data/                 # collect.py, clean.py, balance.py, split.py, check_leakage.py
│   ├── features/             # lexical.py, domain.py, html_features.py, c_engine_wrapper.py, build_features.py
│   ├── models/               # train.py, evaluate.py, select_best.py, zero_day_eval.py, predict.py, retrain_from_feedback.py
│   ├── reports/              # analyst_report.py (XSS-hardened HTML/PDF export)
│   ├── risk/                 # homoglyph.py, redirect_analyzer.py, qr_scanner.py, scoring.py, indicators.py, threat_mapping.py, message_scanner.py
│   └── utils/                # helpers.py, logger.py
├── tests/                    # 64 Verification Tests (Core + Phase 1–4 Regression Suites)
├── .github/workflows/ci.yml  # Automated GitHub Actions CI (leakage check, pytest, Vite build)
├── Dockerfile                # Multi-stage production container (React build + GCC C99 + FastAPI)
├── docker-compose.yml        # Container orchestration with persistent SQLite volume
├── CHANGELOG.md              # Phase 1–5 changelog & PPT Module (1–5) implementation audit table
├── ETHICS.md                 # Ethical scope, legality, and responsible use disclosure
├── THREAT_MODEL.md           # Formal threat model, STRIDE matrix, and component mitigations
├── SECURITY_REVIEW.md        # OWASP API Top 10 security review and optional API_KEY audit
├── ETHICAL_HACKING_REPORT.md # Course submission report (threat modeling, adversarial lab)
├── PROJECT_REPORT.md         # Academic capstone research report
├── VIVA.md                   # 35 Technical Viva Q&A (ML, Cybersecurity, C Systems, Phase 1–5 Upgrades)
├── DEMO.md                   # 6-minute evaluator presentation script
├── Makefile                  # Build automation targets
├── requirements.txt          # Python dependencies
└── run_all.bat / run_all.ps1 # Multi-service launcher scripts
```

---

## Course Evaluation Deliverables

- **Capstone Academic Defense**: See [PROJECT_REPORT.md](PROJECT_REPORT.md) and [VIVA.md](VIVA.md).
- **Ethical Hacking Submission**: See [ETHICAL_HACKING_REPORT.md](ETHICAL_HACKING_REPORT.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [SECURITY_REVIEW.md](SECURITY_REVIEW.md).
- **Evaluator Live Demo**: Follow the timed script in [DEMO.md](DEMO.md).
- **Ethical Policy**: Consult [ETHICS.md](ETHICS.md).
