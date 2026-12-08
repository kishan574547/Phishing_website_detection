# OWASP-Style Security Review (SECURITY_REVIEW.md)

**System:** FastAPI Backend & Inference Service  
**Review Standard:** OWASP Top 10 API Security Risks (2023) & Application Security Verification Standard (ASVS)  
**Evaluation Target:** Input Validation, Rate Limiting, SQL Injection, CORS, Error Handling, and Subprocess Isolation  
**Auditor Role:** Senior ML Engineer & Cybersecurity Penetration Tester  

---

## 1. Executive Security Assessment Summary
A comprehensive defensive security audit of the FastAPI backend, data ingestion endpoints, database persistence layer, and native C99 execution wrappers was conducted. All identified vulnerabilities were analyzed using the Common Weakness Scoring System (CWSS) / CVSS v3.1 framework and remediated in-place.

| Vulnerability ID | Vulnerability Category | OWASP API 2023 | Severity | Initial State | Remediated Status |
|---|---|---|---|---|---|
| **SEC-01** | Insecure CORS Origin Combination | API7:2023 Server-Side Request Forgery / CORS | **Medium** | `allow_origins=["*"]` with `allow_credentials=True` | **REMEDIATED** (Strict whitelist) |
| **SEC-02** | In-Memory Rate Limiting Memory Leak | API4:2023 Unrestricted Resource Consumption | **Medium** | Unbounded dictionary growth | **REMEDIATED** (Eviction threshold) |
| **SEC-03** | Unbounded CSV File Upload Consumption | API4:2023 Unrestricted Resource Consumption | **Medium** | No byte size check before memory read | **REMEDIATED** (Strict 5MB cap) |
| **SEC-04** | SQL Injection via Dynamic Query Construction | API3:2023 Broken Object Property Level Auth / Injection | **High** | Risk of string concatenation | **VERIFIED SAFE** (Parameterized `?`) |
| **SEC-05** | Command Injection via URL Argument to Subprocess | API8:2023 Security Misconfiguration / Injection | **Critical** | Subprocess invocation risks | **VERIFIED SAFE** (`shell=False`, array) |
| **SEC-06** | Excessive Information Disclosure in 500 Responses | API8:2023 Security Misconfiguration | **Low** | Potential stack trace leakage | **REMEDIATED** (Sanitized error details) |
| **SEC-07** | Hardcoded Secrets & Credentials in Repo | API8:2023 Security Misconfiguration | **High** | Secret scanning | **VERIFIED SAFE** (Zero plaintext keys) |

---

## 2. Detailed Technical Findings & Remediations

### Finding SEC-01: Insecure CORS Wildcard Configuration
- **OWASP Reference:** API7:2023 / W3C Cross-Origin Resource Sharing
- **Severity Rating:** Medium (CVSS: 5.3 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`)
- **Vulnerability Description:** The application was configured with `allow_origins=["*"]` alongside `allow_credentials=True`. Modern web browsers reject wildcard credentials for security, but improper CORS policies allow unauthorized origin reflection, exposing API endpoints to Cross-Site Request Forgery (CSRF) or unauthorized data reading.
- **Remediation Implemented:** Replaced the wildcard with an explicit whitelist restricted to local authorized origins (`http://localhost:5173`, `http://127.0.0.1:5173`, `http://localhost:3000`, `http://127.0.0.1:8000`).

### Finding SEC-02: Unbounded Memory Leak in Rate-Limiter Middleware
- **OWASP Reference:** API4:2023 Unrestricted Resource Consumption
- **Severity Rating:** Medium (CVSS: 5.3 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`)
- **Vulnerability Description:** The sliding-window rate limiter appended client IP timestamps to an in-memory dictionary `RATE_LIMIT_STORE` without pruning expired keys. Over prolonged production deployment or IP spoofing, the dictionary would grow indefinitely, leading to memory exhaustion (Denial of Service).
- **Remediation Implemented:** Added an automated size-capped eviction algorithm that purges stale IPs whose timestamps have exceeded the 60-second sliding window whenever the store exceeds 5,000 active entries.

### Finding SEC-03: Unbounded CSV File Upload Memory Consumption
- **OWASP Reference:** API4:2023 Unrestricted Resource Consumption
- **Severity Rating:** Medium (CVSS: 6.5 `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`)
- **Vulnerability Description:** The `/api/analyze/upload-csv` route called `await file.read()` on untrusted uploads without pre-checking file byte size. Uploading a multi-gigabyte crafted payload could exhaust backend heap memory.
- **Remediation Implemented:** Enforced a strict 5MB upload ceiling (`MAX_CSV_BYTES = 5 * 1024 * 1024`). Files exceeding this limit are immediately rejected with HTTP status 413 (Payload Too Large).

### Finding SEC-04: SQL Injection Verification in SQLite Persistence Layer
- **OWASP Reference:** CWE-89 SQL Injection
- **Severity Rating:** High (CVSS: 8.8 if vulnerable) -> **Verified Defended**
- **Audit Findings:** Audited `backend/database.py` across `insert_scan_record()`, `record_feedback()`, and `fetch_history()`. All database interactions strictly utilize parameterized SQL statements with `?` placeholders (e.g. `cursor.execute("SELECT * FROM scan_history WHERE url LIKE ?", (f"%{search}%", limit))`). No f-strings, concatenation, or raw queries are utilized.

### Finding SEC-05: Subprocess Command Injection Defense
- **OWASP Reference:** CWE-78 OS Command Injection
- **Severity Rating:** Critical (CVSS: 9.8 if vulnerable) -> **Verified Defended**
- **Audit Findings:** The Python-to-C wrapper `src/features/c_engine_wrapper.py` executes the compiled binary `c_engine.exe`. Command injection was prevented by:
  1. Invoking `subprocess.run()` strictly with `shell=False`.
  2. Passing parameters as an array `[str(C_ENGINE_BIN), "--url", url]` rather than a single interpolated shell string.
  3. Pydantic input sanitization validator rejecting control characters (`\r`, `\n`, `\0`, `;`).

### Finding SEC-06: Sanitized Error Responses and Masked Internal Traces
- **OWASP Reference:** CWE-209 Generation of Error Message Containing Sensitive Information
- **Severity Rating:** Low (CVSS: 3.1)
- **Remediation Implemented:** Exception handling blocks wrap all public endpoints, logging full tracebacks to the server log while returning generic, safe error descriptions to clients (`detail: "Internal analysis error processing URL"`).

### Finding SEC-07: Secrets Handling and Environmental Isolation
- **OWASP Reference:** CWE-798 Use of Hard-coded Credentials
- **Audit Findings:** Verified that no production API secrets, database passwords, or private signing keys reside in plaintext within the repository. The application operates in self-contained offline mode.

---

## 3. Residual Risk & Production Recommendations
1. **Optional API Key Authentication (`API_KEY` env var):** Implemented `verify_api_key` in `backend/security.py`. When `API_KEY` is unset (local dev), routes remain open; when set, `/api/feedback`, `/api/history`, and `/api/reports/*` require a matching `X-API-Key` header verified via constant-time comparison (`hmac.compare_digest`). For multi-tenant production deployment, migrate to OAuth2/JWT scopes.
2. **HTML Output Escaping & Report Schema:** `src/reports/analyst_report.py` escapes all interpolated fields with `html.escape(..., quote=True)`, and `POST /api/reports/export-direct` enforces the strict `DirectReportRequest` Pydantic schema.
3. **Reverse Proxy & Database Scaling:** Deploy behind an enterprise reverse proxy (Nginx/Cloudflare) with TLS, and migrate SQLite to managed PostgreSQL for high-volume workloads.

