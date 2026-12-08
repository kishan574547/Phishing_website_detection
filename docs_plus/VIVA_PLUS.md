# PhishShield Plus — Capstone & Ethical Hacking Viva Q&A (15 Questions)

### Q1: How did you guarantee that PhishShield Plus could never break or corrupt the graded base project?
**Answer:**  
Every new backend service, schema, and test lives inside isolated directories (`plus/`, `frontend/src/plus/`, `browser-extension/`, `docs_plus/`). Existing `src/`, `models/`, `data/`, `tests/`, `c_engine/`, and core UI pages were untouched. The single integration point in `backend/main.py` sits inside a `try/except` block gated by `PLUS_ENABLED`, and backups (`.bak` files plus full directory snapshot) allow instant rollback.

### Q2: How do you disable all new PhishShield Plus features cleanly?
**Answer:**  
Set `PLUS_ENABLED=False` in the backend environment and optionally `VITE_PLUS_ENABLED=false` when building the frontend. When `PLUS_ENABLED=False`, `backend/main.py` skips registering `plus_router` and `ExtensionCORSMiddleware`, returning standard `404` on `/api/plus/*` while leaving the core application unchanged.

### Q3: How does the Explainable URL Visualizer work without altering `analyze_url`?
**Answer:**  
`plus/services/url_explainer.py` imports and calls `analyze_url` unchanged, then dissects the normalized URL into `scheme`, `subdomain`, `registered_domain`, `tld`, `path`, and `query` via `urllib.parse` and `tldextract`. Each segment receives a `safe`, `suspicious`, or `dangerous` classification, a plain-English 3-sentence summary, and a brand-vs-real-domain comparison leveraging `detect_homoglyph_impersonation`.

### Q4: Why create an Indian & Multilingual Smishing pack on top of the existing SMS scanner?
**Answer:**  
Enterprise English-only regex patterns miss high-volume regional social engineering lures common across India—specifically UPI/KYC expiry threats (Paytm, PhonePe, GPay), SBI/HDFC NetBanking PAN updates, same-night electricity disconnection threats, India Post/customs holds, ITR tax refund scams, task-job lotteries, and USSD `*401*` OTP call-forwarding hijacks in Hindi Devanagari, Tamil script, Hinglish, and Tanglish. Calling `scan_message()` first preserves existing URL extraction while adding multilingual spans.

### Q5: How does inline phrase highlighting in Smishing India avoid DOM XSS vulnerabilities?
**Answer:**  
`plus/services/smishing.py` computes exact non-overlapping character indices (`start`, `end`) for every matched phrase. The React component slices the plain string cleanly into React text spans and `<mark>` JSX elements without ever using `dangerouslySetInnerHTML`.

### Q6: How do you parse untrusted `.eml` emails safely offline?
**Answer:**  
`plus/services/email_analyzer.py` uses Python's standard library `email.parser.BytesParser(policy=policy.default)` with a strict 2MB upload limit (`MAX_EMAIL_UPLOAD_BYTES`) and zero network fetches. All HTML parts pass through a custom `_SafeHTMLInspector` subclass of `html.parser.HTMLParser` that drops `<script>`, `<style>`, `<iframe>`, `<object>`, and `<embed>` content completely while recording `<a href>` text-vs-destination mismatches.

### Q7: What prevents Stored/Reflected XSS inside Email Analyzer UI and Analyst Insights HTML exports?
**Answer:**  
First, the UI never renders email HTML—only a `sanitized_plain_text` preview (`html_rendered: False`). Second, all header fields and exported HTML table cells (`generate_insights_html`) wrap every dynamic value in `html.escape(..., quote=True)`. Third, CSV exports neutralize leading formula metacharacters (`=`, `+`, `-`, `@`) to prevent spreadsheet CSV formula injection.

### Q8: How do you prevent double-extension malware attachments from evading filename checks?
**Answer:**  
`_check_attachments` inspects `Path(filename.lower()).suffixes`. Even if an attachment claims `.pdf` first (e.g. `invoice_receipt.pdf.exe` or `SBI_KYC_Form.pdf.html`), checking `len(suffixes) >= 2` combined with our `RISKY_EXTENSIONS` allowlist flags both executable extensions and deceptive double extensions.

### Q9: What privacy and security safeguards govern the Manifest V3 Browser Extension?
**Answer:**  
1. It requests only `activeTab`, `tabs`, and `storage` permissions plus localhost host permissions—never `cookies` or `<all_urls>` network exfiltration.
2. `background.js` sends **strictly the active tab URL** to `http://127.0.0.1:8000/api/analyze` and caches scores locally for 10 minutes (`10 * 60 * 1000` ms) to limit redundant requests.
3. The warning banner in `content.js` renders inside a `closed` Shadow DOM using safe `textContent` nodes (no `innerHTML` injection).

### Q10: How did you support extension CORS without editing `ALLOWED_ORIGINS` in `backend/main.py`?
**Answer:**  
`plus/router.py` implements an isolated ASGI `ExtensionCORSMiddleware` that checks `chrome-extension://[a-p]{32}` and optional `PLUS_CORS_ORIGINS` environment origins. Non-extension web origins pass cleanly straight through to `backend/main.py`'s existing `CORSMiddleware` with zero behavioral impact.

### Q11: Why store Awareness Trainer quiz attempts in `plus/plus_data.db` instead of `backend/phishing_history.db`?
**Answer:**  
Modifying the schema of `phishing_history.db` could break existing database queries, telemetry tests, or migration expectations. Isolating trainer tables (`trainer_attempts`) in `plus/plus_data.db` enforces clean database separation and zero schema blast radius.

### Q12: How does the Live Attack Simulator stay strictly defensive under `ETHICS.md`?
**Answer:**  
It imports `generate_adversarial_suite` from `src/adversarial/mutation_generator.py` to produce synthetic string-only URL variants in memory (`http://3232235876/...`, `xn--...`, `@` userinfo tricks) and feeds them strictly to local `analyze_url(..., enable_network=False)`. No phishing pages are hosted and zero outbound packets leave the machine.

### Q13: How do you enforce Read-Only protection when Analyst Insights reads `scan_history`?
**Answer:**  
`open_readonly_history_db()` opens `backend/phishing_history.db` using SQLite URI mode: `sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)`. At the SQLite C-library level, any `INSERT`, `UPDATE`, or `DELETE` attempt on that connection raises `sqlite3.OperationalError: attempt to write a readonly database`, which we verify explicitly in `plus/tests/test_analyst_insights.py`.

### Q14: How is the 7-Day Security Posture Score calculated?
**Answer:**  
For scans within the trailing 7 UTC days, we compute $\text{Posture} = \text{clamp}(0, 100, \text{round}(100 - (0.70 \cdot \overline{\text{RiskScore}}_{7d} + 30 \cdot \text{HighRiskRatio}_{7d})))$. A clean posture yields 100 (`Strong Posture`), dropping proportionally as average threat score and high-risk alert ratio rise.

### Q15: How did you keep all original tests green across 7 feature phases?
**Answer:**  
After every single phase (Phases 0 through 7), we executed `python -m pytest tests/ -q` (64 existing tests unchanged), `python -m pytest plus/tests -q`, and `npm run build` in `frontend/`. Any integration touched only the 3 allowlisted files (`backend/main.py`, `frontend/src/App.jsx`, `frontend/src/components/Navbar.jsx`), verified against `.bak` copies and the full directory backup.

---

### Q16: Why does Report Fraud open official portals instead of auto-submitting complaints via API?
**Answer:**  
1. Official government portals (`cybercrime.gov.in` and `sancharsaathi.gov.in`) protect citizens through OTP verification, CAPTCHAs, and jurisdiction selection that cannot legally or securely be automated by third-party software.
2. Keeping submission manual eliminates unauthorized scraping/automated form abuse, prevents spoofing claims of government affiliation, and lets victims review and verify the official `.gov.in` browser address bar before sharing personal or financial details.

---

### Q17: How do you protect external reporting links and copied evidence summaries against security bugs?
**Answer:**  
1. Every external official portal link in `ReportChannelsFlow.jsx` strictly opens with `target="_blank"` and `rel="noopener noreferrer"` so opened tabs never inherit `window.opener` tab-nabbing access to PhishShield.
2. Evidence summaries generated from `/api/history` or active scan objects only include the selected scan's own fields and apply strict HTML character escaping (`&`, `<`, `>`, `"`, `'`) in both `plus/services/report_channels.py` and `reportUtils.js`.

---

### Q18: Why separate India reporting into Path A (Received Only) vs. Path B (Financial Loss / Data Shared)?
**Answer:**  
Cybersecurity incident response requires triage by impact severity. When no funds or credentials are compromised, proactive reporting via Sanchar Saathi Chakshu helps DoT disrupt scam senders without tying up emergency banking fraud desks. Conversely, when OTPs, cards, or funds are lost, every minute counts—so Path B prioritizes calling `1930` and freezing bank/UPI accounts immediately to maximize transaction hold probability, followed by filing a formal `cybercrime.gov.in` complaint with preserved evidence.

