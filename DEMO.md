# Evaluator Demo Script: 6-Minute Live Presentation

## Project: Machine Learning-Based Phishing Website Detection as a Countermeasure to Social Engineering Attacks
**Target Audience:** Capstone Examiners, Ethical Hacking Evaluators, and Cybersecurity Faculty  
**Total Duration:** Exactly 6 Minutes (360 Seconds)  
**Preparation:**  
1. Open terminal and run `.\run_all.ps1` (or `run_all.bat`).
2. Open browser to `http://localhost:5173` (React Security Dashboard) and `http://127.0.0.1:8000/docs` (Swagger API).
3. Have terminal ready showing test results (`pytest tests/ -v`).

---

## Chronological Presentation Timeline

```
[0:00 - 0:45] Minute 1: Problem Statement & Defensive Architecture
[0:45 - 1:45] Minute 2: Zero-Leakage ML & Probability Calibration
[1:45 - 2:45] Minute 3: C99 Native Parsing Engine & Feature Parity
[2:45 - 4:00] Minute 4: Red Team Adversarial Lab & Defense Hardening (Core)
[4:00 - 5:00] Minute 5: MITRE ATT&CK Mapping & SMS/WhatsApp Smishing Scanner
[5:00 - 6:00] Minute 6: Security Analyst Report Export, OWASP Audit & Conclusion
```

---

### Minute 1 (0:00 – 0:45): Problem Statement & Defensive Architecture
* **Spoken Pitch:**  
  "Good morning, evaluators. Over 80% of cyber breaches begin with a social engineering lure—specifically phishing. Traditional defenses rely on static DNS blocklists, but adversaries register zero-hour domains and deploy obfuscated links in seconds, hours before blocklists update.  
  Our project, **PhishShield**, is a defensive countermeasure combining an ultra-fast C99 lexical engine, calibrated machine learning, MITRE ATT&CK mapping, and an adversarial red team test lab.  
  Notice our ethical stance: this system is **strictly defensive**. We never execute remote malware or visit live malicious domains; all analysis is performed 100% offline at the string level."
* **Visual Action:**  
  Show the React dashboard home screen (`http://localhost:5173`), highlighting the clean cyber UI, the architecture badges, and the active Random Forest status indicator.

---

### Minute 2 (0:45 – 1:45): Zero-Leakage ML, Multi-Model Benchmark & Zero-Day Eval
* **Spoken Pitch:**  
  "Most published phishing detection models suffer from a fundamental methodological flaw: **domain leakage**. If different URLs from the same domain appear in both training and test sets, the model memorizes the domain name rather than learning generalizable phishing syntax.  
  We implemented **group-based domain stratification** using `tldextract`. Our leakage audit (`check_leakage.py`) confirms zero shared root domains across train (`1,493`), validation (`290`), and test (`293`) splits.  
  We benchmarked five distinct architectures—Logistic Regression, Decision Tree, Random Forest, HistGradientBoosting, and MLP Neural Network—including PR-AUC, training time, and single-URL inference latency. On our independent **50-domain Zero-Day evaluation**, Random Forest achieved **0.9796 F1** and **0.9984 ROC-AUC**, winning champion status with `v2.1-calibrated` isotonic calibration ($T^* = 0.05$)."
* **Visual Action:**  
  1. Click **Model Performance** in the top navigation.
  2. Point out the Model Version badge (`v2.1-calibrated`), the 5-model comparison chart including PR-AUC and latency, the dynamic Overfitting Analysis cards, and the Zero-Day Generalization table.

---

### Minute 3 (1:45 – 2:45): C99 Native Lexical Engine & Bounds Safety
* **Spoken Pitch:**  
  "High-throughput enterprise email gateways process tens of thousands of links per second. Python's interpreted overhead can become a bottleneck.  
  To solve this, we authored a native **C99 URL parsing and lexical feature engine** with zero external dependencies. It parses URLs conforming to RFC 3986, computes all 22 lexical features including Shannon entropy, and performs rule-based scoring in under 0.5 milliseconds per URL.  
  It is engineered with strict bounds-safe string handling to prevent buffer overflows. We verified complete mathematical feature parity against Python across our test suite."
* **Visual Action:**  
  Switch briefly to terminal:
  ```powershell
  python -m pytest tests/test_c_engine.py -v
  ```
  Highlight that all 11 feature parity and bounds safety tests pass in 1.18 seconds.

---

### Minute 4 (2:45 – 4:00): Red Team Adversarial Lab & Defense Hardening (Core)
* **Spoken Pitch:**  
  "For our ethical hacking evaluation, high benchmark accuracy isn't enough: we must prove our detector withstands adversarial attacks.  
  We built a **Red Team Test Lab** that generates 290 string-level adversarial variants across 10 mutation techniques: typosquatting, homoglyphs, subdomain stuffing, `@` credential tricks, padding, and multi-radix IPs.  
  Initial testing revealed major vulnerabilities:
  1. Attackers using **DWORD 32-bit integer IPs** like `http://3232235876/` bypassed dot-checking rules, achieving a **25.0% evasion rate**.
  2. Shortener masking had a **66.7% evasion rate**.
  3. Single-character typosquatting had a **10.0% evasion rate**.  
  We hardened our engine with multi-radix IP resolvers and brand token n-gram analysis. As shown on screen, post-hardening evasion for IP attacks and typosquatting dropped to **0.0%**, reducing overall evasion from **11.7% to 6.2%**—a 47% relative security improvement."
* **Visual Action:**  
  1. Click the **Red Team Lab** tab in the navigation bar.
  2. Point to the interactive Recharts bar chart showing Before vs. After evasion rates.
  3. Scroll to the **Remediation Deep Dive** cards showing the exact CVSS vulnerabilities remediated.

---

### Minute 5 (4:00 – 5:00): Homoglyphs, QR Quishing & SMS/WhatsApp Smishing Scanner
* **Spoken Pitch:**  
  "Modern SOC teams require operational framework attribution. Every indicator detected by PhishShield—including our visual confusable detector catching tricks like `rnicrosoft` or IDN punycode—is mapped to **MITRE ATT&CK techniques** (`T1566.002`, `T1583.001`, `T1036.005`, `T1027.010`) and psychological social engineering principles like Urgency, Fear, and Authority.  
  In addition, attackers hide phishing links inside mobile texts and QR codes ('quishing'). Our **SMS/WhatsApp Scanner** and offline **QR Code Scanner** extract and analyze URLs completely locally with zero network fetches."
* **Visual Action:**  
  1. Switch back to **Analyze URL**.
  2. Briefly demonstrate **Homoglyph Confusable** detection (e.g., `http://rnicrosoft-login.com/auth`) and mention the **QR Code Scanner** tab for local OpenCV QR decoding.
  3. Click **SMS / WhatsApp Message Scanner**, choose **'Bank Account Suspension'**, and click **Scan Message Threats**.
  4. Show the resulting threat verdict, detected urgency keywords (`urgent`, `suspended`, `24 hours`), and extracted link analysis.

---

### Minute 6 (5:00 – 6:00): Analyst Report Export, Drift Monitoring & Conclusion
* **Spoken Pitch:**  
  "Finally, when an incident response team investigates an attack, clicking **Export PDF/HTML Report** renders an HTML-escaped, XSS-safe Security Analyst Report backed by persisted MITRE tactics and Top-5 XAI features in SQLite. Our **Monitoring & Feedback** page tracks live FP/FN metrics and **Covariate Feature Drift** against training baselines, feeding a leakage-free candidate retraining pipeline, alongside optional `X-API-Key` protection and Docker/CI packaging.  
  In summary, PhishShield bridges defensive ML engineering with rigorous ethical hacking validation. All 64 pytest verification tests pass cleanly. Thank you!"
* **Visual Action:**  
  1. Click **Single URL Scanner**, analyze a phishing sample, and click **Export PDF/HTML Report** to display the XSS-safe printable report.
  2. Click **Monitoring & Telemetry** to show live FP/FN stats and the **Covariate Feature Drift Monitor**.
  3. End on the terminal showing: `python -m pytest tests/ -q` -> `64 passed`.

---

## Quick Reference: 3 Key Talking Points for Judges

1. **Why not just use an API like Google Safe Browsing?**  
   *Answer:* External APIs introduce latency and send user browsing telemetry off-device. PhishShield runs **offline-first (`OFFLINE_MODE=True`)** with local ML, C99 lexical parsing, OpenCV QR decoding, and optional SSRF-protected redirect expansion.
2. **How do you handle novel obfuscations and model drift?**  
   *Answer:* Homoglyph/confusable normalization (`rn->m`, Cyrillic/IDNA), zero-day TLD evaluation, and `z_shift` covariate drift monitoring detect emerging phishing campaigns before they bypass thresholds.
3. **How do you prevent regressions or feedback poisoning during retraining?**  
   *Answer:* `retrain_from_feedback.py` enforces registered-domain grouping excluding held-out validation/test domains and stages candidates in `models/candidates/`—never overwriting the production champion unless strictly better on held-out metrics.

