# PhishShield Plus — Guided Live Demo Script

## Prerequisites
1. Start FastAPI backend (`PLUS_ENABLED=True` default):
   ```powershell
   python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
   ```
2. Start React frontend (or serve built `frontend/dist`):
   ```powershell
   Set-Location frontend; npm run dev
   ```
3. *(Optional)* Load `browser-extension/` via `chrome://extensions` -> **Load unpacked**.

---

## Option A: Automated 2-Minute Guided Sequence (`Demo Mode` Tab)
1. Click **Demo Mode** in the **Plus Suite** navigation bar.
2. Click **Start 2-Min Auto-Tour** (advances automatically every 30s across all 4 core capabilities, or step manually via **Next Stage**):
   - **0:00 – 0:30**: *Explainable URL Visualizer* dissects `http://paypal.com.verify-billing.xyz/login.php?cmd=verify`.
   - **0:30 – 1:00**: *Smishing India* scans a synthetic Hinglish SBI account-block alert, highlighting trigger phrases.
   - **1:00 – 1:30**: *Email Analyzer* audits header mismatches, `spf=fail; dkim=fail; dmarc=fail`, and deceptive links with HTML execution blocked.
   - **1:30 – 2:00**: *Defensive Attack Simulator* tests 10 adversarial mutation classes live and reports real-time evasion rate.

---

## Option B: Interactive Tab Highlight Walkthrough
1. **URL Explainer:** Test `http://rnicrosoft-support-auth.top/office365/login` and hover individual segment cards.
2. **Smishing India:** Filter by `Electricity Bill` or `UPI / KYC` and test Hindi/Tamil synthetic buttons to show exact non-overlapping inline phrase highlights.
3. **Email Analyzer:** Click `[SYNTHETIC] Phish Paypal` sample button to showcase Pass/Fail table (`SPF/DKIM/DMARC`, `.pdf.exe` double extension, `<script>` stripped).
4. **Awareness Trainer & Attack Simulator:** Classify items in the 15-question deck to observe weakest-category scoring persisted to `plus_data.db`; run a URL seed in Attack Simulator.
5. **Analyst Insights:** Click **Analyst Insights**, inspect 7-day Security Posture & Recharts trends, then download **Printable HTML** and **Export CSV**.
6. **Browser Extension:** Browse to any `http`/`https` site, inspect toolbar badge + Top 3 signals in the popup, and show the Settings tab (Sensitivity, API URL, Trusted Whitelist).
