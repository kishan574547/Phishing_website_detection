# Report Fraud — Official Cybercrime Reporting Guide

## What It Does
**Report Fraud** connects PhishShield ML detection verdicts to verified, official government cybercrime and telecom fraud reporting portals without making automated outbound network submissions or scraping external sites.

- **Dedicated `Report Fraud` Primary Tab:** Provides a country selector (defaulting to India `IN`), a guided two-path triage workflow, and an **Evidence Summary** generator fed strictly read-only from the user's own selected scan history entry (`/api/history`).
- **Contextual `Report this threat` Button:** Appears inside phishing / High-risk scan results on `Analyze URL` (URL and SMS scans) and opens a compact, keyboard-accessible (`Escape` + `Tab` focus-trapped) modal pre-filled with that exact scan's sanitized evidence summary.
- **Official Channels for India (`IN`):**
  - **National Cyber Crime Reporting Portal (`https://cybercrime.gov.in`)** — Formal complaints for cybercrime and online financial fraud.
  - **National Cyber Crime Helpline (`1930`)** — Immediate `tel:1930` action for financial fraud already incurred.
  - **Sanchar Saathi — Chakshu (`https://sancharsaathi.gov.in/sfc`)** — Reporting suspected fraud calls, SMS, and WhatsApp lures.
  - **Sanchar Saathi Portal Home (`https://sancharsaathi.gov.in`)** — Citizen telecom fraud advisory and device verification portal.

---

## Limits & Ethical Safeguards
- **No Auto-Filing:** PhishShield opens official websites (`target="_blank" rel="noopener noreferrer"`) in the user's browser; it never submits forms automatically or scrapes government portals.
- **No Government Affiliation:** PhishShield is an academic cybersecurity countermeasure and explicitly displays a non-affiliation disclaimer.
- **No Hardcoded Helpline Hours:** All helpline references advise `"see the official site for timings"` so users consult live official guidance.
- **Privacy & Output Sanitization:** Evidence summaries include only fields from the scan selected by the user and escape HTML metacharacters cleanly before display or clipboard copy.

---

## How to Add Another Country
Official channels are defined in a plain JSON registry at `plus/data/report_channels.json` and served via `/api/plus/report-channels`:

1. Open `plus/data/report_channels.json`.
2. Add or update an ISO country key under `"countries"` (for example `"AU"` or `"CA"`):
   ```json
   "AU": {
     "code": "AU",
     "name": "Australia",
     "officialAddressNote": "Always check the official .gov.au address before entering details.",
     "channels": [
       {
         "id": "scamwatch-au",
         "name": "ReportCyber / Scamwatch",
         "shortName": "Report on cyber.gov.au",
         "type": "url",
         "url": "https://www.cyber.gov.au/report-and-recover/report",
         "domain": "cyber.gov.au",
         "whoItIsFor": "Cybercrime and scam reporting in Australia",
         "description": "Official Australian Cyber Security Centre portal (see the official site for timings).",
         "lastVerified": "2026-12-06"
       }
     ]
   }
   ```
3. Countries with an empty `"channels": []` array automatically show a safe configuration fallback notice in the UI.
