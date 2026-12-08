# PhishShield Plus — Additive Security & Analytics Suite

**PhishShield Plus** extends the graded PhishShield ML capstone strictly through additive modules (`plus/`, `frontend/src/plus/`, `browser-extension/`, `docs_plus/`), preserving every existing ML pipeline file, dataset split, C99 native parser, and core API route unchanged.

---

## Architecture & Isolation Guarantees

1. **Feature Flag (`PLUS_ENABLED`):** Configured in `plus/config_plus.py` (defaults to `True` via env var). Wrapped in a single guarded `try/except` block inside `backend/main.py`. Setting `PLUS_ENABLED=False` prevents Plus routes and extension CORS middleware from loading so the original app runs identically.
2. **Isolated Database (`plus/plus_data.db`):** Awareness Trainer session scores are persisted exclusively to `plus/plus_data.db`.
3. **Strict Read-Only Telemetry (`?mode=ro`):** Phase 6 Analyst Intelligence reads `backend/phishing_history.db` strictly through `sqlite3.connect("file:...?mode=ro", uri=True)` and never mutates core tables.
4. **Reuse Without Mutation:** Calls `analyze_url`, `scan_message`, `analyze_linguistic_cues`, and `generate_adversarial_suite` strictly by import.
5. **Offline-First & XSS-Safe:** All new backend modules maintain `OFFLINE_MODE=True`. HTML output and email parsing strip scripts/tags and escape outputs cleanly.

---

## Implemented Modules

| Phase | Capability | Backend Endpoints | Frontend Tab |
| :---: | :--- | :--- | :--- |
| **0** | Additive Scaffold & Extension CORS | `GET /api/plus/health` | Registry in `frontend/src/plus/index.js` |
| **1** | Explainable URL Visualizer | `POST /api/plus/url-explain` | **URL Explainer** |
| **2** | Indian Multilingual Smishing Scanner | `POST /api/plus/smishing-scan`, `GET /api/plus/smishing-samples` | **Smishing India** |
| **3** | Offline Email (`.eml`) Forensics | `POST /api/plus/email-scan`, `GET /api/plus/email-samples` | **Email Analyzer** |
| **4** | Manifest V3 Browser Extension | Uses core `POST /api/analyze` (`ExtensionCORSMiddleware`) | `browser-extension/` (Chrome/Edge) |
| **5a** | Social Engineering Awareness Trainer | `GET /api/plus/trainer/quiz`, `POST /api/plus/trainer/submit`, `GET /api/plus/trainer/history` | **Awareness Trainer** |
| **5b** | Live Defensive Attack Simulator | `POST /api/plus/simulate-attack` | **Attack Simulator** |
| **6** | Read-Only SOC Analyst Insights | `GET /api/plus/analyst-insights`, `/export-html`, `/export-csv` | **Analyst Insights** |
| **7** | Guided 2-Minute Demo Tour & Docs | Orchestrates Phases 1, 2, 3, 5 endpoints | **Demo Mode** + `docs_plus/` |
