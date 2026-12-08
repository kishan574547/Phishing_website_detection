# PhishShield ML Guardian — Manifest V3 Browser Extension

A zero-build-step, privacy-first Chrome/Edge Manifest V3 extension that protects users from phishing URLs using the local PhishShield ML backend (`http://127.0.0.1:8000/api/analyze`).

## Privacy Guarantees
- Sends **only** the active tab's `http://` or `https://` URL to your local PhishShield API.
- **Never** transmits DOM content, form inputs, screenshots, or cookies.
- Caches scan results locally for **10 minutes** in `chrome.storage.local`.

---

## Installation (Load Unpacked)

1. Start the PhishShield backend API (`http://127.0.0.1:8000`):
   ```powershell
   python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
   ```
2. Open Chrome (`chrome://extensions`) or Microsoft Edge (`edge://extensions`).
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the `phishing-detector/browser-extension/` directory.
5. Pin **PhishShield ML Guardian** to your browser toolbar.

---

## Evaluator Demo Script

1. **Legitimate Site Test:** Open `https://github.com/scikit-learn/scikit-learn` (or `http://localhost:5173`). Notice the green toolbar badge and click the extension icon to view the Risk Gauge and Top 3 signals.
2. **Cache & Speed:** Reload the same tab within 10 minutes — the extension serves the cached score instantly without hammering `/api/analyze`.
3. **High-Risk Banner & Safety Action:** Navigate to a test phishing URL string locally or adjust sensitivity to `Strict` in the **Settings** tab inside the popup. On threshold breach, the top red **PhishShield Security Alert** banner appears with the top detection reasons and a **Go back to safety** button.
4. **Whitelist Control:** Click **Trust Domain** inside the popup (or edit the comma-separated whitelist in Settings) to mark verified internal hosts safe.
