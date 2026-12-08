"""
Phase 4 tests: Validate Manifest V3 Browser Extension structure, privacy guards
(no cookies/DOM reading), required files, icons, and README.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
EXT_DIR = ROOT / "browser-extension"


def test_extension_manifest_v3_structure():
    manifest_path = EXT_DIR / "manifest.json"
    assert manifest_path.exists()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert data["manifest_version"] == 3
    assert data["background"]["service_worker"] == "background.js"
    assert data["action"]["default_popup"] == "popup.html"
    for size in ("16", "48", "128"):
        icon_file = EXT_DIR / data["icons"][size]
        assert icon_file.exists() and icon_file.stat().st_size > 0


def test_extension_privacy_never_touches_cookies_or_dom_payloads():
    bg = (EXT_DIR / "background.js").read_text(encoding="utf-8")
    cs = (EXT_DIR / "content.js").read_text(encoding="utf-8")
    pop = (EXT_DIR / "popup.js").read_text(encoding="utf-8")

    for src in (bg, cs, pop):
        assert "document.cookie" not in src
        assert "chrome.cookies" not in src
        assert "document.body.innerHTML" not in src

    assert "10 * 60 * 1000" in bg  # 10-minute cache TTL
    assert "http://127.0.0.1:8000/api/analyze" in bg
    assert "Go back to safety" in cs
    assert (EXT_DIR / "README.md").exists()
