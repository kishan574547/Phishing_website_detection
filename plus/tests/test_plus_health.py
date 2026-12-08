"""
Phase 0 tests: PhishShield Plus scaffold, PLUS_ENABLED feature flag, DB isolation,
and extension CORS passthrough without breaking core routes.
"""
import importlib
import sys
from pathlib import Path
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.main import app
from plus.config_plus import PLUS_DB_PATH, EXISTING_HISTORY_DB_PATH


client = TestClient(app)


def test_plus_health_enabled():
    resp = client.get("/api/plus/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["module"] == "phishshield-plus"
    assert data["enabled"] is True
    assert data["offline_mode"] is True


def test_plus_db_isolated_from_existing_db():
    assert PLUS_DB_PATH.resolve() != EXISTING_HISTORY_DB_PATH.resolve()
    assert PLUS_DB_PATH.name == "plus_data.db"


def test_extension_cors_allows_chrome_extension_without_breaking_web():
    ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    opt_resp = client.options(
        "/api/analyze",
        headers={
            "Origin": ext_origin,
            "Access-Control-Request-Method": "POST",
        },
    )
    assert opt_resp.status_code == 200
    assert opt_resp.headers.get("access-control-allow-origin") == ext_origin

    web_opt = client.options(
        "/api/analyze",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert web_opt.status_code == 200
    assert web_opt.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_plus_enabled_false_env_flag(monkeypatch):
    monkeypatch.setenv("PLUS_ENABLED", "False")
    import plus.config_plus as cfg
    importlib.reload(cfg)
    assert cfg.PLUS_ENABLED is False
    monkeypatch.delenv("PLUS_ENABLED", raising=False)
    importlib.reload(cfg)
    assert cfg.PLUS_ENABLED is True
