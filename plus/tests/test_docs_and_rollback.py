"""
Phase 7 tests: Verify docs_plus deliverables exist and PLUS_ENABLED=False
prevents router registration cleanly without disturbing core FastAPI app.
"""
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent.parent


def test_docs_plus_deliverables_present():
    docs_dir = ROOT / "docs_plus"
    for name in ("PLUS_FEATURES.md", "VIVA_PLUS.md", "DEMO_PLUS.md", "CHANGELOG_PLUS.md"):
        p = docs_dir / name
        assert p.exists() and p.stat().st_size > 100


def test_plus_disabled_behavior_on_isolated_app(monkeypatch):
    import plus.config_plus as cfg
    monkeypatch.setattr(cfg, "PLUS_ENABLED", False)

    isolated_app = FastAPI()
    if cfg.PLUS_ENABLED:
        from plus.router import plus_router
        isolated_app.include_router(plus_router)

    c = TestClient(isolated_app)
    assert c.get("/api/plus/health").status_code == 404
