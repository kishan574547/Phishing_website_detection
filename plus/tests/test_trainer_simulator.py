"""
Phase 5 tests: Awareness Trainer (15 randomized items, grading, weakest category,
isolated plus_data.db persistence) & Defensive Attack Simulator.
"""
import sys
from pathlib import Path
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.main import app

client = TestClient(app)


def test_trainer_quiz_returns_15_items_and_grades_to_plus_db():
    quiz_resp = client.get("/api/plus/trainer/quiz?seed=42")
    assert quiz_resp.status_code == 200
    quiz = quiz_resp.json()
    assert quiz["count"] == 15
    items = quiz["items"]
    assert all("is_phishing" not in item for item in items)

    # Submit mixed guesses so weakest category computes cleanly
    submission = [{"item_id": it["id"], "guessed_phishing": (i % 2 == 0)} for i, it in enumerate(items)]
    sub_resp = client.post("/api/plus/trainer/submit", json={"answers": submission})
    assert sub_resp.status_code == 200
    graded = sub_resp.json()
    assert graded["total_questions"] == 15
    assert 0.0 <= graded["score_pct"] <= 100.0
    assert graded["weakest_category"]
    assert len(graded["reviews"]) == 15
    assert all("attacker_goal" in r and "red_flags" in r for r in graded["reviews"])

    hist_resp = client.get("/api/plus/trainer/history?limit=5")
    assert hist_resp.status_code == 200
    assert hist_resp.json()["count"] >= 1


def test_attack_simulator_generates_and_evaluates_variants_offline():
    resp = client.post("/api/plus/simulate-attack", json={"url": "https://www.paypal.com/signin"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["target_brand"] == "paypal"
    assert data["total_variants"] >= 25
    assert data["detected_count"] + data["missed_count"] == data["total_variants"]
    assert 0.0 <= data["evasion_rate_pct"] <= 100.0
    assert "ETHICS.md" in data["ethics_notice"]
    assert len(data["technique_summary"]) == 10
