"""
Phase 4 Tests:
1. Feedback-driven retraining script (leakage-free domain merge, candidate persistence to models/candidates/, non-overwrite safeguard)
2. Covariate feature drift indicator in GET /api/monitoring
3. Model version / trained-on metadata in GET /api/metrics
"""
from unittest.mock import patch
import pandas as pd
from fastapi.testclient import TestClient
from sklearn.dummy import DummyClassifier
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend.main import app
from src.config import BEST_MODEL_PATH
from src.models import retrain_from_feedback as retrain_mod

client = TestClient(app)


def test_monitoring_includes_feature_drift():
    """Verify /api/monitoring computes and returns drift_status and top_drifting_features."""
    # Ensure at least one scan exists
    client.post("/api/analyze", json={"url": "http://paypal.com.verify-drift.xyz/login"})
    res = client.get("/api/monitoring")
    assert res.status_code == 200
    data = res.json()
    assert "drift_status" in data
    assert "drift_sample_count" in data
    assert data["drift_sample_count"] >= 1
    assert isinstance(data["top_drifting_features"], list)
    assert len(data["top_drifting_features"]) > 0
    first = data["top_drifting_features"][0]
    assert {"feature", "train_mean", "recent_mean", "z_shift", "status"}.issubset(first.keys())


def test_metrics_exposes_model_version_and_trained_on():
    """Verify /api/metrics includes model_version and trained_at metadata for the UI badge."""
    res = client.get("/api/metrics")
    assert res.status_code == 200
    data = res.json()
    assert "model_version" in data
    assert "trained_at" in data


def test_feedback_merge_prevents_test_domain_leakage():
    """Feedback URLs sharing a domain with val/test splits must be excluded from candidate training."""
    train_df = pd.DataFrame([
        {"url": "https://train-only.org/a", "label": 0, "domain": "train-only.org"},
    ])
    val_domains = {"val-secret.com"}
    test_domains = {"test-secret.com"}
    feedback_df = pd.DataFrame([
        {"url": "http://sub.test-secret.com/phish", "label": 1, "domain": "test-secret.com"},
        {"url": "http://sub.val-secret.com/phish", "label": 1, "domain": "val-secret.com"},
        {"url": "http://brand-new-feedback.xyz/login", "label": 1, "domain": "brand-new-feedback.xyz"},
    ])

    merged, added = retrain_mod.merge_feedback_leakage_free(train_df, val_domains, test_domains, feedback_df)
    assert added == 1
    assert "brand-new-feedback.xyz" in set(merged["domain"])
    assert "test-secret.com" not in set(merged["domain"])
    assert "val-secret.com" not in set(merged["domain"])


def test_retrain_from_feedback_saves_candidate_without_overwriting_worse_champion(tmp_path):
    """Candidate worse than champion must save to models/candidates/ and NOT overwrite best_model.joblib."""
    weak_dummy = DummyClassifier(strategy="most_frequent")
    weak_dummy.fit([[0.0] * 30, [1.0] * 30], [0, 1])

    orig_champ_bytes = BEST_MODEL_PATH.read_bytes()

    with patch.object(retrain_mod, "train_and_tune_models", return_value=({"DummyCandidate": weak_dummy}, {}, {"DummyCandidate": 0.01})):
        summary = retrain_mod.run_feedback_retraining(promote_if_better=True)

    assert summary["promoted"] is False
    assert summary["beats_champion"] is False
    assert (retrain_mod.CANDIDATES_DIR / "latest_candidate.joblib").exists()
    # Champion bytes strictly preserved
    assert BEST_MODEL_PATH.read_bytes() == orig_champ_bytes
