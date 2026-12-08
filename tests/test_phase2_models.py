"""
Phase 2 Tests: Multi-Model Training Artifacts, SHAP Explainability (with Fallback),
Zero-Day Evaluation Report, and Latency Benchmarks.
"""
import json
from types import SimpleNamespace
import numpy as np
import pandas as pd
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend.main import app
from src.config import METRICS_PATH, REPORTS_DIR
from src.models import predict as predict_mod

client = TestClient(app)


def test_metrics_contains_upgraded_models_and_zero_day():
    """Verify 5 models, PR-AUC, training times, latencies, and zero-day evaluation exist."""
    assert METRICS_PATH.exists()
    with open(METRICS_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    models = data["models"]
    assert len(models) >= 5
    assert "Random Forest" in models
    assert "MLP Neural Network" in models
    assert ("XGBoost" in models) or ("HistGradientBoosting" in models)

    for m_name, m_info in models.items():
        te = m_info["test_metrics"]
        assert "pr_auc" in te
        assert 0.0 <= te["pr_auc"] <= 1.0
        assert "training_time_sec" in m_info
        assert "inference_latency_ms" in m_info
        assert "latency_details" in m_info
        assert "p50_ms" in m_info["latency_details"]
        assert "p95_ms" in m_info["latency_details"]

    assert "zero_day_evaluation" in data
    assert data["zero_day_evaluation"]["shared_domains_with_train"] == 0
    assert "latency_benchmark" in data

    zd_report = REPORTS_DIR / "zero_day_report.md"
    assert zd_report.exists()

    # Check API /api/metrics exposes them cleanly
    res = client.get("/api/metrics")
    assert res.status_code == 200
    api_data = res.json()
    assert "zero_day_evaluation" in api_data
    assert "latency_benchmark" in api_data


def test_shap_tree_explainer_and_fallback(monkeypatch):
    """Verify SHAP TreeExplainer path when available and zscore fallback when unavailable."""
    X_df = pd.DataFrame([{"url_length": 45.0, "hostname_length": 25.0, "path_length": 10.0, "is_https": 0.0, "suspicious_tld": 1.0, "num_dots": 3.0}])
    X_dict = X_df.iloc[0].to_dict()
    stats = {
        "means": {k: 10.0 for k in X_dict},
        "stds": {k: 2.0 for k in X_dict},
        "importances": {k: 0.2 for k in X_dict},
    }

    # 1. Fallback path (SHAP disabled)
    monkeypatch.setattr(predict_mod, "SHAP_AVAILABLE", False)
    fallback_feats = predict_mod.compute_top_features(X_dict, stats, top_k=5)
    assert len(fallback_feats) == 5
    assert all(item.get("method") == "zscore_importance" for item in fallback_feats)
    for item in fallback_feats:
        assert {"feature", "value", "contribution", "direction", "description"}.issubset(item.keys())

    # 2. SHAP TreeExplainer path (mocked shap library with fitted RandomForestClassifier)
    rf = RandomForestClassifier(n_estimators=4, random_state=42)
    X_fit = pd.concat([X_df, X_df.assign(url_length=12.0, is_https=1.0, suspicious_tld=0.0)], ignore_index=True)
    rf.fit(X_fit, [1, 0])

    class FakeTreeExplainer:
        def __init__(self, est):
            self.est = est

        def shap_values(self, x):
            n = x.shape[1]
            return [np.zeros((1, n)), np.array([[0.42, 0.31, -0.15, 0.22, 0.18, 0.05]])]

    fake_shap = SimpleNamespace(TreeExplainer=FakeTreeExplainer)
    monkeypatch.setattr(predict_mod, "SHAP_AVAILABLE", True)
    monkeypatch.setattr(predict_mod, "shap", fake_shap)

    shap_feats = predict_mod.compute_top_features(X_dict, stats, top_k=5, model=rf, X_df=X_df)
    assert len(shap_feats) == 5
    assert all(item.get("method") == "shap_tree" for item in shap_feats)
    assert shap_feats[0]["feature"] == "url_length"
    assert shap_feats[0]["contribution"] == 0.42
