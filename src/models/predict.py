"""
Real-time Inference Prediction Module with Explainability.
Exposes predict_url(url) -> {label, probability, threshold, features, top_contributing_features}.
Loads calibrated champion model from saved joblib artifact.
Computes top 5 contributing model features per prediction using distribution z-score deviations
and feature importances for explainable cybersecurity analysis.
"""
import sys
import json
import joblib
import numpy as np
from pathlib import Path
from typing import Dict, Any, List, Optional

try:
    import shap
    SHAP_AVAILABLE = True
except Exception:
    shap = None
    SHAP_AVAILABLE = False

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import BEST_MODEL_PATH, THRESHOLD_CONFIG_PATH, MODELS_DIR, DEFAULT_DECISION_THRESHOLD
from src.features.build_features import extract_features_single, load_feature_names
from src.utils.logger import get_logger

logger = get_logger("model_predictor")

_loaded_model = None
_loaded_feature_names = None
_loaded_threshold = None
_loaded_feature_stats = None

FEATURE_DESCRIPTIONS: Dict[str, str] = {
    "brand_in_subdomain_or_path": "Targeted brand appears in subdomain or path while registered under unrelated domain",
    "is_ip_address": "Host address is formatted as a raw IP instead of a registered domain",
    "suspicious_tld": "Domain uses a high-abuse top-level domain frequently associated with spam/phishing",
    "is_punycode": "Hostname contains internationalized punycode ('xn--') homoglyph representation",
    "suspicious_keyword_count": "Presence of high-risk security/credential terminology (e.g. login, verify, secure)",
    "num_at": "Contains '@' delimiter routing credentials and traffic deceptively",
    "has_double_slash_in_path": "Path contains consecutive slashes indicating redirection obfuscation",
    "shannon_entropy": "Statistical randomness of characters in the URL string",
    "subdomain_count": "Number of nested subdomains used to simulate legitimate portal hierarchy",
    "url_length": "Overall character length of the normalized URL",
    "hostname_length": "Character length of the host authority component",
    "num_hyphens": "Number of hyphens in URL string often used in typo-squatting",
    "num_dots": "Excessive period count in host and path",
    "digit_to_letter_ratio": "Proportion of numerical digits to alphabetic characters",
    "is_shortener": "Known URL shortener service masking the final landing destination",
    "subdomain_mismatch": "Subdomain references external brand or entity unaligned with registered domain",
    "is_https": "Use of HTTPS encryption protocol",
    "has_custom_port": "Non-standard web communication port"
}

def get_feature_description(feature_name: str, value: float) -> str:
    """Returns human-readable explanation for a given feature value."""
    base = FEATURE_DESCRIPTIONS.get(feature_name, feature_name.replace("_", " ").title())
    if value == 1.0 and feature_name in ["brand_in_subdomain_or_path", "is_ip_address", "suspicious_tld", "is_punycode", "is_shortener"]:
        return base
    elif feature_name == "is_https" and value == 0.0:
        return "Connection is unencrypted (HTTP instead of HTTPS)"
    return f"{base} (value: {value:.2f})"

def get_model(model_path: Path = BEST_MODEL_PATH):
    """Singleton loader for serialized model artifact and metadata."""
    global _loaded_model, _loaded_feature_names, _loaded_threshold, _loaded_feature_stats
    if _loaded_model is None:
        if not model_path.exists():
            raise FileNotFoundError(f"Model artifact not found at {model_path}. Run training pipeline first.")
        _loaded_model = joblib.load(model_path)
        _loaded_feature_names = load_feature_names()

        # Load threshold configuration
        if THRESHOLD_CONFIG_PATH.exists():
            try:
                with open(THRESHOLD_CONFIG_PATH, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                    _loaded_threshold = float(cfg.get("optimal_threshold", DEFAULT_DECISION_THRESHOLD))
            except Exception:
                _loaded_threshold = DEFAULT_DECISION_THRESHOLD
        else:
            _loaded_threshold = DEFAULT_DECISION_THRESHOLD

        # Load feature distribution stats
        stats_path = MODELS_DIR / "feature_stats.json"
        if stats_path.exists():
            try:
                with open(stats_path, "r", encoding="utf-8") as f:
                    _loaded_feature_stats = json.load(f)
            except Exception:
                _loaded_feature_stats = None

        logger.info(f"Loaded champion model (threshold: {_loaded_threshold:.2f}) from {model_path}")
    return _loaded_model, _loaded_feature_names, _loaded_threshold, _loaded_feature_stats

def _unwrap_fitted_tree_estimator(model: Any) -> Optional[Any]:
    """Unwraps a fitted tree estimator from CalibratedClassifierCV for SHAP TreeExplainer."""
    if model is None:
        return None
    if hasattr(model, "calibrated_classifiers_") and model.calibrated_classifiers_:
        candidate = model.calibrated_classifiers_[0].estimator
    else:
        candidate = getattr(model, "estimator", model)
    # Check if tree-based estimator supported by TreeExplainer
    tree_classes = ("RandomForestClassifier", "DecisionTreeClassifier", "XGBClassifier", "HistGradientBoostingClassifier")
    if candidate.__class__.__name__ in tree_classes:
        return candidate
    return None


def compute_top_features(
    X_input: Dict[str, float],
    stats: Optional[Dict[str, Any]],
    top_k: int = 5,
    model: Optional[Any] = None,
    X_df: Optional[Any] = None
) -> List[Dict[str, Any]]:
    """
    Computes the top K contributing features for this prediction.
    Uses SHAP TreeExplainer when `shap` is available and model is tree-based,
    falling back gracefully to normalized z-score multiplied by feature importance.
    """
    # Attempt SHAP TreeExplainer for tree models when available
    if SHAP_AVAILABLE and shap is not None and model is not None and X_df is not None:
        base_tree = _unwrap_fitted_tree_estimator(model)
        if base_tree is not None:
            try:
                explainer = shap.TreeExplainer(base_tree)
                shap_vals = explainer.shap_values(X_df)
                if isinstance(shap_vals, list):
                    # Binary list [neg_class, pos_class]
                    arr = np.asarray(shap_vals[1] if len(shap_vals) > 1 else shap_vals[0])[0]
                else:
                    arr = np.asarray(shap_vals)
                    if arr.ndim == 3:
                        arr = arr[0, :, 1]
                    elif arr.ndim == 2:
                        arr = arr[0]

                cols = list(X_df.columns)
                shap_items = []
                for col, sv in zip(cols, arr):
                    v = float(X_input.get(col, 0.0))
                    sv_f = float(sv)
                    shap_items.append({
                        "feature": col,
                        "value": round(v, 4),
                        "contribution": round(sv_f, 4),
                        "abs_contribution": abs(sv_f),
                        "direction": "Phishing Indicator" if sv_f > 0 else "Legitimate Indicator",
                        "description": get_feature_description(col, v),
                        "method": "shap_tree"
                    })
                shap_items.sort(key=lambda x: x["abs_contribution"], reverse=True)
                top_shap = shap_items[:top_k]
                for item in top_shap:
                    del item["abs_contribution"]
                return top_shap
            except Exception as e:
                logger.debug(f"SHAP TreeExplainer fallback triggered: {e}")

    if not stats or "means" not in stats:
        # Fallback ranking if stats not yet generated
        sorted_feats = sorted(X_input.items(), key=lambda kv: abs(kv[1]), reverse=True)[:top_k]
        return [
            {
                "feature": k,
                "value": round(float(v), 4),
                "contribution": round(float(v), 4),
                "direction": "Phishing Indicator" if v > 0 else "Legitimate Indicator",
                "description": get_feature_description(k, float(v)),
                "method": "zscore_importance"
            }
            for k, v in sorted_feats
        ]

    means = stats.get("means", {})
    stds = stats.get("stds", {})
    importances = stats.get("importances", {})

    contributions = []
    for col, val in X_input.items():
        v = float(val)
        mean_val = float(means.get(col, 0.0))
        std_val = float(stds.get(col, 1.0))
        if std_val < 1e-6:
            std_val = 1.0
        imp = float(importances.get(col, 0.02))

        z_score = (v - mean_val) / std_val
        contribution_score = imp * z_score

        direction = "Phishing Indicator" if contribution_score > 0 else "Legitimate Indicator"
        contributions.append({
            "feature": col,
            "value": round(v, 4),
            "contribution": round(contribution_score, 4),
            "abs_contribution": abs(contribution_score),
            "direction": direction,
            "description": get_feature_description(col, v),
            "method": "zscore_importance"
        })

    contributions.sort(key=lambda x: x["abs_contribution"], reverse=True)
    top_items = contributions[:top_k]
    for item in top_items:
        del item["abs_contribution"]

    return top_items

def predict_url(
    url: str,
    include_html: bool = False,
    enable_network: bool = False,
    model_path: Optional[Path] = None,
    threshold: Optional[float] = None
) -> Dict[str, Any]:
    """
    Classifies a single URL using the calibrated champion model.
    Returns:
        {
            "url": str,
            "label": int (1 for phishing, 0 for legitimate),
            "probability": float (calibrated 0.0 to 1.0 probability of phishing),
            "threshold_applied": float,
            "features": dict of extracted numerical feature values,
            "top_contributing_features": list of top 5 feature contributions
        }
    """
    model, expected_features, default_threshold, stats = get_model(model_path or BEST_MODEL_PATH)
    applied_threshold = threshold if threshold is not None else default_threshold

    # Extract features using canonical feature builder
    feat_df = extract_features_single(url, include_html=include_html, enable_network=enable_network)
    html_skipped_offline = bool(feat_df.attrs.get("html_skipped_offline", False))

    # Ensure columns match expected feature names
    cols_to_use = [c for c in expected_features if c in feat_df.columns]
    X_input = feat_df[cols_to_use].copy().fillna(0)

    # Predict calibrated probability
    try:
        pred_prob = float(round(model.predict_proba(X_input)[0][1], 4))
    except Exception:
        pred_label_raw = int(model.predict(X_input)[0])
        pred_prob = 1.0 if pred_label_raw == 1 else 0.0

    # Apply recall-focused decision threshold
    pred_label = 1 if pred_prob >= applied_threshold else 0

    features_dict = feat_df.iloc[0].to_dict()

    # Compute top 5 explainable contributing features (SHAP TreeExplainer with z-score fallback)
    top_features = compute_top_features(features_dict, stats, top_k=5, model=model, X_df=X_input)

    return {
        "url": url,
        "label": pred_label,
        "probability": pred_prob,
        "threshold_applied": applied_threshold,
        "features": features_dict,
        "top_contributing_features": top_features,
        "html_skipped_offline": html_skipped_offline
    }

if __name__ == "__main__":
    test_url = "http://paypal.account-verify.xyz/login.php"
    res = predict_url(test_url)
    print("Inference result with explainability:")
    print(f"  Probability: {res['probability']} | Threshold: {res['threshold_applied']} | Label: {res['label']}")
    print("  Top Contributing Features:")
    for f in res["top_contributing_features"]:
        print(f"    - {f['feature']}: {f['value']} ({f['direction']}, contribution={f['contribution']}) -> {f['description']}")
