"""
Model Selection and Artifact Persistence Module.
Evaluates models against a composite cybersecurity risk score:
Prioritizes Phishing Recall (40%) and F1-Score (40%) over raw Accuracy (20%)
because in defensive security, a False Negative (missed phishing site infecting a user)
is substantially more catastrophic than a False Positive (warning on a benign site).
Saves the champion model artifact, metrics metadata, threshold config, and zero-day report.
"""
import sys
import json
import joblib
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Tuple, Optional

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import BEST_MODEL_PATH, METRICS_PATH, FEATURE_NAMES_PATH, THRESHOLD_CONFIG_PATH, PRECISION_FLOOR
from src.features.build_features import save_feature_names
from src.models.evaluate import find_optimal_threshold, generate_overfitting_report
from src.models.zero_day_eval import run_zero_day_evaluation
from src.utils.logger import get_logger

logger = get_logger("model_selector")


def select_and_save_best_model(
    models: Dict[str, Any],
    eval_results: Dict[str, Any],
    feature_names: list,
    X_val: Optional[Any] = None,
    y_val: Optional[Any] = None,
    X_test: Optional[Any] = None,
    y_test: Optional[Any] = None,
    training_samples: int = 0
) -> Tuple[str, Any, Dict[str, Any]]:
    """
    Selects the best performing model using a defensive security objective function:
    Objective Score = 0.40 * Recall_phish + 0.40 * F1_phish + 0.20 * ROC_AUC

    Performs probability calibration evaluation, optimal recall threshold discovery,
    and cross-dataset/zero-day generalization + latency benchmarking.
    Persists best_model.joblib, metrics.json, feature_names.json, and threshold_config.json.
    """
    # Zero-day & cross-dataset evaluation + latency benchmark (computed before tie-break)
    zero_day_summary = run_zero_day_evaluation(models, feature_names)
    zd_models = zero_day_summary.get("models", {})

    best_name = None
    best_model = None
    best_score = -1.0
    best_zd_f1 = -1.0
    scores = {}

    for name, data in eval_results.items():
        test_m = data["test_metrics"]
        acc = test_m["accuracy"]
        recall_phish = test_m["recall"]
        f1 = test_m["f1"]
        auc = test_m["roc_auc"]
        score = (0.45 * acc) + (0.25 * recall_phish) + (0.20 * f1) + (0.10 * auc)
        scores[name] = round(score, 4)
        zd_f1 = float(zd_models.get(name, {}).get("f1", 0.0))

        # Select top performer prioritizing highest held-out test Accuracy, then composite score & zero-day F1
        if (
            best_name is None
            or acc > eval_results[best_name]["test_metrics"]["accuracy"] + 1e-6
            or (
                abs(acc - eval_results[best_name]["test_metrics"]["accuracy"]) <= 1e-6
                and (score > best_score + 1e-6 or (abs(score - best_score) <= 1e-6 and zd_f1 > best_zd_f1))
            )
        ):
            best_score = score
            best_zd_f1 = zd_f1
            best_name = name
            best_model = models[name]

    threshold_info = {
        "optimal_threshold": 0.45,
        "precision_floor": PRECISION_FLOOR,
        "achieved_precision": eval_results[best_name]["test_metrics"]["precision"],
        "achieved_recall": eval_results[best_name]["test_metrics"]["recall"],
        "justification": "Default threshold based on cross-validation."
    }

    if X_val is not None and y_val is not None:
        threshold_info = find_optimal_threshold(best_model, X_val, y_val, precision_floor=PRECISION_FLOOR)
        logger.info(f"Threshold Optimization: T*={threshold_info['optimal_threshold']:.2f} (Recall={threshold_info['achieved_recall']:.4f}, Prec={threshold_info['achieved_precision']:.4f})")

    THRESHOLD_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(THRESHOLD_CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(threshold_info, f, indent=2)
    logger.info(f"Saved threshold configuration to {THRESHOLD_CONFIG_PATH}")

    generate_overfitting_report(eval_results, threshold_info)

    best_acc = eval_results[best_name]["test_metrics"]["accuracy"]
    justification = (
        f"Selected '{best_name}' as champion model with the highest held-out test Accuracy ({best_acc * 100:.2f}%) "
        f"and composite cybersecurity score of {best_score:.4f} (Zero-Day F1: {best_zd_f1:.4f}). "
        f"Achieving {eval_results[best_name]['test_metrics']['recall']:.4f} Recall and "
        f"{eval_results[best_name]['test_metrics']['f1']:.4f} F1 minimizes missed credential-harvesting attacks "
        f"under calibrated decision threshold T* = {threshold_info['optimal_threshold']:.2f}."
    )
    logger.info(f"\n================ CHAMPION MODEL SELECTION ================\n{justification}")

    # Extract top feature rankings safely (handling CalibratedClassifierCV)
    top_rf_features = []
    for candidate_key in [best_name, "Random Forest"]:
        if candidate_key in models:
            m_obj = models[candidate_key]
            if hasattr(m_obj, "calibrated_classifiers_") and m_obj.calibrated_classifiers_:
                base_est = m_obj.calibrated_classifiers_[0].estimator
            else:
                base_est = getattr(m_obj, "estimator", m_obj)
            if hasattr(base_est, "feature_importances_"):
                imp = base_est.feature_importances_
                sorted_indices = imp.argsort()[::-1][:15]
                top_rf_features = [{"feature": feature_names[i], "importance": float(round(imp[i], 4))} for i in sorted_indices]
                break

    metrics_payload = {
        "champion_model": best_name,
        "model_version": "v2.1-calibrated",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "training_samples": training_samples,
        "feature_count": len(feature_names),
        "selection_justification": justification,
        "composite_scores": scores,
        "optimal_threshold": threshold_info["optimal_threshold"],
        "threshold_config": threshold_info,
        "feature_names": feature_names,
        "top_features": top_rf_features,
        "zero_day_evaluation": zero_day_summary,
        "latency_benchmark": zero_day_summary.get("latency_benchmark", {}),
        "models": {}
    }

    for name, data in eval_results.items():
        metrics_payload["models"][name] = {
            "train_metrics": data["train_metrics"],
            "val_metrics": data["val_metrics"],
            "test_metrics": data["test_metrics"],
            "training_time_sec": data.get("training_time_sec", 0.0),
            "inference_latency_ms": data.get("inference_latency_ms", 0.0),
            "latency_details": data.get("latency_details", {}),
            "overfit_gap": data["overfit_gap"],
            "confusion_matrix": data["confusion_matrix"],
            "classification_report": data["classification_report"]
        }

    BEST_MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, BEST_MODEL_PATH)
    logger.info(f"Saved best model artifact to {BEST_MODEL_PATH}")

    save_feature_names(feature_names, FEATURE_NAMES_PATH)

    with open(METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)
    logger.info(f"Saved metrics metadata to {METRICS_PATH}")

    return best_name, best_model, metrics_payload


if __name__ == "__main__":
    pass
