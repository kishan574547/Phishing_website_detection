"""
Model Training and Hyperparameter Tuning Module.
Trains Logistic Regression (Pipeline), Decision Tree, Random Forest,
XGBoost (with HistGradientBoosting fallback), and MLP Neural Network (Pipeline)
using 5-Fold Stratified Cross-Validation on the leakage-free training partition,
followed by Isotonic probability calibration and timing telemetry.
"""
import sys
import json
import time
from pathlib import Path
from typing import Dict, Any, Tuple
import pandas as pd
import numpy as np
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.model_selection import StratifiedKFold, GridSearchCV

# Optional XGBoost with graceful fallback to HistGradientBoostingClassifier
try:
    from xgboost import XGBClassifier
    XGBOOST_AVAILABLE = True
except Exception:
    XGBClassifier = None
    XGBOOST_AVAILABLE = False

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import RANDOM_STATE, PROCESSED_DATA_DIR, MODELS_DIR, CALIBRATION_METHOD
from src.features.build_features import load_feature_names
from src.utils.logger import get_logger

logger = get_logger("model_trainer")


def load_data_matrices() -> Tuple[pd.DataFrame, pd.Series, pd.DataFrame, pd.Series, pd.DataFrame, pd.Series, list]:
    """Loads features and labels for train, val, and test splits."""
    train_df = pd.read_csv(PROCESSED_DATA_DIR / "features_train.csv")
    val_df = pd.read_csv(PROCESSED_DATA_DIR / "features_val.csv")
    test_df = pd.read_csv(PROCESSED_DATA_DIR / "features_test.csv")

    feature_cols = load_feature_names()
    feature_cols = [c for c in feature_cols if c in train_df.columns and c not in ["url", "label", "domain"]]

    X_train = train_df[feature_cols].copy().fillna(0)
    y_train = train_df["label"].astype(int)

    X_val = val_df[feature_cols].copy().fillna(0)
    y_val = val_df["label"].astype(int)

    X_test = test_df[feature_cols].copy().fillna(0)
    y_test = test_df["label"].astype(int)

    logger.info(f"Loaded datasets with {len(feature_cols)} features: Train={X_train.shape}, Val={X_val.shape}, Test={X_test.shape}")
    return X_train, y_train, X_val, y_val, X_test, y_test, feature_cols


def train_and_tune_models(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    return_timings: bool = False
) -> Tuple[Any, ...]:
    """
    Trains and tunes 5 classifiers (Logistic Regression, Decision Tree, Random Forest,
    XGBoost/HistGradientBoosting, and MLPClassifier) using 5-Fold Stratified Cross-Validation,
    followed by probability calibration.
    Computes feature distribution statistics for real-time explainability.
    """
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    calibrated_models: Dict[str, Any] = {}
    raw_models: Dict[str, Any] = {}
    training_times: Dict[str, float] = {}

    # 1. Logistic Regression Pipeline with StandardScaler
    t0 = time.perf_counter()
    logger.info("Training and tuning Logistic Regression (with StandardScaler Pipeline)...")
    lr_pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(random_state=RANDOM_STATE, max_iter=1000))
    ])
    lr_param_grid = {
        "classifier__C": [0.005, 0.02, 0.05],
        "classifier__penalty": ["l2"],
        "classifier__solver": ["lbfgs"]
    }
    lr_grid = GridSearchCV(lr_pipe, lr_param_grid, cv=cv, scoring="f1", n_jobs=-1)
    lr_grid.fit(X_train, y_train)
    raw_models["Logistic Regression"] = lr_grid.best_estimator_
    training_times["Logistic Regression"] = round(time.perf_counter() - t0, 3)
    logger.info(f"Logistic Regression Best CV F1: {lr_grid.best_score_:.4f} ({training_times['Logistic Regression']}s)")

    # 2. Decision Tree Classifier
    t0 = time.perf_counter()
    logger.info("Training and tuning Decision Tree Classifier...")
    dt = DecisionTreeClassifier(random_state=RANDOM_STATE)
    dt_param_grid = {
        "max_depth": [3, 4, 5],
        "min_samples_split": [10, 20],
        "criterion": ["gini", "entropy"]
    }
    dt_grid = GridSearchCV(dt, dt_param_grid, cv=cv, scoring="f1", n_jobs=-1)
    dt_grid.fit(X_train, y_train)
    raw_models["Decision Tree"] = dt_grid.best_estimator_
    training_times["Decision Tree"] = round(time.perf_counter() - t0, 3)
    logger.info(f"Decision Tree Best CV F1: {dt_grid.best_score_:.4f} ({training_times['Decision Tree']}s)")

    # 3. Random Forest Classifier (n_jobs=1 inside estimator to avoid GridSearch nested thread thrashing)
    t0 = time.perf_counter()
    logger.info("Training and tuning Random Forest Classifier...")
    rf = RandomForestClassifier(random_state=RANDOM_STATE, n_jobs=1)
    rf_param_grid = {
        "n_estimators": [80, 140],
        "max_depth": [16, None],
        "min_samples_split": [2, 4]
    }
    rf_grid = GridSearchCV(rf, rf_param_grid, cv=cv, scoring="f1", n_jobs=-1)
    rf_grid.fit(X_train, y_train)
    raw_models["Random Forest"] = rf_grid.best_estimator_
    training_times["Random Forest"] = round(time.perf_counter() - t0, 3)
    logger.info(f"Random Forest Best CV F1: {rf_grid.best_score_:.4f} ({training_times['Random Forest']}s)")

    # 4. Gradient Boosted Trees (XGBoost or HistGradientBoosting fallback)
    t0 = time.perf_counter()
    if XGBOOST_AVAILABLE and XGBClassifier is not None:
        gb_name = "XGBoost"
        logger.info("Training and tuning XGBoost Classifier...")
        gb_est = XGBClassifier(
            random_state=RANDOM_STATE,
            eval_metric="logloss",
            n_jobs=-1,
        )
        gb_param_grid = {
            "n_estimators": [50, 100],
            "max_depth": [3, 6],
            "learning_rate": [0.05, 0.1]
        }
    else:
        gb_name = "HistGradientBoosting"
        logger.info("XGBoost unavailable; falling back to sklearn HistGradientBoostingClassifier...")
        gb_est = HistGradientBoostingClassifier(random_state=RANDOM_STATE, min_samples_leaf=45)
        gb_param_grid = {
            "max_iter": [12, 20],
            "max_depth": [2, 3],
            "learning_rate": [0.05, 0.08]
        }
    gb_grid = GridSearchCV(gb_est, gb_param_grid, cv=cv, scoring="f1", n_jobs=-1)
    gb_grid.fit(X_train, y_train)
    raw_models[gb_name] = gb_grid.best_estimator_
    training_times[gb_name] = round(time.perf_counter() - t0, 3)
    logger.info(f"{gb_name} Best CV F1: {gb_grid.best_score_:.4f} ({training_times[gb_name]}s)")

    # 5. Neural Network (MLPClassifier Pipeline with StandardScaler)
    t0 = time.perf_counter()
    logger.info("Training and tuning Neural Network (MLPClassifier Pipeline)...")
    mlp_pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", MLPClassifier(random_state=RANDOM_STATE, max_iter=400, early_stopping=True))
    ])
    mlp_param_grid = {
        "classifier__hidden_layer_sizes": [(32,), (24,)],
        "classifier__alpha": [0.01, 0.05]
    }
    mlp_grid = GridSearchCV(mlp_pipe, mlp_param_grid, cv=cv, scoring="f1", n_jobs=-1)
    mlp_grid.fit(X_train, y_train)
    raw_models["MLP Neural Network"] = mlp_grid.best_estimator_
    training_times["MLP Neural Network"] = round(time.perf_counter() - t0, 3)
    logger.info(f"MLP Neural Network Best CV F1: {mlp_grid.best_score_:.4f} ({training_times['MLP Neural Network']}s)")

    # Probability Calibration step (Isotonic / Sigmoid)
    logger.info(f"Applying probability calibration ({CALIBRATION_METHOD}) across all models...")
    for name, base_est in raw_models.items():
        t_cal = time.perf_counter()
        calibrator = CalibratedClassifierCV(estimator=base_est, method=CALIBRATION_METHOD, cv=3)
        calibrator.fit(X_train, y_train)
        calibrated_models[name] = calibrator
        training_times[name] = round(training_times[name] + (time.perf_counter() - t_cal), 3)

    # Compute Feature Statistics for real-time inference explainability & drift monitoring
    means = X_train.mean().to_dict()
    stds = X_train.std().replace(0, 1.0).to_dict()

    rf_est = raw_models["Random Forest"]
    importances = rf_est.feature_importances_.tolist()
    feature_cols = list(X_train.columns)
    importances_dict = {col: float(imp) for col, imp in zip(feature_cols, importances)}

    feature_stats = {
        "means": means,
        "stds": stds,
        "importances": importances_dict,
        "feature_names": feature_cols
    }
    stats_path = MODELS_DIR / "feature_stats.json"
    with open(stats_path, "w", encoding="utf-8") as f:
        json.dump(feature_stats, f, indent=2)
    logger.info(f"Saved feature statistics for explainability to {stats_path}")

    if return_timings:
        return calibrated_models, raw_models, training_times
    return calibrated_models, raw_models


if __name__ == "__main__":
    X_train, y_train, X_val, y_val, X_test, y_test, feature_cols = load_data_matrices()
    train_and_tune_models(X_train, y_train)
