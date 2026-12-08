"""
Module 3 End-to-End Execution Script:
Executes full model training, 5-fold cross-validation tuning, test set evaluation,
diagnostic visualization, overfitting analysis, champion selection, and artifact serialization.
"""
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.models.train import load_data_matrices, train_and_tune_models
from src.models.evaluate import evaluate_all_models
from src.models.select_best import select_and_save_best_model
from src.utils.logger import get_logger

logger = get_logger("module_3_pipeline")

def run_module_3() -> None:
    logger.info("==================================================")
    logger.info("Starting MODULE 3: Machine Learning Detection Pipeline")
    logger.info("==================================================")

    # 1. Load data matrices
    X_train, y_train, X_val, y_val, X_test, y_test, feature_cols = load_data_matrices()

    # 2. Train & tune models (with probability calibration & timings)
    calibrated_models, raw_models, training_times = train_and_tune_models(X_train, y_train, return_timings=True)

    # 3. Evaluate models on test set, check overfitting, generate plots
    eval_results = evaluate_all_models(
        calibrated_models,
        X_train, y_train,
        X_val, y_val,
        X_test, y_test,
        feature_cols,
        training_times=training_times
    )

    # 4. Select champion model, optimize recall threshold, zero-day benchmark, save artifacts
    champion_name, champion_model, metrics = select_and_save_best_model(
        calibrated_models,
        eval_results,
        feature_cols,
        X_val=X_val,
        y_val=y_val,
        X_test=X_test,
        y_test=y_test,
        training_samples=len(X_train)
    )

    logger.info("==================================================")
    logger.info(f"MODULE 3 COMPLETED SUCCESSFULLY! Champion Model: {champion_name}")
    logger.info("Artifacts saved: models/best_model.joblib, models/metrics.json, reports/figures/*")
    logger.info("==================================================")

if __name__ == "__main__":
    run_module_3()
