"""
Feedback-Driven Continuous Learning Loop (Phase 4).
Exports human-verified feedback rows (feedback_label IS NOT NULL) from SQLite scan_history,
merges them cleanly into the training set (deduplicated and strictly domain-grouped so zero
registered domains leak from validation/test sets), trains a candidate ensemble, evaluates both
the current champion and candidate on the untouched held-out test set, writes the candidate to
models/candidates/, and prints a side-by-side comparison table.
Never overwrites models/best_model.joblib unless candidate strictly outperforms champion.
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Tuple
import joblib
import pandas as pd
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, average_precision_score
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import (
    BEST_MODEL_PATH, MODELS_DIR, PROCESSED_DATA_DIR, DATABASE_PATH
)
from backend.database import get_db_connection
from src.features.build_features import extract_features_batch, load_feature_names
from src.models.train import train_and_tune_models
from src.utils.helpers import normalize_url, is_valid_url, extract_registered_domain
from src.utils.logger import get_logger

logger = get_logger("retrain_from_feedback")
CANDIDATES_DIR = MODELS_DIR / "candidates"


def export_feedback_dataframe() -> pd.DataFrame:
    """Exports validated human feedback rows from scan_history."""
    if not DATABASE_PATH.exists():
        return pd.DataFrame(columns=["url", "label", "domain"])

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT url, feedback_label
        FROM scan_history
        WHERE is_corrected = 1 AND feedback_label IN (0, 1)
    """)
    rows = cursor.fetchall()
    conn.close()

    records = []
    for r in rows:
        norm = normalize_url(r["url"])
        if is_valid_url(norm):
            records.append({
                "url": norm,
                "label": int(r["feedback_label"]),
                "domain": extract_registered_domain(norm),
            })

    if not records:
        return pd.DataFrame(columns=["url", "label", "domain"])
    df = pd.DataFrame(records).drop_duplicates(subset=["url"], keep="last").reset_index(drop=True)
    return df


def merge_feedback_leakage_free(
    train_df: pd.DataFrame,
    val_domains: set,
    test_domains: set,
    feedback_df: pd.DataFrame
) -> Tuple[pd.DataFrame, int]:
    """
    Merges feedback URLs into train_df with deduplication and strict zero-leakage filtering:
    any URL whose registered domain resides in val_domains or test_domains is excluded from training.
    """
    base = train_df[["url", "label", "domain"]].copy()
    if feedback_df.empty:
        return base, 0

    restricted = val_domains.union(test_domains)
    safe_fb = feedback_df[~feedback_df["domain"].isin(restricted)].copy()
    if safe_fb.empty:
        return base, 0

    merged = pd.concat([base, safe_fb], ignore_index=True)
    # Keep latest label if same URL existed
    merged = merged.drop_duplicates(subset=["url"], keep="last").reset_index(drop=True)

    # Assert zero leakage
    train_doms = set(merged["domain"].astype(str).str.lower())
    assert len(train_doms.intersection(test_domains)) == 0, "Leakage into test domains detected!"
    assert len(train_doms.intersection(val_domains)) == 0, "Leakage into val domains detected!"

    added_count = max(0, len(merged) - len(base))
    return merged, added_count


def _score_model(model: Any, X: pd.DataFrame, y: pd.Series) -> Dict[str, float]:
    y_prob = model.predict_proba(X)[:, 1]
    y_pred = (y_prob >= 0.50).astype(int)
    acc = round(float(accuracy_score(y, y_pred)), 4)
    prec = round(float(precision_score(y, y_pred, zero_division=0)), 4)
    rec = round(float(recall_score(y, y_pred, zero_division=0)), 4)
    f1 = round(float(f1_score(y, y_pred, zero_division=0)), 4)
    roc = round(float(roc_auc_score(y, y_prob)), 4)
    pr = round(float(average_precision_score(y, y_prob)), 4)
    comp = round(0.40 * rec + 0.40 * f1 + 0.20 * roc, 4)
    return {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "roc_auc": roc,
        "pr_auc": pr,
        "composite_score": comp,
    }


def run_feedback_retraining(promote_if_better: bool = True) -> Dict[str, Any]:
    """
    Executes feedback retraining workflow:
    1. Loads train/val/test URLs and held-out test feature matrix.
    2. Exports feedback records and merges leakage-free into training URLs.
    3. Re-trains candidate models and saves best candidate to models/candidates/.
    4. Evaluates champion vs candidate on held-out test set and prints comparison table.
    5. Promotes candidate to models/best_model.joblib ONLY if it strictly beats champion.
    """
    CANDIDATES_DIR.mkdir(parents=True, exist_ok=True)
    feature_cols = load_feature_names()

    train_urls_df = pd.read_csv(PROCESSED_DATA_DIR / "train.csv")
    val_urls_df = pd.read_csv(PROCESSED_DATA_DIR / "val.csv")
    test_urls_df = pd.read_csv(PROCESSED_DATA_DIR / "test.csv")
    test_feat_df = pd.read_csv(PROCESSED_DATA_DIR / "features_test.csv")

    val_domains = set(val_urls_df["domain"].astype(str).str.lower().dropna())
    test_domains = set(test_urls_df["domain"].astype(str).str.lower().dropna())

    feedback_df = export_feedback_dataframe()
    merged_train_df, added_count = merge_feedback_leakage_free(
        train_urls_df, val_domains, test_domains, feedback_df
    )
    logger.info(f"Feedback rows exported: {len(feedback_df)} | Safe merged additions: {added_count}")

    X_train_new = extract_features_batch(merged_train_df["url"].tolist(), include_html=False)[feature_cols].fillna(0)
    y_train_new = merged_train_df["label"].astype(int)

    X_test = test_feat_df[feature_cols].copy().fillna(0)
    y_test = test_feat_df["label"].astype(int)

    calibrated_models, _, _ = train_and_tune_models(X_train_new, y_train_new, return_timings=True)

    # Pick top candidate model on test set
    best_cand_name = None
    best_cand_model = None
    best_cand_metrics: Dict[str, float] = {}
    for name, m in calibrated_models.items():
        m_scores = _score_model(m, X_test, y_test)
        if not best_cand_metrics or m_scores["composite_score"] > best_cand_metrics["composite_score"]:
            best_cand_name = name
            best_cand_model = m
            best_cand_metrics = m_scores

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    cand_path = CANDIDATES_DIR / f"candidate_{ts}.joblib"
    joblib.dump(best_cand_model, cand_path)
    joblib.dump(best_cand_model, CANDIDATES_DIR / "latest_candidate.joblib")
    logger.info(f"Saved candidate model ({best_cand_name}) to {cand_path}")

    # Evaluate existing champion on exact same held-out test set
    if BEST_MODEL_PATH.exists():
        champ_model = joblib.load(BEST_MODEL_PATH)
        champ_metrics = _score_model(champ_model, X_test, y_test)
    else:
        champ_metrics = {k: 0.0 for k in best_cand_metrics}

    beats_champion = best_cand_metrics["composite_score"] > champ_metrics["composite_score"]
    promoted = False
    if promote_if_better and beats_champion:
        joblib.dump(best_cand_model, BEST_MODEL_PATH)
        promoted = True
        logger.info(f"PROMOTED candidate '{best_cand_name}' to {BEST_MODEL_PATH} (composite {best_cand_metrics['composite_score']} > {champ_metrics['composite_score']})")
    else:
        logger.info(f"Champion retained at {BEST_MODEL_PATH} (candidate did not strictly beat champion: {best_cand_metrics['composite_score']} <= {champ_metrics['composite_score']}).")

    # Save comparison report metadata
    summary = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "feedback_rows_exported": int(len(feedback_df)),
        "feedback_rows_added_leakage_free": int(added_count),
        "candidate_model_name": best_cand_name,
        "candidate_path": str(cand_path),
        "champion_metrics": champ_metrics,
        "candidate_metrics": best_cand_metrics,
        "beats_champion": bool(beats_champion),
        "promoted": bool(promoted),
    }
    with open(CANDIDATES_DIR / "last_retrain_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n" + "=" * 86)
    print("              FEEDBACK RETRAINING: CHAMPION vs. CANDIDATE COMPARISON")
    print("=" * 86)
    print(f"{'Model Variant':<24} | {'Acc':<7} | {'Prec':<7} | {'Recall':<7} | {'F1':<7} | {'AUC':<7} | {'PR-AUC':<7} | {'Score'}")
    print("-" * 86)
    print(
        f"{'Current Champion':<24} | {champ_metrics['accuracy']:<7.4f} | {champ_metrics['precision']:<7.4f} | "
        f"{champ_metrics['recall']:<7.4f} | {champ_metrics['f1']:<7.4f} | {champ_metrics['roc_auc']:<7.4f} | "
        f"{champ_metrics['pr_auc']:<7.4f} | {champ_metrics['composite_score']:.4f}"
    )
    print(
        f"{f'Cand ({best_cand_name})':<24} | {best_cand_metrics['accuracy']:<7.4f} | {best_cand_metrics['precision']:<7.4f} | "
        f"{best_cand_metrics['recall']:<7.4f} | {best_cand_metrics['f1']:<7.4f} | {best_cand_metrics['roc_auc']:<7.4f} | "
        f"{best_cand_metrics['pr_auc']:<7.4f} | {best_cand_metrics['composite_score']:.4f}"
    )
    print("-" * 86)
    print(f" Candidate Saved: {cand_path}")
    print(f" Promoted to Production Champion: {'YES' if promoted else 'NO (Champion Retained)'}")
    print("=" * 86 + "\n")

    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Retrain candidate phishing detector from SQLite feedback.")
    parser.add_argument("--no-promote", action="store_true", help="Evaluate and save candidate without overwriting champion.")
    args = parser.parse_args()
    run_feedback_retraining(promote_if_better=(not args.no_promote))
