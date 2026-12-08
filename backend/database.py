"""
SQLite Database Persistence Layer for Phishing Detection Audits and Monitoring.
Tracks past scans, user feedback, and false positive / false negative reports.
"""
import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional
import sys

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.config import DATABASE_PATH, MODELS_DIR
from src.utils.logger import get_logger

logger = get_logger("database")

def get_db_connection() -> sqlite3.Connection:
    """Creates a database connection with dict-like row access."""
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db() -> None:
    """Initializes the database schema and runs additive safe migrations."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL,
        verdict TEXT NOT NULL,
        predicted_label INTEGER NOT NULL,
        probability REAL NOT NULL,
        risk_score INTEGER NOT NULL,
        risk_level TEXT NOT NULL,
        indicators_json TEXT,
        warning_json TEXT,
        features_json TEXT,
        threshold_applied REAL DEFAULT 0.45,
        top_contributing_features_json TEXT,
        mitre_techniques_json TEXT,
        social_engineering_principles_json TEXT,
        feedback_label INTEGER DEFAULT NULL,
        is_corrected INTEGER DEFAULT 0,
        created_at TEXT NOT NULL
    );
    """)

    # Safe additive migration for existing SQLite databases
    cursor.execute("PRAGMA table_info(scan_history)")
    existing_cols = {row[1] for row in cursor.fetchall()}
    migrations = [
        ("threshold_applied", "REAL DEFAULT 0.45"),
        ("top_contributing_features_json", "TEXT"),
        ("mitre_techniques_json", "TEXT"),
        ("social_engineering_principles_json", "TEXT"),
    ]
    for col_name, col_def in migrations:
        if col_name not in existing_cols:
            cursor.execute(f"ALTER TABLE scan_history ADD COLUMN {col_name} {col_def};")

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scan_created ON scan_history(created_at);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scan_url ON scan_history(url);")
    conn.commit()
    conn.close()
    logger.info(f"Database initialized at {DATABASE_PATH}")

def insert_scan_record(record: Dict[str, Any]) -> int:
    """Inserts a completed URL analysis into persistent storage."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO scan_history (
            url, verdict, predicted_label, probability, risk_score,
            risk_level, indicators_json, warning_json, features_json,
            threshold_applied, top_contributing_features_json,
            mitre_techniques_json, social_engineering_principles_json,
            created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        record["url"],
        record["verdict"],
        record["label"],
        record["probability"],
        record["risk_score"],
        record["risk_level"],
        json.dumps(record.get("indicators", [])),
        json.dumps(record.get("warning", {})),
        json.dumps(record.get("features", {})),
        float(record.get("threshold_applied", 0.45)),
        json.dumps(record.get("top_contributing_features", [])),
        json.dumps(record.get("mitre_techniques", [])),
        json.dumps(record.get("social_engineering_principles", [])),
        record.get("timestamp", datetime.now(timezone.utc).isoformat())
    ))
    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return scan_id

def record_feedback(analysis_id: int, correct_label: int) -> bool:
    """Updates an existing scan with ground-truth user feedback (0 for legit, 1 for phish)."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE scan_history
        SET feedback_label = ?, is_corrected = 1
        WHERE id = ?
    """, (correct_label, analysis_id))
    rows_affected = cursor.rowcount
    conn.commit()
    conn.close()
    return rows_affected > 0

def fetch_history(limit: int = 100, search: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves past scans with optional URL substring filtering."""
    conn = get_db_connection()
    cursor = conn.cursor()
    if search:
        query = """
            SELECT * FROM scan_history
            WHERE url LIKE ?
            ORDER BY id DESC LIMIT ?
        """
        cursor.execute(query, (f"%{search}%", limit))
    else:
        query = "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?"
        cursor.execute(query, (limit,))
    
    rows = cursor.fetchall()
    conn.close()

    results = []
    for r in rows:
        row_keys = r.keys()
        results.append({
            "id": r["id"],
            "url": r["url"],
            "verdict": r["verdict"],
            "predicted_label": r["predicted_label"],
            "probability": r["probability"],
            "risk_score": r["risk_score"],
            "risk_level": r["risk_level"],
            "threshold_applied": r["threshold_applied"] if "threshold_applied" in row_keys and r["threshold_applied"] is not None else 0.45,
            "indicators": json.loads(r["indicators_json"]) if r["indicators_json"] else [],
            "warning": json.loads(r["warning_json"]) if r["warning_json"] else {},
            "top_contributing_features": json.loads(r["top_contributing_features_json"]) if "top_contributing_features_json" in row_keys and r["top_contributing_features_json"] else [],
            "mitre_techniques": json.loads(r["mitre_techniques_json"]) if "mitre_techniques_json" in row_keys and r["mitre_techniques_json"] else [],
            "social_engineering_principles": json.loads(r["social_engineering_principles_json"]) if "social_engineering_principles_json" in row_keys and r["social_engineering_principles_json"] else [],
            "feedback_label": r["feedback_label"],
            "is_corrected": bool(r["is_corrected"]),
            "created_at": r["created_at"]
        })
    return results

def get_monitoring_metrics() -> Dict[str, Any]:
    """
    Computes real-time telemetry metrics:
    - Total scans
    - False positives (predicted 1, actual 0)
    - False negatives (predicted 0, actual 1)
    - False positive & negative rates
    - Risk level distribution
    - Most frequent threat indicators
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    # Total scans
    cursor.execute("SELECT COUNT(*) FROM scan_history")
    total_scans = cursor.fetchone()[0]

    # Feedback counts
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE is_corrected = 1")
    total_feedback = cursor.fetchone()[0]

    # False Positives: Model predicted 1 (Phish), but user confirmed 0 (Legit)
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE predicted_label = 1 AND feedback_label = 0")
    fp_count = cursor.fetchone()[0]

    # False Negatives: Model predicted 0 (Legit), but user confirmed 1 (Phish)
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE predicted_label = 0 AND feedback_label = 1")
    fn_count = cursor.fetchone()[0]

    # True Positives & True Negatives from feedback
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE predicted_label = 1 AND feedback_label = 1")
    tp_count = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE predicted_label = 0 AND feedback_label = 0")
    tn_count = cursor.fetchone()[0]

    # Rates
    fpr = round((fp_count / (fp_count + tn_count)) * 100, 2) if (fp_count + tn_count) > 0 else 0.0
    fnr = round((fn_count / (fn_count + tp_count)) * 100, 2) if (fn_count + tp_count) > 0 else 0.0

    # Risk level counts
    cursor.execute("SELECT risk_level, COUNT(*) FROM scan_history GROUP BY risk_level")
    risk_dist = dict(cursor.fetchall())

    # Frequency of indicators & recent feature vectors for drift computation
    cursor.execute("SELECT indicators_json FROM scan_history WHERE indicators_json IS NOT NULL")
    all_inds_rows = cursor.fetchall()

    cursor.execute("SELECT features_json FROM scan_history WHERE features_json IS NOT NULL ORDER BY id DESC LIMIT 100")
    recent_feat_rows = cursor.fetchall()
    conn.close()

    ind_counts: Dict[str, int] = {}
    for r in all_inds_rows:
        try:
            inds = json.loads(r[0])
            for item in inds:
                name = item.get("name", "Unknown Indicator")
                ind_counts[name] = ind_counts.get(name, 0) + 1
        except Exception:
            continue

    sorted_inds = sorted([{"name": k, "count": v} for k, v in ind_counts.items()], key=lambda x: x["count"], reverse=True)[:8]

    drift_report = compute_feature_drift(recent_feat_rows)

    return {
        "total_scans": total_scans,
        "total_feedback_submissions": total_feedback,
        "false_positives": fp_count,
        "false_negatives": fn_count,
        "true_positives": tp_count,
        "true_negatives": tn_count,
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "risk_distribution": {
            "LOW": risk_dist.get("LOW", 0),
            "MEDIUM": risk_dist.get("MEDIUM", 0),
            "HIGH": risk_dist.get("HIGH", 0)
        },
        "top_indicators": sorted_inds,
        "drift_status": drift_report["drift_status"],
        "drift_sample_count": drift_report["sample_count"],
        "top_drifting_features": drift_report["top_drifting_features"],
    }


def compute_feature_drift(recent_feat_rows: list) -> Dict[str, Any]:
    """
    Compares recent scan feature distributions against training baseline statistics
    (normalized mean z-shift per feature) to detect covariate drift.
    """
    stats_path = MODELS_DIR / "feature_stats.json"
    if not stats_path.exists() or not recent_feat_rows:
        return {
            "drift_status": "INSUFFICIENT_DATA",
            "sample_count": len(recent_feat_rows),
            "top_drifting_features": [],
        }

    try:
        with open(stats_path, "r", encoding="utf-8") as f:
            stats = json.load(f)
    except Exception:
        return {"drift_status": "UNAVAILABLE", "sample_count": 0, "top_drifting_features": []}

    means = stats.get("means", {})
    stds = stats.get("stds", {})

    accum: Dict[str, List[float]] = {k: [] for k in means}
    parsed_count = 0
    for row in recent_feat_rows:
        try:
            fdict = json.loads(row[0])
            if isinstance(fdict, dict):
                parsed_count += 1
                for k in means:
                    if k in fdict and fdict[k] is not None:
                        accum[k].append(float(fdict[k]))
        except Exception:
            continue

    if parsed_count == 0:
        return {"drift_status": "INSUFFICIENT_DATA", "sample_count": 0, "top_drifting_features": []}

    drift_items = []
    for k, vals in accum.items():
        if not vals:
            continue
        recent_mean = sum(vals) / len(vals)
        train_mean = float(means.get(k, 0.0))
        train_std = max(float(stds.get(k, 1.0)), 1e-3)
        z_shift = abs(recent_mean - train_mean) / train_std
        severity = "HIGH" if z_shift >= 1.5 else "MEDIUM" if z_shift >= 0.75 else "LOW"
        drift_items.append({
            "feature": k,
            "train_mean": round(train_mean, 4),
            "recent_mean": round(recent_mean, 4),
            "z_shift": round(z_shift, 4),
            "status": severity,
        })

    drift_items.sort(key=lambda x: x["z_shift"], reverse=True)
    top_drift = drift_items[:6]
    max_z = top_drift[0]["z_shift"] if top_drift else 0.0
    overall = "HIGH_DRIFT" if max_z >= 1.5 else "MODERATE_DRIFT" if max_z >= 0.75 else "NORMAL"

    return {
        "drift_status": overall,
        "sample_count": parsed_count,
        "top_drifting_features": top_drift,
    }

# Initialize schema on module import
init_db()
