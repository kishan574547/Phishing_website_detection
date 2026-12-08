"""
SQLite persistence helper for PhishShield Plus (plus/plus_data.db).
Strictly isolated from backend/phishing_history.db.
"""
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from plus.config_plus import PLUS_DB_PATH


def get_plus_db_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Open a connection to plus_data.db with Row factory enabled."""
    target = Path(db_path or PLUS_DB_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target))
    conn.row_factory = sqlite3.Row
    return conn


def init_plus_db(db_path: Optional[Path] = None) -> None:
    """Initialize isolated PhishShield Plus tables."""
    conn = get_plus_db_connection(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS trainer_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                total_questions INTEGER NOT NULL,
                correct_count INTEGER NOT NULL,
                score_pct REAL NOT NULL,
                weakest_category TEXT NOT NULL,
                breakdown_json TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def save_trainer_attempt(
    session_id: str,
    total_questions: int,
    correct_count: int,
    score_pct: float,
    weakest_category: str,
    breakdown_json: str,
    db_path: Optional[Path] = None,
) -> int:
    """Store an awareness trainer session result in plus_data.db."""
    init_plus_db(db_path)
    conn = get_plus_db_connection(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO trainer_attempts
            (session_id, total_questions, correct_count, score_pct, weakest_category, breakdown_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (session_id, total_questions, correct_count, score_pct, weakest_category, breakdown_json),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def fetch_trainer_history(limit: int = 20, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return recent awareness trainer sessions from plus_data.db."""
    init_plus_db(db_path)
    conn = get_plus_db_connection(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, session_id, total_questions, correct_count, score_pct, weakest_category, breakdown_json, created_at
            FROM trainer_attempts
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()
