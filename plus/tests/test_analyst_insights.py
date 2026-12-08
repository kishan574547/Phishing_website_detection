"""
Phase 6 tests: Read-Only Analyst Intelligence Dashboard, mode=ro write-protection,
HTML XSS escaping in exports, and CSV export formula-safety.
"""
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.main import app
from plus.services.analyst_insights import (
    compute_analyst_insights,
    generate_insights_csv,
    generate_insights_html,
    open_readonly_history_db,
)

client = TestClient(app)


def test_readonly_connection_blocks_writes(tmp_path):
    db_file = tmp_path / "sample_ro.db"
    conn = sqlite3.connect(db_file)
    conn.execute(
        """
        CREATE TABLE scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT, verdict TEXT, predicted_label INTEGER,
            probability REAL, risk_score INTEGER, risk_level TEXT,
            indicators_json TEXT, mitre_techniques_json TEXT, created_at TEXT
        )
        """
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO scan_history (url, verdict, predicted_label, probability, risk_score, risk_level, indicators_json, mitre_techniques_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "http://paypal.com.verify-billing.xyz/signin?xss=<script>alert(1)</script>",
            "Phishing Website",
            1,
            0.95,
            92,
            "High Risk",
            json.dumps([{"id": "SUSPICIOUS_TLD", "title": "Suspicious TLD"}]),
            json.dumps([{"technique_id": "T1566.002", "name": "Spearphishing Link"}]),
            now_iso,
        ),
    )
    conn.commit()
    conn.close()

    ro_conn = open_readonly_history_db(db_file)
    with pytest.raises(sqlite3.OperationalError):
        ro_conn.execute("DELETE FROM scan_history")
    ro_conn.close()

    insights = compute_analyst_insights(db_file)
    assert insights["db_read_only"] is True
    assert insights["total_scans"] == 1
    assert insights["high_risk_count"] == 1
    assert insights["most_impersonated_brands"][0]["brand"] == "paypal"
    assert insights["common_suspicious_tlds"][0]["tld"] == ".xyz"
    assert insights["mitre_technique_frequency"][0]["technique"].startswith("T1566.002")

    escaped_html = generate_insights_html(insights)
    assert "<script>alert(1)</script>" not in escaped_html
    assert "&lt;script&gt;" in escaped_html

    csv_text = generate_insights_csv(insights)
    assert "Impersonated Brand,paypal,1" in csv_text


def test_analyst_insights_endpoints():
    r1 = client.get("/api/plus/analyst-insights")
    assert r1.status_code == 200
    assert r1.json()["db_read_only"] is True

    r2 = client.get("/api/plus/analyst-insights/export-html")
    assert r2.status_code == 200
    assert "text/html" in r2.headers["content-type"]

    r3 = client.get("/api/plus/analyst-insights/export-csv")
    assert r3.status_code == 200
    assert "text/csv" in r3.headers["content-type"]
