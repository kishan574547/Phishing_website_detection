"""
Phase 6: Analyst Intelligence Dashboard Service.
Reads the existing scan_history database strictly through a READ-ONLY sqlite
connection (`?mode=ro` URI). Never writes to backend/phishing_history.db.
"""
import csv
import html
import io
import json
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import tldextract

from src.config import SUSPICIOUS_TLDS, TARGETED_BRANDS
from src.risk.threat_mapping import map_indicators_to_frameworks
from plus.config_plus import EXISTING_HISTORY_DB_PATH


_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_TRACKED_BRANDS = sorted(set(TARGETED_BRANDS + ["sbi", "hdfc", "icici", "axis", "paytm", "phonepe"]))


def open_readonly_history_db(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Open scan_history strictly via SQLite ?mode=ro URI."""
    target = Path(db_path or EXISTING_HISTORY_DB_PATH).resolve()
    uri = f"file:{target.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _parse_json_list(raw: Optional[str]) -> List[Any]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def compute_analyst_insights(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Compute cross-scan intelligence metrics via a read-only SQLite connection."""
    target = Path(db_path or EXISTING_HISTORY_DB_PATH).resolve()
    if not target.exists():
        return {
            "db_read_only": True,
            "total_scans": 0,
            "high_risk_count": 0,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "security_posture_score_7d": 100,
            "posture_rating": "No Telemetry Yet",
            "most_impersonated_brands": [],
            "common_suspicious_tlds": [],
            "scans_per_day_trend": [],
            "top_indicators": [],
            "mitre_technique_frequency": [],
            "latest_high_risk": [],
        }

    conn = open_readonly_history_db(target)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type='table' AND name='scan_history'
            """
        )
        if not cur.fetchone():
            rows = []
        else:
            cur.execute("PRAGMA table_info(scan_history)")
            cols = {r[1] for r in cur.fetchall()}
            mitre_col = "mitre_techniques_json" if "mitre_techniques_json" in cols else "NULL AS mitre_techniques_json"
            cur.execute(
                f"""
                SELECT id, url, verdict, predicted_label, risk_score, risk_level,
                       indicators_json, {mitre_col}, created_at
                FROM scan_history
                ORDER BY id DESC
                """
            )
            rows = cur.fetchall()
    finally:
        conn.close()

    brand_counter: Counter = Counter()
    tld_counter: Counter = Counter()
    indicator_counter: Counter = Counter()
    mitre_counter: Counter = Counter()
    daily_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"date": "", "total_scans": 0, "high_risk_scans": 0})
    latest_high_risk: List[Dict[str, Any]] = []

    high_count = 0
    med_count = 0
    low_count = 0

    cutoff_7d = datetime.now(timezone.utc) - timedelta(days=7)
    recent_7d_scores: List[float] = []
    recent_7d_high = 0

    for row in rows:
        url = str(row["url"] or "")
        risk_score = int(row["risk_score"] or 0)
        risk_level = str(row["risk_level"] or "Low Risk")
        pred_label = int(row["predicted_label"] or 0)
        created_at = str(row["created_at"] or "")

        is_high = risk_score >= 67 or pred_label == 1
        if risk_score >= 67:
            high_count += 1
        elif risk_score >= 34:
            med_count += 1
        else:
            low_count += 1

        if is_high and len(latest_high_risk) < 10:
            latest_high_risk.append(
                {
                    "id": row["id"],
                    "url": url,
                    "verdict": row["verdict"],
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "created_at": created_at,
                }
            )

        # Scans per day trend
        day_key = created_at[:10] if len(created_at) >= 10 else "Unknown"
        daily_stats[day_key]["date"] = day_key
        daily_stats[day_key]["total_scans"] += 1
        if is_high:
            daily_stats[day_key]["high_risk_scans"] += 1

        # 7-day Security Posture cohort
        try:
            ts = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if ts >= cutoff_7d:
                recent_7d_scores.append(risk_score)
                if is_high:
                    recent_7d_high += 1
        except Exception:
            pass

        # TLD frequency (flag suspicious or phishing TLDs prominently)
        ext = _EXTRACTOR(url)
        suffix = (ext.suffix or "").lower()
        if suffix and (is_high or suffix in SUSPICIOUS_TLDS):
            tld_counter[f".{suffix}"] += 1

        # Brand mentions in suspicious/phishing URLs
        lower_url = url.lower()
        if is_high:
            for b in _TRACKED_BRANDS:
                if b in lower_url:
                    brand_counter[b] += 1

        # Indicators & MITRE frequency
        indicators = _parse_json_list(row["indicators_json"])
        for ind in indicators:
            if isinstance(ind, dict):
                ind_label = ind.get("id") or ind.get("title") or "UNKNOWN_INDICATOR"
                indicator_counter[str(ind_label)] += 1

        mitre_list = _parse_json_list(row["mitre_techniques_json"])
        if not mitre_list and indicators:
            mitre_list = map_indicators_to_frameworks(indicators).get("mitre_techniques", [])
        for mt in mitre_list:
            if isinstance(mt, dict):
                tid = mt.get("technique_id") or ""
                tname = mt.get("name") or ""
                key = f"{tid}: {tname}".strip(": ") if tid or tname else ""
                if key:
                    mitre_counter[key] += 1
            elif isinstance(mt, str) and mt.strip():
                mitre_counter[mt.strip()] += 1

    # Compute 7-day Security Posture Score (0-100, higher = safer/better posture)
    if recent_7d_scores:
        avg_risk = sum(recent_7d_scores) / len(recent_7d_scores)
        high_ratio = recent_7d_high / len(recent_7d_scores)
        posture_score = max(0, min(100, int(round(100.0 - (0.70 * avg_risk + 30.0 * high_ratio)))))
    else:
        posture_score = 100

    if posture_score >= 75:
        posture_rating = "Strong Posture"
    elif posture_score >= 45:
        posture_rating = "Guarded Exposure"
    else:
        posture_rating = "Elevated Threat Exposure"

    trend_sorted = sorted(daily_stats.values(), key=lambda d: d["date"])[-14:]

    return {
        "db_read_only": True,
        "total_scans": len(rows),
        "high_risk_count": high_count,
        "medium_risk_count": med_count,
        "low_risk_count": low_count,
        "security_posture_score_7d": posture_score,
        "posture_rating": posture_rating,
        "most_impersonated_brands": [{"brand": k, "count": v} for k, v in brand_counter.most_common(10)],
        "common_suspicious_tlds": [{"tld": k, "count": v} for k, v in tld_counter.most_common(10)],
        "scans_per_day_trend": trend_sorted,
        "top_indicators": [{"indicator": k, "count": v} for k, v in indicator_counter.most_common(10)],
        "mitre_technique_frequency": [{"technique": k, "count": v} for k, v in mitre_counter.most_common(10)],
        "latest_high_risk": latest_high_risk,
    }


def _csv_safe(val: Any) -> str:
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def generate_insights_html(insights: Dict[str, Any]) -> str:
    """Render an HTML-escaped printable Analyst Intelligence summary report."""
    brands_rows = "".join(
        f"<tr><td>{html.escape(b['brand'], quote=True)}</td><td>{int(b['count'])}</td></tr>"
        for b in insights.get("most_impersonated_brands", [])
    ) or "<tr><td colspan='2'>No impersonated brand hits recorded</td></tr>"

    tlds_rows = "".join(
        f"<tr><td>{html.escape(t['tld'], quote=True)}</td><td>{int(t['count'])}</td></tr>"
        for t in insights.get("common_suspicious_tlds", [])
    ) or "<tr><td colspan='2'>No suspicious TLDs recorded</td></tr>"

    mitre_rows = "".join(
        f"<tr><td>{html.escape(m['technique'], quote=True)}</td><td>{int(m['count'])}</td></tr>"
        for m in insights.get("mitre_technique_frequency", [])
    ) or "<tr><td colspan='2'>No MITRE mappings recorded</td></tr>"

    high_risk_rows = "".join(
        f"<tr><td>{int(item['id'])}</td><td>{html.escape(str(item['url']), quote=True)}</td>"
        f"<td>{int(item['risk_score'])}/100</td><td>{html.escape(str(item['created_at']), quote=True)}</td></tr>"
        for item in insights.get("latest_high_risk", [])
    ) or "<tr><td colspan='4'>No high-risk items recorded</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>PhishShield Plus — Analyst Intelligence Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }}
  h1 {{ margin-bottom: 4px; }}
  .meta {{ color: #475569; font-size: 13px; margin-bottom: 24px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }}
  .kpi small {{ color: #64748b; text-transform: uppercase; font-size: 11px; font-weight: 700; }}
  .kpi strong {{ display: block; font-size: 22px; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 22px; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; word-break: break-all; }}
  th {{ background: #f1f5f9; }}
</style>
</head>
<body>
  <h1>PhishShield Plus — SOC Analyst Intelligence Report</h1>
  <div class="meta">Read-Only Telemetry Snapshot (mode=ro) • Posture Rating: {html.escape(str(insights.get('posture_rating', '')), quote=True)}</div>

  <div class="kpis">
    <div class="kpi"><small>7-Day Posture Score</small><strong>{int(insights.get('security_posture_score_7d', 0))}/100</strong></div>
    <div class="kpi"><small>Total Scans</small><strong>{int(insights.get('total_scans', 0))}</strong></div>
    <div class="kpi"><small>High Risk</small><strong>{int(insights.get('high_risk_count', 0))}</strong></div>
    <div class="kpi"><small>Low Risk</small><strong>{int(insights.get('low_risk_count', 0))}</strong></div>
  </div>

  <h2>Most-Impersonated Brands</h2>
  <table><thead><tr><th>Brand</th><th>Detections</th></tr></thead><tbody>{brands_rows}</tbody></table>

  <h2>Common Suspicious TLDs</h2>
  <table><thead><tr><th>TLD</th><th>Occurrences</th></tr></thead><tbody>{tlds_rows}</tbody></table>

  <h2>MITRE ATT&amp;CK Frequency</h2>
  <table><thead><tr><th>Technique</th><th>Count</th></tr></thead><tbody>{mitre_rows}</tbody></table>

  <h2>Latest High-Risk Incidents</h2>
  <table><thead><tr><th>ID</th><th>URL</th><th>Risk Score</th><th>Timestamp</th></tr></thead><tbody>{high_risk_rows}</tbody></table>
</body>
</html>"""


def generate_insights_csv(insights: Dict[str, Any]) -> str:
    """Serialize analyst insights and latest high-risk items into formula-safe CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Section", "Metric/Key", "Value", "Extra"])
    writer.writerow(["Summary", "7-Day Security Posture Score", insights.get("security_posture_score_7d", 0), _csv_safe(insights.get("posture_rating", ""))])
    writer.writerow(["Summary", "Total Scans", insights.get("total_scans", 0), ""])
    writer.writerow(["Summary", "High Risk Count", insights.get("high_risk_count", 0), ""])

    for b in insights.get("most_impersonated_brands", []):
        writer.writerow(["Impersonated Brand", _csv_safe(b["brand"]), b["count"], ""])
    for t in insights.get("common_suspicious_tlds", []):
        writer.writerow(["Suspicious TLD", _csv_safe(t["tld"]), t["count"], ""])
    for m in insights.get("mitre_technique_frequency", []):
        writer.writerow(["MITRE Technique", _csv_safe(m["technique"]), m["count"], ""])
    for ind in insights.get("top_indicators", []):
        writer.writerow(["Top Indicator", _csv_safe(ind["indicator"]), ind["count"], ""])
    for item in insights.get("latest_high_risk", []):
        writer.writerow(["Latest High-Risk", _csv_safe(item["url"]), item["risk_score"], _csv_safe(item["created_at"])])

    return buf.getvalue()
