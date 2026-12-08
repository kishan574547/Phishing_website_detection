"""
Service layer for Report Fraud official reporting channels and evidence summary formatting.
Reads plus/data/report_channels.json offline; never sends external requests or writes DB state.
"""
import html
import json
from pathlib import Path
from typing import Any, Dict, List

from plus.config_plus import PLUS_DATA_DIR


REPORT_CHANNELS_PATH: Path = PLUS_DATA_DIR / "report_channels.json"


def load_report_channels() -> Dict[str, Any]:
    """Load and return official government reporting channel directory from JSON."""
    with open(REPORT_CHANNELS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def build_evidence_summary(scan: Dict[str, Any]) -> str:
    """
    Build a sanitized, HTML-escaped plain-text evidence summary containing ONLY
    data from the supplied scan record.
    """
    if not isinstance(scan, dict):
        return "No scan evidence selected."

    raw_input = scan.get("url") or scan.get("message_text") or ""
    verdict = scan.get("verdict") or scan.get("message_risk_verdict") or "Unknown"
    score = scan.get("risk_score") if scan.get("risk_score") is not None else scan.get("composite_risk_score")
    risk_level = scan.get("risk_level") or ""
    scan_time = scan.get("timestamp") or scan.get("created_at") or ""

    indicators: List[str] = []
    for ind in scan.get("indicators") or []:
        if isinstance(ind, dict):
            text = ind.get("title") or ind.get("description") or ind.get("id")
            if text:
                indicators.append(html.escape(str(text), quote=True))
        elif ind:
            indicators.append(html.escape(str(ind), quote=True))
    if not indicators and scan.get("detected_keywords"):
        indicators = [html.escape(str(k), quote=True) for k in scan.get("detected_keywords", [])[:5]]

    lines = ["PhishShield Scan Evidence Summary"]
    if raw_input:
        lines.append(f"Scanned Input: {html.escape(str(raw_input), quote=True)}")
    lines.append(f"Verdict: {html.escape(str(verdict), quote=True)}")
    if score is not None:
        score_line = f"Risk Score: {int(round(float(score)))}/100"
        if risk_level:
            score_line += f" ({html.escape(str(risk_level), quote=True)})"
        lines.append(score_line)
    if indicators:
        lines.append("Top Indicators: " + "; ".join(indicators[:5]))
    if scan_time:
        lines.append(f"Scan Time: {html.escape(str(scan_time), quote=True)}")

    return "\n".join(lines)
