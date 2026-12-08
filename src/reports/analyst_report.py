"""
Security Analyst Report Generator.
Exports self-contained, publication-ready security incident reports (HTML/PDF-printable)
documenting scan verdict, composite risk score, heuristic indicators,
mapped MITRE ATT&CK techniques, contributing model features, and SOC recommended actions.
All interpolated values are strictly HTML-escaped to prevent XSS.
"""
import html as html_lib
from datetime import datetime, timezone
from typing import Dict, Any, Optional


def _esc(value: Any) -> str:
    """Safely converts any value to a strictly HTML-escaped string."""
    if value is None:
        return ""
    return html_lib.escape(str(value), quote=True)


def generate_analyst_report_html(data: Dict[str, Any]) -> str:
    """
    Renders a responsive, cyber-themed Security Analyst Incident Report in HTML.
    Supports browser-native Save-as-PDF with print-optimized stylesheets.
    """
    url = _esc(data.get("url", "N/A"))
    verdict = _esc(data.get("verdict", "Unknown"))
    try:
        risk_score = int(data.get("risk_score", 0))
    except (TypeError, ValueError):
        risk_score = 0
    risk_level_raw = str(data.get("risk_level", "LOW")).upper()
    risk_level = _esc(risk_level_raw)
    try:
        prob = float(data.get("probability", 0.0))
    except (TypeError, ValueError):
        prob = 0.0
    try:
        threshold = float(data.get("threshold_applied", 0.45) or 0.45)
    except (TypeError, ValueError):
        threshold = 0.45

    indicators = data.get("indicators") or []
    mitre_techs = data.get("mitre_techniques") or []
    social_principles = data.get("social_engineering_principles") or []
    attack_tags = data.get("attack_technique_tags") or []
    top_features = data.get("top_contributing_features") or []
    warning = data.get("warning") or {}
    scan_id = _esc(data.get("id", "LIVE-SCAN"))
    timestamp = _esc(data.get("timestamp", datetime.now(timezone.utc).isoformat()))

    # Styling colors strictly from enum allowlist (never user input)
    badge_bg = "#dc2626" if risk_level_raw == "HIGH" else "#d97706" if risk_level_raw == "MEDIUM" else "#059669"
    badge_text = "#ffffff"

    indicators_html = ""
    if indicators:
        for ind in indicators:
            sev_raw = str(ind.get("severity", "MEDIUM")).upper()
            sev_color = "#dc2626" if sev_raw in ["HIGH", "CRITICAL"] else "#d97706"
            indicators_html += f"""
            <tr style="border-bottom: 1px solid #e5e7eb;">
                <td style="padding: 10px 12px; font-weight: 600;">{_esc(ind.get('name'))}</td>
                <td style="padding: 10px 12px;"><span style="background:{sev_color}; color:#fff; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold;">{_esc(sev_raw)}</span></td>
                <td style="padding: 10px 12px; font-size: 12px; color: #4b5563;">{_esc(ind.get('explanation'))}</td>
                <td style="padding: 10px 12px; font-size: 12px; color: #1f2937; font-weight: 500;">{_esc(ind.get('social_engineering_tactic', 'N/A'))}</td>
            </tr>
            """
    else:
        indicators_html = "<tr><td colspan='4' style='padding:12px; text-align:center; color:#6b7280;'>No suspicious behavioral or structural indicators detected.</td></tr>"

    mitre_html = ""
    if mitre_techs:
        for m in mitre_techs:
            tech_id = _esc(m.get('technique_id') or m.get('id', 'T1566'))
            tech_name = _esc(m.get('technique_name') or m.get('name', 'Phishing Indicator'))
            tactics_val = m.get('tactic') or (m.get('tactics', ['Initial Access'])[0] if isinstance(m.get('tactics'), list) and m.get('tactics') else 'Initial Access')
            tactic = _esc(tactics_val)
            secondary = _esc(m.get('secondary_technique') or 'T1566.002')
            summary = _esc(m.get('summary') or m.get('description') or 'Adversarial technique identified by behavioral heuristics.')
            mitre_html += f"""
            <div style="background: #f8fafc; border-left: 4px solid #2563eb; padding: 10px 14px; margin-bottom: 8px; border-radius: 0 4px 4px 0;">
                <div style="font-weight: bold; color: #1e293b; font-size: 13px;">{tech_id} — {tech_name}</div>
                <div style="font-size: 11px; color: #64748b; margin-top: 2px;">Tactic: <strong>{tactic}</strong> | Secondary: {secondary}</div>
                <div style="font-size: 12px; color: #334155; margin-top: 4px;">{summary}</div>
            </div>
            """
    else:
        mitre_html = "<div style='color: #64748b; font-size: 12px;'>No MITRE ATT&CK techniques mapped to this scan.</div>"

    principles_html = "".join(
        f"<span style='background: #fef3c7; color: #92400e; padding: 3px 8px; border-radius: 12px; font-size: 11px; margin-right: 6px; display: inline-block; font-weight: 600;'>{_esc(p)}</span>"
        for p in social_principles
    ) if social_principles else "<span style='color: #64748b; font-size: 12px;'>None identified</span>"

    features_html = ""
    if top_features:
        for f in top_features:
            dir_raw = str(f.get("direction", ""))
            dir_color = "#dc2626" if "phish" in dir_raw.lower() else "#059669"
            feat_name = _esc(f.get('feature_name') or f.get('feature', 'N/A'))
            desc = _esc(f.get('description') or f.get('explanation', ''))
            features_html += f"""
            <tr style="border-bottom: 1px solid #e5e7eb;">
                <td style="padding: 8px 12px; font-family: monospace; font-size: 12px;">{feat_name}</td>
                <td style="padding: 8px 12px; font-weight: 600;">{_esc(f.get('value'))}</td>
                <td style="padding: 8px 12px; color: {dir_color}; font-weight: 600;">{_esc(dir_raw)}</td>
                <td style="padding: 8px 12px; font-size: 11px; color: #4b5563;">{desc}</td>
            </tr>
            """
    else:
        features_html = "<tr><td colspan='4' style='padding:10px; text-align:center; color:#6b7280;'>Model features within baseline parameters.</td></tr>"

    recommended_actions = warning.get("recommended_actions", [
        "Block destination URL at network border and DNS firewall.",
        "Submit domain to threat intelligence feeds.",
        "Revoke active sessions if credentials were submitted."
    ])
    actions_html = "".join(f"<li style='margin-bottom: 6px;'>{_esc(a)}</li>" for a in recommended_actions)

    tags_html = "".join(
        f"<span style='background: #e2e8f0; color: #1e293b; padding: 3px 8px; border-radius: 12px; font-size: 11px; margin-right: 6px; display: inline-block; margin-bottom: 4px;'>{_esc(t)}</span>"
        for t in attack_tags
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Security Incident Report - {scan_id}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: #f1f5f9;
            color: #0f172a;
            margin: 0;
            padding: 24px;
        }}
        .report-card {{
            max-width: 900px;
            margin: 0 auto;
            background: #ffffff;
            border-radius: 8px;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
            padding: 32px;
            border: 1px solid #cbd5e1;
        }}
        .header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 2px solid #e2e8f0;
            padding-bottom: 16px;
            margin-bottom: 24px;
        }}
        .header-title {{
            font-size: 20px;
            font-weight: 800;
            color: #0f172a;
            letter-spacing: -0.5px;
        }}
        .header-sub {{
            font-size: 12px;
            color: #64748b;
            margin-top: 4px;
        }}
        .verdict-banner {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: {badge_bg};
            color: {badge_text};
            padding: 16px 20px;
            border-radius: 6px;
            margin-bottom: 24px;
        }}
        .verdict-title {{
            font-size: 22px;
            font-weight: 800;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .score-circle {{
            background: rgba(255, 255, 255, 0.2);
            border: 2px solid #ffffff;
            border-radius: 50%;
            width: 54px;
            height: 54px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 20px;
            font-weight: 800;
        }}
        .section-title {{
            font-size: 14px;
            font-weight: 700;
            color: #334155;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            border-bottom: 1px solid #cbd5e1;
            padding-bottom: 6px;
            margin-top: 24px;
            margin-bottom: 12px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
        }}
        th {{
            background: #f8fafc;
            text-align: left;
            padding: 8px 12px;
            color: #475569;
            font-size: 11px;
            text-transform: uppercase;
            border-bottom: 1px solid #cbd5e1;
        }}
        .meta-grid {{
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 12px;
            margin-bottom: 20px;
            font-size: 13px;
        }}
        .meta-box {{
            background: #f8fafc;
            padding: 10px 14px;
            border-radius: 6px;
            border: 1px solid #e2e8f0;
        }}
        .meta-label {{
            font-size: 11px;
            color: #64748b;
            text-transform: uppercase;
            font-weight: 600;
        }}
        .meta-value {{
            font-weight: 600;
            color: #0f172a;
            margin-top: 2px;
            word-break: break-all;
        }}
        @media print {{
            body {{ background: #fff; padding: 0; }}
            .report-card {{ box-shadow: none; border: none; padding: 0; max-width: 100%; }}
            .no-print {{ display: none; }}
        }}
    </style>
</head>
<body>
    <div class="report-card">
        <div class="header">
            <div>
                <div class="header-title">SECURITY INCIDENT &amp; THREAT ANALYSIS REPORT</div>
                <div class="header-sub">Defensive ML Phishing Countermeasure | SOC Analyst Telemetry</div>
            </div>
            <div style="text-align: right;">
                <div style="font-weight: bold; font-size: 13px;">ID: #{scan_id}</div>
                <div style="font-size: 11px; color: #64748b;">{timestamp}</div>
                <button onclick="window.print()" class="no-print" style="margin-top: 6px; background: #0f172a; color: #fff; border: none; padding: 4px 10px; border-radius: 4px; font-size: 11px; cursor: pointer;">Print / Save as PDF</button>
            </div>
        </div>

        <div class="verdict-banner">
            <div>
                <div class="verdict-title">{verdict}</div>
                <div style="font-size: 12px; opacity: 0.9; margin-top: 2px;">Threat Band: {risk_level} RISK | Calibrated Phish Probability: {(prob * 100):.1f}%</div>
            </div>
            <div class="score-circle">
                {risk_score}
            </div>
        </div>

        <div class="meta-grid">
            <div class="meta-box">
                <div class="meta-label">Analyzed Target URL</div>
                <div class="meta-value">{url}</div>
            </div>
            <div class="meta-box">
                <div class="meta-label">Decision Threshold &amp; Calibration</div>
                <div class="meta-value">Optimal Threshold T* = {threshold:.2f} (Recall-Focused Floor &gt;= 90%)</div>
            </div>
        </div>

        <div class="section-title">Attack Framework Tags &amp; Social Engineering Principles</div>
        <div style="margin-bottom: 8px;">
            {tags_html if tags_html else "<span style='color:#64748b; font-size:12px;'>No active social engineering tags flagged.</span>"}
        </div>
        <div style="margin-bottom: 16px;">
            <strong>Psychological Principles:</strong> {principles_html}
        </div>

        <div class="section-title">MITRE ATT&amp;CK Framework Mapping</div>
        {mitre_html}

        <div class="section-title">Detected Structural &amp; Behavioral Threat Indicators</div>
        <table>
            <thead>
                <tr>
                    <th>Indicator Name</th>
                    <th>Severity</th>
                    <th>Technical Finding</th>
                    <th>Social Engineering Tactic</th>
                </tr>
            </thead>
            <tbody>
                {indicators_html}
            </tbody>
        </table>

        <div class="section-title">Top 5 Contributing Machine Learning Features (Explainable AI)</div>
        <table>
            <thead>
                <tr>
                    <th>Feature Column</th>
                    <th>Observed Value</th>
                    <th>Model Impact</th>
                    <th>Feature Description</th>
                </tr>
            </thead>
            <tbody>
                {features_html}
            </tbody>
        </table>

        <div class="section-title">Recommended SOC / Incident Response Actions</div>
        <ul style="font-size: 13px; color: #1e293b; padding-left: 20px;">
            {actions_html}
        </ul>

        <div style="border-top: 1px solid #e2e8f0; margin-top: 24px; padding-top: 12px; text-align: center; font-size: 11px; color: #94a3b8;">
            Generated by Machine Learning-Based Phishing Detection System | Defensive Cybersecurity Capstone
        </div>
    </div>
</body>
</html>
"""
    return html
