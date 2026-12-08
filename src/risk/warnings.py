"""
User Warnings and Action Recommendations Module.
Generates non-technical, actionable security advisories tailored to the computed risk level.
Empowers end-users to resist social engineering attacks and avoid credential compromise.
"""
from typing import Dict, Any, List

def generate_warning(
    risk_level: str,
    risk_score: int,
    indicators: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    Generates plain-language warning headlines, explanations, and immediate safety actions.
    """
    if risk_level == "HIGH":
        actions = [
            "DO NOT enter passwords, email addresses, credit cards, or two-factor codes.",
            "Close this browser tab or window immediately.",
            "If you arrived via an email or SMS, report the message as phishing to your security team.",
            "If you already submitted credentials on this site, immediately change your real passwords and notify IT."
        ]
        headline = "CRITICAL ALERT: High-Risk Phishing Threat Detected"
        status = "DANGEROUS"
        color = "#ef4444"
        summary = (
            f"This website exhibits strong indicators of a fraudulent phishing attack (Risk Score: {risk_score}/100). "
            f"It appears designed to deceive users and harvest sensitive credentials."
        )

    elif risk_level == "MEDIUM":
        actions = [
            "Proceed with extreme caution. Verify the domain spelling character-by-character.",
            "Do not download files or authorize browser notification requests.",
            "Look up the organization's official website directly using a trusted search engine instead of clicking links.",
            "Contact the sender through a separate verified channel to confirm legitimacy."
        ]
        headline = "WARNING: Suspicious Website Characteristics Found"
        status = "SUSPICIOUS"
        color = "#f59e0b"
        summary = (
            f"This website displays anomalous security attributes (Risk Score: {risk_score}/100). "
            f"While not definitively confirmed as malicious, it carries heightened deception risk."
        )

    else:  # LOW
        actions = [
            "Standard security hygiene applies.",
            "Verify that connection remains encrypted (HTTPS) before submitting account details.",
            "Ensure you intended to visit this specific domain."
        ]
        headline = "BENIGN: No Significant Threat Indicators Detected"
        status = "SAFE"
        color = "#10b981"
        summary = (
            f"The URL conforms to standard legitimate website patterns (Risk Score: {risk_score}/100). "
            f"No major social engineering or deceptive indicators were identified."
        )

    return {
        "status": status,
        "color": color,
        "headline": headline,
        "summary": summary,
        "recommended_actions": actions,
        "indicator_count": len(indicators)
    }

if __name__ == "__main__":
    pass
