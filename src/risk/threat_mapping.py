"""
MITRE ATT&CK and Social Engineering Framework Mapping Engine.
Maps detection indicators and behavioral heuristics to:
1. MITRE ATT&CK Tactics, Techniques, and Sub-techniques (v14/v15 enterprise matrix).
2. Human Social Engineering Principles (Authority, Urgency, Scarcity, Fear, Trust, Social Proof).
3. Primary Initial Access Delivery Vectors (SMS/Smishing, Spearphishing Email, QR/Quishing, Social Media).
"""
from typing import Dict, Any, List

MITRE_TECHNIQUE_MAP: Dict[str, Dict[str, Any]] = {
    "BRAND_IMPERSONATION": {
        "technique_id": "T1566.002",
        "subtechnique_name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "secondary_technique": "T1583.001 (Acquire Infrastructure: Domains)",
        "social_engineering_principles": ["Authority", "Trust"],
        "delivery_vectors": ["Spearphishing Email", "SMS Smishing", "Social Media"],
        "summary": "Adversary mimics reputable brand or corporate authority to induce user compliance and credential entry."
    },
    "IP_ADDRESS_HOST": {
        "technique_id": "T1566.002",
        "subtechnique_name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "secondary_technique": "T1584.004 (Compromise Infrastructure: Server)",
        "social_engineering_principles": ["Concealment", "Evasion"],
        "delivery_vectors": ["Spearphishing Email", "Direct Messaging"],
        "summary": "Adversary serves phishing portal directly from an IP address to evade domain reputation and WHOIS age filters."
    },
    "PUNYCODE_HOMOGRAPH": {
        "technique_id": "T1583.001",
        "subtechnique_name": "Acquire Infrastructure: Domains",
        "tactic": "Resource Development",
        "secondary_technique": "T1566.002 (Phishing: Spearphishing Link)",
        "social_engineering_principles": ["Trust", "Visual Deception"],
        "delivery_vectors": ["Spearphishing Email", "Social Media Lure"],
        "summary": "Adversary registers internationalized domain names (IDN) with look-alike Cyrillic/Greek characters to visually deceive users."
    },
    "HOMOGRAPH_CONFUSABLE_BRAND": {
        "technique_id": "T1583.001",
        "subtechnique_name": "Acquire Infrastructure: Confusable Brand Look-Alike Domain",
        "tactic": "Resource Development",
        "secondary_technique": "T1566.002 (Spearphishing Link)",
        "social_engineering_principles": ["Authority", "Trust", "Visual Deception"],
        "delivery_vectors": ["Spearphishing Email", "SMS Smishing", "QR Code Quishing"],
        "summary": "Adversary exploits glyph substitution (rn->m, 0->o, Cyrillic homoglyphs) to impersonate a trusted brand name."
    },
    "CROSS_DOMAIN_REDIRECT_CHAIN": {
        "technique_id": "T1204.001",
        "subtechnique_name": "User Execution: Multi-Hop Redirect Chain",
        "tactic": "Execution",
        "secondary_technique": "T1027 (Obfuscated Files or Information)",
        "social_engineering_principles": ["Trust Exploitation", "Destination Concealment"],
        "delivery_vectors": ["Open Redirects", "Shortened Links", "Email Gateways"],
        "summary": "Multi-hop HTTP redirection across disparate registered domains hides the ultimate credential harvesting host."
    },
    "SSRF_BLOCKED_TARGET": {
        "technique_id": "T1090",
        "subtechnique_name": "Proxy / Internal Network Pivot Attempt",
        "tactic": "Command and Control",
        "secondary_technique": "T1190 (Exploit Public-Facing Application)",
        "social_engineering_principles": ["Technical Evasion"],
        "delivery_vectors": ["Malicious Redirect Target"],
        "summary": "URL or redirect hop targets private, loopback, or cloud-metadata IP infrastructure blocked by anti-SSRF defense."
    },
    "AT_SYMBOL_OBFUSCATION": {
        "technique_id": "T1204.001",
        "subtechnique_name": "User Execution: Malicious Link",
        "tactic": "Execution",
        "secondary_technique": "T1566.002 (Spearphishing Link)",
        "social_engineering_principles": ["Trust Hijacking", "Deceptive Redirection"],
        "delivery_vectors": ["Email", "SMS Smishing"],
        "summary": "Adversary exploits RFC browser parsing where text prior to '@' is treated as user credentials, routing traffic to adversary host."
    },
    "SUSPICIOUS_TLD": {
        "technique_id": "T1583.001",
        "subtechnique_name": "Acquire Infrastructure: Domains",
        "tactic": "Resource Development",
        "secondary_technique": "T1566 (Phishing)",
        "social_engineering_principles": ["Disposable Infrastructure", "Cost Evasion"],
        "delivery_vectors": ["Mass Phishing Email", "Smishing Campaigns"],
        "summary": "Adversary utilizes cheap, disposable high-abuse TLDs to deploy temporary throwaway harvesting nodes."
    },
    "CREDENTIAL_HARVESTING_KEYWORDS": {
        "technique_id": "T1056.001",
        "subtechnique_name": "Input Capture: Keylogging / Form Grabbing",
        "tactic": "Credential Access",
        "secondary_technique": "T1566.002 (Spearphishing Link)",
        "social_engineering_principles": ["Urgency", "Fear"],
        "delivery_vectors": ["SMS Smishing", "Spearphishing Email"],
        "summary": "Deceptive authentication keywords simulate emergency account locks, banking alerts, or immediate password expirations."
    },
    "URGENCY_KEYWORDS": {
        "technique_id": "T1566.002",
        "subtechnique_name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "secondary_technique": "T1204.001 (User Execution: Malicious Link)",
        "social_engineering_principles": ["Urgency", "Scarcity"],
        "delivery_vectors": ["SMS Smishing", "Spearphishing Email"],
        "summary": "Urgent deadlines and coercive language induce user compliance before cognitive verification."
    },
    "DECEPTIVE_REDIRECT_CHAIN": {
        "technique_id": "T1204.001",
        "subtechnique_name": "User Execution: Malicious Link",
        "tactic": "Execution",
        "secondary_technique": "T1566.002 (Spearphishing Link)",
        "social_engineering_principles": ["Trust Exploitation", "Redirection"],
        "delivery_vectors": ["Open Redirect Chains", "Email Campaigns"],
        "summary": "Adversary abuses open redirects on legitimate web infrastructure to bypass email gateway filters before pivoting to harvest landing page."
    },
    "URL_SHORTENER_MASK": {
        "technique_id": "T1027.010",
        "subtechnique_name": "Obfuscated Files or Information: Command Obfuscation",
        "tactic": "Defense Evasion",
        "secondary_technique": "T1566.002 (Spearphishing Link)",
        "social_engineering_principles": ["Curiosity", "Destination Concealment"],
        "delivery_vectors": ["SMS Smishing", "WhatsApp Messages", "QR Codes"],
        "summary": "Shortener hides the destination domain, evading user preview inspection and gateway classification."
    },
    "INSECURE_HTTP": {
        "technique_id": "T1040",
        "subtechnique_name": "Network Sniffing",
        "tactic": "Credential Access",
        "secondary_technique": "T1557 (Adversary-in-the-Middle)",
        "social_engineering_principles": ["Lack of Cryptographic Authenticity"],
        "delivery_vectors": ["Insecure Wi-Fi Portals", "Unencrypted Landing Pages"],
        "summary": "Absence of TLS encryption allows adversary interception and manipulation of entered user credentials in transit."
    },
    "NON_STANDARD_PORT": {
        "technique_id": "T1571",
        "subtechnique_name": "Non-Standard Port",
        "tactic": "Command and Control",
        "secondary_technique": "T1566.002 (Spearphishing Link)",
        "social_engineering_principles": ["Evasion", "Shadow Infrastructure"],
        "delivery_vectors": ["Spearphishing Email", "C2 Staging Links"],
        "summary": "Adversary hosts malicious authentication or payload landing page on alternate ports outside 80/443."
    },
    "THREAT_INTEL_MATCH": {
        "technique_id": "T1566",
        "subtechnique_name": "Phishing (Cataloged Active Attack Campaign)",
        "tactic": "Initial Access",
        "secondary_technique": "T1583 (Acquire Infrastructure)",
        "social_engineering_principles": ["Active Campaign", "Impersonation"],
        "delivery_vectors": ["Active Threat Feeds", "Live Campaign"],
        "summary": "URL is verified on global threat feeds (PhishTank/OpenPhish) as an active in-the-wild credential harvesting or social engineering campaign."
    }
}

def map_indicators_to_frameworks(indicators: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Enriches detected indicators with MITRE ATT&CK techniques,
    social engineering principles, and attack tags.
    """
    mitre_techniques = []
    social_principles = set()
    delivery_vectors = set()
    technique_tags = []

    seen_tech_ids = set()

    for ind in indicators:
        ind_id = ind.get("id", "")
        mapping = MITRE_TECHNIQUE_MAP.get(ind_id)
        if mapping:
            tech_id = mapping["technique_id"]
            if tech_id not in seen_tech_ids:
                seen_tech_ids.add(tech_id)
                mitre_techniques.append({
                    "technique_id": tech_id,
                    "technique_name": mapping["subtechnique_name"],
                    "tactic": mapping["tactic"],
                    "secondary_technique": mapping["secondary_technique"],
                    "summary": mapping["summary"]
                })
                technique_tags.append(f"{tech_id} {mapping['subtechnique_name']}")

            for p in mapping["social_engineering_principles"]:
                social_principles.add(p)
                technique_tags.append(f"SE: {p}")

            for v in mapping["delivery_vectors"]:
                delivery_vectors.add(v)

    # Deduplicate tags
    unique_tags = list(dict.fromkeys(technique_tags))

    return {
        "mitre_techniques": mitre_techniques,
        "social_engineering_principles": sorted(list(social_principles)),
        "likely_delivery_vectors": sorted(list(delivery_vectors)),
        "attack_technique_tags": unique_tags
    }

if __name__ == "__main__":
    sample_indicators = [
        {"id": "BRAND_IMPERSONATION"},
        {"id": "CREDENTIAL_HARVESTING_KEYWORDS"},
        {"id": "URL_SHORTENER_MASK"}
    ]
    mapping = map_indicators_to_frameworks(sample_indicators)
    print("Mapped MITRE ATT&CK & Social Engineering Frameworks:")
    print("  Techniques:", [t["technique_id"] for t in mapping["mitre_techniques"]])
    print("  Principles:", mapping["social_engineering_principles"])
    print("  Attack Tags:", mapping["attack_technique_tags"])
