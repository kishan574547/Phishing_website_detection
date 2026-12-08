#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "../include/rule_engine.h"

static void add_indicator(
    RuleEvaluationResult *res,
    const char *id,
    const char *name,
    const char *severity,
    double weight,
    const char *explanation,
    const char *tactic
) {
    if (res->indicator_count >= MAX_INDICATORS) return;
    SecurityIndicator *ind = &res->indicators[res->indicator_count++];
    safe_strncpy(ind->id, id, sizeof(ind->id));
    safe_strncpy(ind->name, name, sizeof(ind->name));
    safe_strncpy(ind->severity, severity, sizeof(ind->severity));
    ind->weight = weight;
    safe_strncpy(ind->explanation, explanation, sizeof(ind->explanation));
    safe_strncpy(ind->tactic, tactic, sizeof(ind->tactic));
}

void evaluate_security_rules_c(
    const ParsedURL *url,
    const LexicalFeatures *features,
    RuleEvaluationResult *out
) {
    if (!url || !features || !out) return;
    memset(out, 0, sizeof(RuleEvaluationResult));

    // 1. Brand Impersonation
    if (features->brand_in_subdomain_or_path == 1.0) {
        add_indicator(
            out,
            "BRAND_IMPERSONATION",
            "Targeted Brand Impersonation & Typosquatting",
            "HIGH",
            35.0,
            "Targeted brand identified in subdomain or path while registered under unrelated domain.",
            "Authority Impersonation"
        );
    }

    // 2. IP Address Hosting
    if (features->is_ip_address == 1.0) {
        add_indicator(
            out,
            "IP_ADDRESS_HOST",
            "Raw IP Address / Non-Standard Host",
            "HIGH",
            40.0,
            "The URL uses an IP address instead of a domain name, evading domain reputation filters.",
            "Evasion & Stealth Hosting"
        );
    }

    // 3. Userinfo '@' Obfuscation
    if (features->num_at > 0.0) {
        add_indicator(
            out,
            "AT_SYMBOL_OBFUSCATION",
            "URL Userinfo '@' Obfuscation",
            "HIGH",
            25.0,
            "The URL contains an '@' character routing traffic to deceptive destination.",
            "Deceptive URL Redirection"
        );
    }

    // 4. Punycode Homograph
    if (features->is_punycode == 1.0) {
        add_indicator(
            out,
            "PUNYCODE_HOMOGRAPH",
            "Punycode Homograph Domain",
            "HIGH",
            25.0,
            "Hostname uses internationalized punycode ('xn--') characters mimicking trusted domains.",
            "Visual Deception & Typosquatting"
        );
    }

    // 5. Suspicious TLD
    if (features->suspicious_tld == 1.0) {
        add_indicator(
            out,
            "SUSPICIOUS_TLD",
            "High-Abuse Top-Level Domain",
            "HIGH",
            20.0,
            "Domain uses a top-level domain associated with disproportionate abuse rates.",
            "Disposable Infrastructure"
        );
    }

    // 6. Credential Harvesting Keywords
    if (features->suspicious_keyword_count >= 2.0) {
        char expl[MAX_STR_LEN];
        snprintf(expl, sizeof(expl), "Found %d security/authentication keywords signaling credential harvesting.", (int)features->suspicious_keyword_count);
        add_indicator(
            out,
            "CREDENTIAL_HARVESTING_KEYWORDS",
            "Multiple Credential Harvesting Keywords",
            "MEDIUM",
            15.0,
            expl,
            "Credential Harvesting & Urgency"
        );
    }

    // 7. Deceptive Redirect / Double Slash
    if (features->has_double_slash_in_path == 1.0) {
        add_indicator(
            out,
            "DECEPTIVE_REDIRECT_CHAIN",
            "Open Redirect / Obfuscated Path Sequence",
            "MEDIUM",
            15.0,
            "Consecutive slashes or redirect sequences detected in URL path.",
            "Trust Hijacking & Redirection"
        );
    }

    // 8. Insecure HTTP
    if (strcmp(url->scheme, "https") != 0) {
        add_indicator(
            out,
            "INSECURE_HTTP",
            "Unencrypted Connection (No HTTPS)",
            "MEDIUM",
            15.0,
            "The site does not provide SSL/TLS encryption. Credentials can be intercepted.",
            "Lack of Cryptographic Authenticity"
        );
    }

    // 9. Shortener
    if (features->is_shortener == 1.0) {
        if (features->suspicious_keyword_count > 0.0 || strlen(url->path) > 3) {
            add_indicator(
                out,
                "URL_SHORTENER_MASK",
                "URL Shortener Concealing Targeted Brand/Action",
                "CRITICAL",
                55.0,
                "Shortener masking brand or authentication tokens embedded in destination.",
                "Destination Concealment & Authority Hijacking"
            );
        } else {
            add_indicator(
                out,
                "URL_SHORTENER_MASK",
                "Known URL Shortener Service",
                "MEDIUM",
                30.0,
                "URL utilizes a shortener service concealing ultimate landing domain.",
                "Destination Concealment"
            );
        }
    }

    // 10. Non-Standard Port
    if (url->port != 80 && url->port != 443) {
        add_indicator(
            out,
            "NON_STANDARD_PORT",
            "Non-Standard Web Port",
            "MEDIUM",
            10.0,
            "URL uses a non-standard web port outside standard HTTP/HTTPS.",
            "Evasion & Shadow Hosting"
        );
    }

    // Calculate heuristic points
    double total_pts = 0.0;
    for (int i = 0; i < out->indicator_count; i++) {
        total_pts += out->indicators[i].weight;
    }
    if (total_pts > 100.0) total_pts = 100.0;
    out->heuristic_points = total_pts;

    // Standalone heuristic risk score: heuristic points (clamped 0 - 100)
    int score = (int)round(total_pts);
    if (score < 0) score = 0;
    if (score > 100) score = 100;
    out->risk_score = score;

    if (score <= 33) {
        safe_strncpy(out->risk_level, "LOW", sizeof(out->risk_level));
    } else if (score <= 66) {
        safe_strncpy(out->risk_level, "MEDIUM", sizeof(out->risk_level));
    } else {
        safe_strncpy(out->risk_level, "HIGH", sizeof(out->risk_level));
    }
}
