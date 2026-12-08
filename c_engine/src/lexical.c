#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <ctype.h>
#include "../include/lexical.h"

static const char *SUSPICIOUS_KEYWORDS[] = {
    "login", "verify", "secure", "account", "update", "bank", "paypal",
    "confirm", "signin", "password", "credential", "wallet", "banking",
    "security", "support", "service", "billing", "auth", "ebay", "amazon",
    "apple", "microsoft", "netflix", "recover", "validation", "token",
    NULL
};

static const char *SUSPICIOUS_TLDS[] = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "fit", "buzz",
    "cam", "surf", "cn", "ru", "icu", "rest", "party", "click", "link", "vip",
    NULL
};

static const char *TARGETED_BRANDS[] = {
    "paypal", "google", "apple", "microsoft", "amazon", "netflix",
    "facebook", "instagram", "chase", "wellsfargo", "bankofamerica",
    "citibank", "dropbox", "ebay", "binance", "coinbase", "whatsapp",
    NULL
};

static const char *SHORTENER_DOMAINS[] = {
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "rebrand.ly", "cutt.ly",
    NULL
};

double compute_shannon_entropy_c(const char *text) {
    if (!text || text[0] == '\0') return 0.0;

    int freq[256] = {0};
    size_t len = 0;

    for (size_t i = 0; text[i] != '\0'; i++) {
        unsigned char c = (unsigned char)text[i];
        freq[c]++;
        len++;
    }

    if (len == 0) return 0.0;

    double entropy = 0.0;
    double log2_const = log(2.0);

    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)len;
            entropy -= p * (log(p) / log2_const);
        }
    }

    return round(entropy * 10000.0) / 10000.0;
}

static int is_ipv4(const char *host) {
    if (!host || host[0] == '\0') return 0;

    // Check if integer DWORD IP (e.g. 3232235876)
    int all_digits = 1;
    for (size_t i = 0; host[i] != '\0'; i++) {
        if (!isdigit((unsigned char)host[i])) {
            all_digits = 0;
            break;
        }
    }
    if (all_digits && strlen(host) >= 7) return 1;

    // Check if hex prefix
    if (strncmp(host, "0x", 2) == 0 || strncmp(host, "0X", 2) == 0) return 1;

    int dots = 0;
    int digits = 0;
    int octet_val = 0;

    for (size_t i = 0; host[i] != '\0'; i++) {
        char c = host[i];
        if (c == '.') {
            if (digits == 0 || digits > 4 || octet_val > 255) return 0;
            dots++;
            digits = 0;
            octet_val = 0;
        } else if (isdigit((unsigned char)c)) {
            digits++;
            octet_val = octet_val * 10 + (c - '0');
        } else if (c == ':') {
            break; /* Port follows */
        } else {
            return 0;
        }
    }
    if (dots == 3 && digits > 0 && digits <= 4 && octet_val <= 255) {
        return 1;
    }
    return 0;
}

void extract_lexical_features_c(const ParsedURL *url, LexicalFeatures *out) {
    if (!url || !out) return;
    memset(out, 0, sizeof(LexicalFeatures));

    const char *norm = url->normalized_url;
    size_t norm_len = strlen(norm);

    out->url_length = (double)norm_len;
    out->hostname_length = (double)strlen(url->hostname);
    out->path_length = (double)strlen(url->path);

    double dots = 0, hyphens = 0, underscores = 0, at = 0, qmarks = 0;
    double equals = 0, ampersands = 0, percents = 0, digits = 0, letters = 0;

    for (size_t i = 0; i < norm_len; i++) {
        char c = norm[i];
        if (c == '.') dots += 1.0;
        else if (c == '-') hyphens += 1.0;
        else if (c == '_') underscores += 1.0;
        else if (c == '@') at += 1.0;
        else if (c == '?') qmarks += 1.0;
        else if (c == '=') equals += 1.0;
        else if (c == '&') ampersands += 1.0;
        else if (c == '%') percents += 1.0;

        if (isdigit((unsigned char)c)) digits += 1.0;
        if (isalpha((unsigned char)c)) letters += 1.0;
    }

    out->num_dots = dots;
    out->num_hyphens = hyphens;
    out->num_underscores = underscores;
    out->num_at = at;
    out->num_question_marks = qmarks;
    out->num_equals = equals;
    out->num_ampersands = ampersands;
    out->num_percent = percents;
    out->num_digits = digits;

    // Subdomain count
    if (url->subdomain[0] != '\0') {
        int sub_parts = 1;
        for (size_t i = 0; url->subdomain[i] != '\0'; i++) {
            if (url->subdomain[i] == '.') sub_parts++;
        }
        out->subdomain_count = (double)sub_parts;
    } else {
        out->subdomain_count = 0.0;
    }

    // IP address
    out->is_ip_address = is_ipv4(url->hostname) ? 1.0 : 0.0;

    // Shortener
    out->is_shortener = 0.0;
    for (int i = 0; SHORTENER_DOMAINS[i] != NULL; i++) {
        if (strcmp(url->reg_domain, SHORTENER_DOMAINS[i]) == 0 ||
            strcmp(url->hostname, SHORTENER_DOMAINS[i]) == 0) {
            out->is_shortener = 1.0;
            break;
        }
    }

    // Suspicious keyword count
    char lower_url[MAX_URL_LEN];
    safe_strncpy(lower_url, norm, MAX_URL_LEN);
    str_to_lower(lower_url);

    int kw_count = 0;
    for (int i = 0; SUSPICIOUS_KEYWORDS[i] != NULL; i++) {
        if (strstr(lower_url, SUSPICIOUS_KEYWORDS[i]) != NULL) {
            kw_count++;
        }
    }
    out->suspicious_keyword_count = (double)kw_count;

    // Shannon entropy
    out->shannon_entropy = compute_shannon_entropy_c(norm);

    // Digit to letter ratio
    out->digit_to_letter_ratio = round((digits / (letters + 1e-5)) * 10000.0) / 10000.0;

    // Double slash in path
    out->has_double_slash_in_path = (strstr(url->path, "//") != NULL) ? 1.0 : 0.0;

    // Suspicious TLD
    out->suspicious_tld = 0.0;
    for (int i = 0; SUSPICIOUS_TLDS[i] != NULL; i++) {
        if (strcmp(url->tld, SUSPICIOUS_TLDS[i]) == 0) {
            out->suspicious_tld = 1.0;
            break;
        }
    }

    // Punycode
    out->is_punycode = (strstr(url->hostname, "xn--") != NULL) ? 1.0 : 0.0;

    // Brand impersonation in subdomain, path, or affixed domain
    out->brand_in_subdomain_or_path = 0.0;
    for (int i = 0; TARGETED_BRANDS[i] != NULL; i++) {
        const char *brand = TARGETED_BRANDS[i];
        int in_sub = (strstr(url->subdomain, brand) != NULL);
        int in_path = (strstr(url->path, brand) != NULL);
        int in_domain = (strstr(url->domain, brand) != NULL);
        int domain_exact_match = (strcmp(url->domain, brand) == 0);

        if ((in_sub || in_path || (in_domain && !domain_exact_match)) && !domain_exact_match) {
            out->brand_in_subdomain_or_path = 1.0;
            break;
        }
    }
}
