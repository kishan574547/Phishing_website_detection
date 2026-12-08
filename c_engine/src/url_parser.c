#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "../include/url_parser.h"

void safe_strncpy(char *dest, const char *src, size_t max_len) {
    if (!dest || max_len == 0) return;
    if (!src) {
        dest[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i < max_len - 1 && src[i] != '\0') {
        dest[i] = src[i];
        i++;
    }
    dest[i] = '\0';
}

void str_to_lower(char *str) {
    if (!str) return;
    for (size_t i = 0; str[i] != '\0'; i++) {
        str[i] = (char)tolower((unsigned char)str[i]);
    }
}

/* Common two-level TLDs to accurately extract registered domain */
static const char *TWO_LEVEL_TLDS[] = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "com.br", "co.in", "net.in", "org.in", "gen.in",
    "com.cn", "net.cn", "org.cn", "com.tw", "org.tw", "com.mx", "co.nz",
    NULL
};

static int is_two_level_tld(const char *suffix) {
    if (!suffix) return 0;
    for (int i = 0; TWO_LEVEL_TLDS[i] != NULL; i++) {
        if (strcmp(suffix, TWO_LEVEL_TLDS[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int parse_url(const char *input_url, ParsedURL *out) {
    if (!input_url || !out) return -1;
    memset(out, 0, sizeof(ParsedURL));

    // Bounds-safe copy of original
    safe_strncpy(out->original_url, input_url, MAX_URL_LEN);

    // Strip leading/trailing whitespace
    const char *start = input_url;
    while (*start && isspace((unsigned char)*start)) start++;
    if (*start == '\0') return -1;

    char temp_url[MAX_URL_LEN];
    safe_strncpy(temp_url, start, MAX_URL_LEN);
    size_t tlen = strlen(temp_url);
    while (tlen > 0 && isspace((unsigned char)temp_url[tlen - 1])) {
        temp_url[tlen - 1] = '\0';
        tlen--;
    }

    // Check scheme
    const char *scheme_sep = strstr(temp_url, "://");
    char url_with_scheme[MAX_URL_LEN];
    if (scheme_sep != NULL) {
        safe_strncpy(url_with_scheme, temp_url, MAX_URL_LEN);
    } else {
        // Prepend http://
        snprintf(url_with_scheme, MAX_URL_LEN, "http://%s", temp_url);
    }

    safe_strncpy(out->normalized_url, url_with_scheme, MAX_URL_LEN);

    // Parse scheme
    scheme_sep = strstr(url_with_scheme, "://");
    if (!scheme_sep) return -1;

    size_t scheme_len = (size_t)(scheme_sep - url_with_scheme);
    if (scheme_len >= MAX_SCHEME_LEN) scheme_len = MAX_SCHEME_LEN - 1;
    strncpy(out->scheme, url_with_scheme, scheme_len);
    out->scheme[scheme_len] = '\0';
    str_to_lower(out->scheme);

    const char *after_scheme = scheme_sep + 3;

    // Isolate authority (host + optional port) and path/query
    const char *slash_pos = strchr(after_scheme, '/');
    const char *q_pos = strchr(after_scheme, '?');
    const char *frag_pos = strchr(after_scheme, '#');

    const char *end_of_host = after_scheme + strlen(after_scheme);
    if (slash_pos && slash_pos < end_of_host) end_of_host = slash_pos;
    if (q_pos && q_pos < end_of_host) end_of_host = q_pos;
    if (frag_pos && frag_pos < end_of_host) end_of_host = frag_pos;

    char authority[MAX_HOST_LEN];
    size_t auth_len = (size_t)(end_of_host - after_scheme);
    if (auth_len >= MAX_HOST_LEN) auth_len = MAX_HOST_LEN - 1;
    strncpy(authority, after_scheme, auth_len);
    authority[auth_len] = '\0';

    // Parse port if present in authority
    char *colon_pos = strchr(authority, ':');
    if (colon_pos) {
        *colon_pos = '\0';
        out->port = atoi(colon_pos + 1);
    } else {
        out->port = (strcmp(out->scheme, "https") == 0) ? 443 : 80;
    }
    safe_strncpy(out->hostname, authority, MAX_HOST_LEN);
    str_to_lower(out->hostname);

    // Parse path and query
    if (slash_pos) {
        const char *query_in_path = strchr(slash_pos, '?');
        const char *frag_in_path = strchr(slash_pos, '#');
        const char *end_of_path = slash_pos + strlen(slash_pos);
        if (query_in_path && query_in_path < end_of_path) end_of_path = query_in_path;
        if (frag_in_path && frag_in_path < end_of_path) end_of_path = frag_in_path;

        size_t path_l = (size_t)(end_of_path - slash_pos);
        if (path_l >= MAX_PATH_LEN) path_l = MAX_PATH_LEN - 1;
        strncpy(out->path, slash_pos, path_l);
        out->path[path_l] = '\0';
    } else {
        safe_strncpy(out->path, "", MAX_PATH_LEN);
    }

    if (q_pos) {
        const char *end_of_q = q_pos + strlen(q_pos);
        if (frag_pos && frag_pos > q_pos && frag_pos < end_of_q) {
            end_of_q = frag_pos;
        }
        size_t q_l = (size_t)(end_of_q - (q_pos + 1));
        if (q_l >= MAX_QUERY_LEN) q_l = MAX_QUERY_LEN - 1;
        strncpy(out->query, q_pos + 1, q_l);
        out->query[q_l] = '\0';
    } else {
        safe_strncpy(out->query, "", MAX_QUERY_LEN);
    }

    // Domain and TLD breakdown
    // Check if host is IP
    int is_ip = 1;
    for (size_t i = 0; out->hostname[i] != '\0'; i++) {
        if (!isdigit((unsigned char)out->hostname[i]) && out->hostname[i] != '.') {
            is_ip = 0;
            break;
        }
    }
    if (is_ip && strchr(out->hostname, '.') != NULL) {
        safe_strncpy(out->domain, out->hostname, MAX_DOMAIN_LEN);
        safe_strncpy(out->reg_domain, out->hostname, MAX_DOMAIN_LEN);
        safe_strncpy(out->tld, "", MAX_DOMAIN_LEN);
        safe_strncpy(out->subdomain, "", MAX_SUBDOMAIN_LEN);
        return 0;
    }

    // Split hostname by dots
    char host_copy[MAX_HOST_LEN];
    safe_strncpy(host_copy, out->hostname, MAX_HOST_LEN);
    char *parts[32];
    int part_count = 0;
    char *tok = strtok(host_copy, ".");
    while (tok && part_count < 32) {
        parts[part_count++] = tok;
        tok = strtok(NULL, ".");
    }

    if (part_count == 0) {
        return 0;
    } else if (part_count == 1) {
        safe_strncpy(out->domain, parts[0], MAX_DOMAIN_LEN);
        safe_strncpy(out->reg_domain, parts[0], MAX_DOMAIN_LEN);
    } else if (part_count == 2) {
        safe_strncpy(out->domain, parts[0], MAX_DOMAIN_LEN);
        safe_strncpy(out->tld, parts[1], MAX_DOMAIN_LEN);
        snprintf(out->reg_domain, MAX_DOMAIN_LEN, "%s.%s", parts[0], parts[1]);
    } else {
        // Check for two-level TLD e.g. co.uk
        char possible_two_level[MAX_DOMAIN_LEN];
        snprintf(possible_two_level, MAX_DOMAIN_LEN, "%s.%s", parts[part_count - 2], parts[part_count - 1]);
        if (is_two_level_tld(possible_two_level) && part_count >= 3) {
            safe_strncpy(out->tld, possible_two_level, MAX_DOMAIN_LEN);
            safe_strncpy(out->domain, parts[part_count - 3], MAX_DOMAIN_LEN);
            snprintf(out->reg_domain, MAX_DOMAIN_LEN, "%s.%s", parts[part_count - 3], possible_two_level);

            char sub[MAX_SUBDOMAIN_LEN] = {0};
            for (int i = 0; i < part_count - 3; i++) {
                if (i > 0) strncat(sub, ".", MAX_SUBDOMAIN_LEN - strlen(sub) - 1);
                strncat(sub, parts[i], MAX_SUBDOMAIN_LEN - strlen(sub) - 1);
            }
            safe_strncpy(out->subdomain, sub, MAX_SUBDOMAIN_LEN);
        } else {
            safe_strncpy(out->tld, parts[part_count - 1], MAX_DOMAIN_LEN);
            safe_strncpy(out->domain, parts[part_count - 2], MAX_DOMAIN_LEN);
            snprintf(out->reg_domain, MAX_DOMAIN_LEN, "%s.%s", parts[part_count - 2], parts[part_count - 1]);

            char sub[MAX_SUBDOMAIN_LEN] = {0};
            for (int i = 0; i < part_count - 2; i++) {
                if (i > 0) strncat(sub, ".", MAX_SUBDOMAIN_LEN - strlen(sub) - 1);
                strncat(sub, parts[i], MAX_SUBDOMAIN_LEN - strlen(sub) - 1);
            }
            safe_strncpy(out->subdomain, sub, MAX_SUBDOMAIN_LEN);
        }
    }

    return 0;
}

