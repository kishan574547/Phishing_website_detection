#ifndef URL_PARSER_H
#define URL_PARSER_H

#include <stddef.h>

#define MAX_URL_LEN 4096
#define MAX_SCHEME_LEN 32
#define MAX_HOST_LEN 512
#define MAX_PATH_LEN 2048
#define MAX_QUERY_LEN 2048
#define MAX_DOMAIN_LEN 256
#define MAX_SUBDOMAIN_LEN 512

typedef struct {
    char original_url[MAX_URL_LEN];
    char normalized_url[MAX_URL_LEN];
    char scheme[MAX_SCHEME_LEN];
    char hostname[MAX_HOST_LEN];
    int port;
    char path[MAX_PATH_LEN];
    char query[MAX_QUERY_LEN];
    char domain[MAX_DOMAIN_LEN];
    char tld[MAX_DOMAIN_LEN];
    char subdomain[MAX_SUBDOMAIN_LEN];
    char reg_domain[MAX_DOMAIN_LEN];
} ParsedURL;

/* Bounds-safe URL normalization and parsing */
int parse_url(const char *input_url, ParsedURL *out);

/* Safe string helper functions */
void safe_strncpy(char *dest, const char *src, size_t max_len);
void str_to_lower(char *str);

#endif /* URL_PARSER_H */

