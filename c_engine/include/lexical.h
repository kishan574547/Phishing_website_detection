#ifndef LEXICAL_H
#define LEXICAL_H

#include "url_parser.h"

typedef struct {
    double url_length;
    double hostname_length;
    double path_length;
    double num_dots;
    double num_hyphens;
    double num_underscores;
    double num_at;
    double num_question_marks;
    double num_equals;
    double num_ampersands;
    double num_percent;
    double num_digits;
    double subdomain_count;
    double is_ip_address;
    double is_shortener;
    double suspicious_keyword_count;
    double shannon_entropy;
    double digit_to_letter_ratio;
    double has_double_slash_in_path;
    double suspicious_tld;
    double is_punycode;
    double brand_in_subdomain_or_path;
} LexicalFeatures;

/* Extracts all 22 lexical features matching Python extract_lexical_features */
void extract_lexical_features_c(const ParsedURL *url, LexicalFeatures *out);

/* Shannon entropy computation */
double compute_shannon_entropy_c(const char *text);

#endif /* LEXICAL_H */

