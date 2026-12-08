#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/url_parser.h"
#include "../include/lexical.h"
#include "../include/rule_engine.h"

static void print_json_output(
    const ParsedURL *url,
    const LexicalFeatures *lex,
    const RuleEvaluationResult *rules
) {
    printf("{\n");
    printf("  \"engine\": \"C99_bounds_safe_lexical_engine\",\n");
    printf("  \"url\": \"%s\",\n", url->normalized_url);
    printf("  \"parsed\": {\n");
    printf("    \"scheme\": \"%s\",\n", url->scheme);
    printf("    \"hostname\": \"%s\",\n", url->hostname);
    printf("    \"port\": %d,\n", url->port);
    printf("    \"path\": \"%s\",\n", url->path);
    printf("    \"query\": \"%s\",\n", url->query);
    printf("    \"domain\": \"%s\",\n", url->domain);
    printf("    \"tld\": \"%s\",\n", url->tld);
    printf("    \"subdomain\": \"%s\",\n", url->subdomain);
    printf("    \"registered_domain\": \"%s\"\n", url->reg_domain);
    printf("  },\n");
    printf("  \"features\": {\n");
    printf("    \"url_length\": %.1f,\n", lex->url_length);
    printf("    \"hostname_length\": %.1f,\n", lex->hostname_length);
    printf("    \"path_length\": %.1f,\n", lex->path_length);
    printf("    \"num_dots\": %.1f,\n", lex->num_dots);
    printf("    \"num_hyphens\": %.1f,\n", lex->num_hyphens);
    printf("    \"num_underscores\": %.1f,\n", lex->num_underscores);
    printf("    \"num_at\": %.1f,\n", lex->num_at);
    printf("    \"num_question_marks\": %.1f,\n", lex->num_question_marks);
    printf("    \"num_equals\": %.1f,\n", lex->num_equals);
    printf("    \"num_ampersands\": %.1f,\n", lex->num_ampersands);
    printf("    \"num_percent\": %.1f,\n", lex->num_percent);
    printf("    \"num_digits\": %.1f,\n", lex->num_digits);
    printf("    \"subdomain_count\": %.1f,\n", lex->subdomain_count);
    printf("    \"is_ip_address\": %.1f,\n", lex->is_ip_address);
    printf("    \"is_shortener\": %.1f,\n", lex->is_shortener);
    printf("    \"suspicious_keyword_count\": %.1f,\n", lex->suspicious_keyword_count);
    printf("    \"shannon_entropy\": %.4f,\n", lex->shannon_entropy);
    printf("    \"digit_to_letter_ratio\": %.4f,\n", lex->digit_to_letter_ratio);
    printf("    \"has_double_slash_in_path\": %.1f,\n", lex->has_double_slash_in_path);
    printf("    \"suspicious_tld\": %.1f,\n", lex->suspicious_tld);
    printf("    \"is_punycode\": %.1f,\n", lex->is_punycode);
    printf("    \"brand_in_subdomain_or_path\": %.1f\n", lex->brand_in_subdomain_or_path);
    printf("  },\n");
    printf("  \"rules\": {\n");
    printf("    \"risk_score\": %d,\n", rules->risk_score);
    printf("    \"risk_level\": \"%s\",\n", rules->risk_level);
    printf("    \"heuristic_points\": %.2f,\n", rules->heuristic_points);
    printf("    \"indicator_count\": %d,\n", rules->indicator_count);
    printf("    \"indicators\": [\n");
    for (int i = 0; i < rules->indicator_count; i++) {
        const SecurityIndicator *ind = &rules->indicators[i];
        printf("      {\n");
        printf("        \"id\": \"%s\",\n", ind->id);
        printf("        \"name\": \"%s\",\n", ind->name);
        printf("        \"severity\": \"%s\",\n", ind->severity);
        printf("        \"weight\": %.1f,\n", ind->weight);
        printf("        \"explanation\": \"%s\",\n", ind->explanation);
        printf("        \"social_engineering_tactic\": \"%s\"\n", ind->tactic);
        printf("      }%s\n", (i == rules->indicator_count - 1) ? "" : ",");
    }
    printf("    ]\n");
    printf("  }\n");
    printf("}\n");
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s [--url] <URL>\n", argv[0]);
        return 1;
    }

    const char *target_url = NULL;
    if (argc == 2) {
        target_url = argv[1];
    } else if (argc >= 3 && strcmp(argv[1], "--url") == 0) {
        target_url = argv[2];
    } else {
        target_url = argv[argc - 1];
    }

    ParsedURL parsed;
    if (parse_url(target_url, &parsed) != 0) {
        fprintf(stderr, "Error: Failed to parse input URL.\n");
        return 2;
    }

    LexicalFeatures lex;
    extract_lexical_features_c(&parsed, &lex);

    RuleEvaluationResult rules;
    evaluate_security_rules_c(&parsed, &lex, &rules);

    print_json_output(&parsed, &lex, &rules);
    return 0;
}

