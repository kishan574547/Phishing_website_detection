#ifndef RULE_ENGINE_H
#define RULE_ENGINE_H

#include "url_parser.h"
#include "lexical.h"

#define MAX_INDICATORS 16
#define MAX_STR_LEN 256

typedef struct {
    char id[64];
    char name[128];
    char severity[32];
    double weight;
    char explanation[MAX_STR_LEN];
    char tactic[128];
} SecurityIndicator;

typedef struct {
    int risk_score;             /* 0 - 100 */
    char risk_level[16];        /* LOW, MEDIUM, HIGH */
    double heuristic_points;
    SecurityIndicator indicators[MAX_INDICATORS];
    int indicator_count;
} RuleEvaluationResult;

/* Evaluates security heuristic indicators and computes composite risk score */
void evaluate_security_rules_c(const ParsedURL *url, const LexicalFeatures *features, RuleEvaluationResult *out);

#endif /* RULE_ENGINE_H */

