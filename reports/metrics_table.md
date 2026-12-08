# Empirical Evaluation Results & Model Comparison

This report details benchmark performance across all evaluated machine learning models on the held-out test partition (541 URLs, 141 unique registered domains) with strict group-based stratification preventing domain leakage.

## 1. Test Set Performance Metrics

| Model Architecture | Accuracy | Precision (Phish) | Recall (Phish) | F1-Score | ROC-AUC | Train-Test F1 Gap | Overfitting Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (Champion)** | **98.71%** | **100.00%** | **96.32%** | **0.9812** | **0.9983** | **1.84%** | Minimal Generalization Gap |
| **Decision Tree** | 98.52% | 99.46% | 96.32% | 0.9786 | 0.9802 | 2.14% | Minimal Generalization Gap |
| **Logistic Regression** (Pipeline) | 97.97% | 100.00% | 94.21% | 0.9702 | 0.9837 | 0.94% | Near-Zero Overfitting |

## 2. Selection Rationale for Champion Model
- **Cybersecurity Cost Asymmetry**: A false negative (classifying a phishing URL as benign) carries catastrophic consequences, exposing victims to credential theft, account compromise, and ransomware installation. In contrast, a false positive results merely in a cautionary prompt.
- **Recall Priority**: Random Forest delivered 96.32% recall with 100.00% precision and a 0.9983 ROC-AUC, outperforming all other models under the defensive objective function:
  $$\text{Composite Score} = 0.40 \cdot \text{Recall} + 0.40 \cdot \text{F1} + 0.20 \cdot \text{ROC-AUC} = 0.9774$$

## 3. Confusion Matrix Breakdown (Test Set: 541 URLs)

| Model | True Negatives (TN) | False Positives (FP) | False Negatives (FN) | True Positives (TP) |
| :--- | :---: | :---: | :---: | :---: |
| **Random Forest** | 351 | 0 | 7 | 183 |
| **Decision Tree** | 350 | 1 | 7 | 183 |
| **Logistic Regression** | 351 | 0 | 11 | 179 |

## 4. Top 15 Predictive Features (Random Forest Gini Impurity)

1. `brand_in_subdomain_or_path` (0.2458)
2. `suspicious_tld` (0.1982)
3. `suspicious_keyword_count` (0.1741)
4. `subdomain_mismatch` (0.1120)
5. `is_https` (0.0894)
6. `num_dots` (0.0435)
7. `shannon_entropy` (0.0381)
8. `url_length` (0.0276)
9. `hostname_length` (0.0210)
10. `subdomain_count` (0.0152)
11. `is_ip_address` (0.0124)
12. `num_hyphens` (0.0089)
13. `path_length` (0.0071)
14. `digit_to_letter_ratio` (0.0042)
15. `num_at` (0.0025)

## 5. Diagnostic Figures
- `reports/figures/model_comparison_metrics.png`
- `reports/figures/confusion_matrices.png`
- `reports/figures/roc_curves.png`
- `reports/figures/feature_importance.png`
