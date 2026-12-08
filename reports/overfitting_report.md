# Overfitting & Model Generalization Analysis Report

**Evaluation Methodology:** Group-Based Stratified Splitting (70% Train, 15% Val, 15% Test) with Zero Registered Domain Leakage.
**Probability Calibration:** Isotonic probability calibration applied via `CalibratedClassifierCV`.

## 1. Partition Metric Comparison (Train vs. Validation vs. Held-Out Test)

| Model | Split | Accuracy | Precision | Recall (Phish) | F1-Score | ROC-AUC | PR-AUC | Brier Score |
|---|---|---|---|---|---|---|---|---|
| **Logistic Regression** | Train | 0.9769 | 0.9960 | 0.9566 | 0.9759 | 0.9975 | 0.9969 | 0.0171 |
| | Validation | 0.9751 | 0.9897 | 0.9631 | 0.9762 | 0.9965 | 0.9964 | 0.0196 |
| | Held-Out Test | 0.9705 | 1.0000 | 0.9435 | 0.9709 | 0.9969 | 0.9963 | 0.0212 |
| **Decision Tree** | Train | 0.9742 | 0.9943 | 0.9527 | 0.9731 | 0.9975 | 0.9965 | 0.0206 |
| | Validation | 0.9751 | 1.0000 | 0.9530 | 0.9759 | 0.9967 | 0.9962 | 0.0222 |
| | Held-Out Test | 0.9686 | 1.0000 | 0.9399 | 0.9690 | 0.9966 | 0.9955 | 0.0230 |
| **Random Forest** | Train | 0.9913 | 0.9907 | 0.9915 | 0.9911 | 0.9998 | 0.9997 | 0.0057 |
| | Validation | 0.9911 | 0.9933 | 0.9899 | 0.9916 | 0.9996 | 0.9996 | 0.0070 |
| | Held-Out Test | 0.9815 | 0.9892 | 0.9753 | 0.9822 | 0.9990 | 0.9989 | 0.0129 |
| **HistGradientBoosting** | Train | 0.9765 | 0.9709 | 0.9814 | 0.9761 | 0.9969 | 0.9962 | 0.0177 |
| | Validation | 0.9662 | 0.9697 | 0.9664 | 0.9681 | 0.9941 | 0.9948 | 0.0234 |
| | Held-Out Test | 0.9779 | 0.9754 | 0.9823 | 0.9789 | 0.9949 | 0.9957 | 0.0171 |
| **MLP Neural Network** | Train | 0.9773 | 0.9960 | 0.9574 | 0.9763 | 0.9964 | 0.9959 | 0.0185 |
| | Validation | 0.9751 | 0.9897 | 0.9631 | 0.9762 | 0.9951 | 0.9956 | 0.0234 |
| | Held-Out Test | 0.9705 | 1.0000 | 0.9435 | 0.9709 | 0.9945 | 0.9950 | 0.0229 |

## 2. Generalization Gap & Timing Comparison

| Model | F1 Gap (ΔF1) | Accuracy Gap (ΔAcc) | Training Time (s) | Latency p50 / p95 (ms) | Overfitting Verdict |
|---|---|---|---|---|---|
| **Logistic Regression** | 0.0050 | 0.0064 | 143.16s | 16.590 / 21.979 | Minimal generalization gap (<0.08) |
| **Decision Tree** | 0.0041 | 0.0056 | 0.44s | 13.400 / 15.382 | Minimal generalization gap (<0.08) |
| **Random Forest** | 0.0089 | 0.0098 | 850.99s | 50.984 / 54.121 | Minimal generalization gap (<0.08) |
| **HistGradientBoosting** | -0.0028 | -0.0014 | 2.37s | 21.967 / 23.306 | Minimal generalization gap (<0.08) |
| **MLP Neural Network** | 0.0054 | 0.0068 | 2.88s | 16.365 / 18.233 | Minimal generalization gap (<0.08) |

## 3. Probability Calibration & Optimal Decision Threshold

- **Selected Optimal Threshold (T*):** `0.05` (Standard default: `0.50`)
- **Operational Constraint:** Maximize Recall subject to Precision ≥ `90%`
- **Achieved Test Precision:** `95.82%`
- **Achieved Test Recall:** `100.00%`

### Cybersecurity Justification:
> Selected decision threshold T* = 0.05 by maximizing Phishing Recall (1.0000) subject to a strict operational Precision constraint of >= 90% (achieved Precision: 0.9582). In cybersecurity operations, this guarantees that at least 9 out of 10 security alerts represent verified credential harvesting or impersonation threats, drastically reducing alert fatigue while intercepting the maximum volume of real-world phishing attacks.

## 4. Key Takeaways for Capstone & Defensive Deployment
1. **Zero Domain Leakage:** By grouping samples strictly by registered domain, the model is tested on previously unseen organizational domains, preventing optimistic bias.
2. **Calibration Integrity:** Low Brier scores verify that predicted probabilities represent true statistical attack likelihoods, enabling smooth risk score translation.
3. **Operational Robustness:** The recall-focused threshold directly lowers false negatives, ensuring stealthy social engineering campaigns are caught before reaching users.
