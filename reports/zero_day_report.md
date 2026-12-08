# Cross-Dataset / Zero-Day Generalization & Latency Report

**Evaluation Corpus:** 50 unseen URLs across 50 unique registered domains (`0` overlap with `train.csv`).
**Scenario:** Evaluates generalization to novel zero-day infrastructure (`.online`, `.site`, `.shop`, `.club`, `.pro`, DWORD IPs, punycode) and alternate open-source documentation domains.

## 1. Zero-Day Alternate-Source Performance

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|
| **Logistic Regression** | 0.9200 | 0.9565 | 0.8800 | 0.9167 | 0.9640 | 0.9122 |
| **Decision Tree** | 0.5600 | 0.8000 | 0.1600 | 0.2667 | 0.8760 | 0.8241 |
| **Random Forest** | 0.7000 | 1.0000 | 0.4000 | 0.5714 | 0.9840 | 0.9828 |
| **HistGradientBoosting** | 0.6400 | 0.8889 | 0.3200 | 0.4706 | 0.8928 | 0.8679 |
| **MLP Neural Network** | 0.7200 | 0.9231 | 0.4800 | 0.6316 | 0.9664 | 0.9405 |

## 2. Single-URL Inference Latency Benchmark (50 Timed Calls)

| Model | p50 Latency (ms) | p95 Latency (ms) | Mean Latency (ms) |
|---|---|---|---|
| **Logistic Regression** | 16.942 ms | 21.768 ms | 17.227 ms |
| **Decision Tree** | 13.189 ms | 15.571 ms | 13.245 ms |
| **Random Forest** | 51.451 ms | 59.734 ms | 52.041 ms |
| **HistGradientBoosting** | 22.357 ms | 23.613 ms | 22.436 ms |
| **MLP Neural Network** | 16.062 ms | 18.295 ms | 15.372 ms |
