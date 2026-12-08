# Dataset Sources and Threat Intelligence Feeds

This directory contains threat intelligence feeds, raw URL captures, and processed partitions for machine learning training.

## 1. Data Sources

### A. Phishing URL Feeds
1. **PhishTank**: Real-time collaborative clearinghouse for data and information about phishing on the internet (`http://data.phishtank.com/data/online-valid.csv`).
2. **OpenPhish**: Autonomous real-time threat intelligence feed identifying high-confidence active phishing campaigns (`https://openphish.com/feed.txt`).
3. **Curated Threat Intelligence Fallback**: High-fidelity benchmark dataset featuring confirmed phishing patterns across targeted brands, deceptive subdomains, suspicious TLDs (`.xyz`, `.top`, `.tk`), IP address hosting, and credential harvesting endpoints.

### B. Legitimate URL Sources
1. **Tranco Top Sites List**: Research-grade ranking of the top 1 million global domains, hardened against manipulation and transient fluctuations (`https://tranco-list.eu`).
2. **Curated Legitimate Corpus**: Representative URLs across technology providers, universities (`.edu`), public agencies (`.gov`), financial institutions, e-commerce, and global content repositories.

### C. Threat Intelligence Blocklist (`threat_intel_blocklist.json`)
A local blocklist of known malicious indicators (domains and exact URLs) utilized as the primary defense tier before ML inference. A match instantly flags a site with high threat confidence.

## 2. Preprocessing & Leakage Prevention
- **Cleaning**: Trimming, scheme/hostname lowercase normalization, removal of duplicates and ill-formed strings.
- **Balancing**: Random undersampling is utilized instead of synthetic oversampling (SMOTE) to preserve 100% genuine lexical and DNS syntax without generating impossible synthetic domain strings.
- **Group-Based Stratified Split (70% Train / 15% Validation / 15% Test)**:
  - Partitioning is grouped strictly on the **registered domain** (`tldextract`).
  - **Zero Domain Leakage**: If a domain appears in the training partition, no URLs from that domain are permitted in the validation or test partitions. This forces models to learn generalizable phishing patterns rather than memorizing domain tokens.
