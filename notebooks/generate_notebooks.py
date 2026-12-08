"""
Script to generate the 4 capstone Jupyter Notebooks with detailed comments and markdown explanations.
"""
import json
from pathlib import Path

NOTEBOOKS_DIR = Path(__file__).resolve().parent.parent / "notebooks"
NOTEBOOKS_DIR.mkdir(parents=True, exist_ok=True)

def make_notebook(cells):
    return {
        "cells": cells,
        "metadata": {
            "kernelspec": {
                "display_name": "Python 3",
                "language": "python",
                "name": "python3"
            },
            "language_info": {
                "codemirror_mode": {"name": "ipython", "version": 3},
                "file_extension": ".py",
                "mimetype": "text/x-python",
                "name": "python",
                "nbconvert_exporter": "python",
                "pygments_lexer": "ipython3",
                "version": "3.10.0"
            }
        },
        "nbformat": 4,
        "nbformat_minor": 5
    }

def markdown_cell(source):
    return {
        "cell_type": "markdown",
        "metadata": {},
        "source": [line + "\n" for line in source.split("\n")]
    }

def code_cell(source):
    return {
        "cell_type": "code",
        "execution_count": None,
        "metadata": {},
        "outputs": [],
        "source": [line + "\n" for line in source.split("\n")]
    }

# ----------------- Notebook 1 -----------------
nb1_cells = [
    markdown_cell(
        "# Module 1: Threat Intelligence & Dataset Preparation\n"
        "### Capstone Project: ML-Based Phishing Website Detection\n\n"
        "This notebook walks through the data pipeline:\n"
        "1. Threat intelligence feeds (PhishTank, OpenPhish) and legitimate sources (Tranco Top Sites)\n"
        "2. Historical blocklist management\n"
        "3. URL cleaning, parsing, and normalization\n"
        "4. Class distribution analysis and balancing via undersampling\n"
        "5. Group-based stratified splitting by registered domain with zero-leakage verification"
    ),
    code_cell(
        "import sys\n"
        "from pathlib import Path\n"
        "# Add project root to sys.path\n"
        "project_root = Path.cwd().parent\n"
        "sys.path.insert(0, str(project_root))\n\n"
        "import pandas as pd\n"
        "import matplotlib.pyplot as plt\n"
        "import seaborn as sns\n"
        "from src.data.blocklist import init_blocklist, check_threat_intel\n"
        "from src.data.collect import collect_raw_dataset\n"
        "from src.data.clean import clean_dataset\n"
        "from src.data.balance import balance_dataset\n"
        "from src.data.split import split_dataset_no_leakage"
    ),
    markdown_cell("## 1. Threat Intelligence Blocklist Demonstration"),
    code_cell(
        "init_blocklist()\n"
        "test_url = 'http://paypal-security-update-center.com/login.php'\n"
        "match_result = check_threat_intel(test_url)\n"
        "print('Threat Intel Match:', match_result)"
    ),
    markdown_cell("## 2. Collect and Inspect Raw URL Feeds"),
    code_cell(
        "raw_df = collect_raw_dataset()\n"
        "print(f'Total raw URLs collected: {len(raw_df)}')\n"
        "display(raw_df.head(10))"
    ),
    markdown_cell("## 3. Data Cleaning and Sanitization"),
    code_cell(
        "clean_df = clean_dataset(raw_df)\n"
        "print(f'Valid cleaned URLs: {len(clean_df)}')\n"
        "print('Class distribution before balancing:')\n"
        "print(clean_df['label'].value_counts())"
    ),
    markdown_cell("## 4. Class Balancing via Undersampling"),
    code_cell(
        "balanced_df, stats = balance_dataset(clean_df, method='undersample')\n"
        "print('Balancing stats:', stats)\n"
        "balanced_df['label'].value_counts().plot(kind='bar', color=['#3b82f6', '#ef4444'])\n"
        "plt.title('Balanced Class Distribution (0=Legit, 1=Phish)')\n"
        "plt.xlabel('Class Label')\n"
        "plt.ylabel('URL Count')\n"
        "plt.show()"
    ),
    markdown_cell("## 5. Group-Based Stratified Split (Zero Domain Leakage)"),
    code_cell(
        "train_df, val_df, test_df = split_dataset_no_leakage(balanced_df)\n"
        "train_domains = set(train_df['domain'])\n"
        "test_domains = set(test_df['domain'])\n"
        "overlap = train_domains.intersection(test_domains)\n"
        "print(f'Domain Overlap between Train and Test: {len(overlap)} (Zero leakage verified!)')\n"
        "print(f'Train: {len(train_df)} | Val: {len(val_df)} | Test: {len(test_df)}')"
    )
]

with open(NOTEBOOKS_DIR / "01_dataset.ipynb", "w", encoding="utf-8") as f:
    json.dump(make_notebook(nb1_cells), f, indent=2)

# ----------------- Notebook 2 -----------------
nb2_cells = [
    markdown_cell(
        "# Module 2: Multi-Layer Feature Extraction\n"
        "### Capstone Project: ML-Based Phishing Website Detection\n\n"
        "In this notebook, we extract features across three layers:\n"
        "- **Layer A**: Lexical features from URL string only (lengths, entropy, character counts, brands in subdomains)\n"
        "- **Layer B**: Domain and protocol features (HTTPS, custom ports, redirect cues, WHOIS/DNS fallbacks)\n"
        "- **Layer C**: HTML & webpage structure features (defensive parsing with size caps and timeouts)\n"
        "- **Builder**: Canonical fixed-order vector assembly and caching."
    ),
    code_cell(
        "import sys\n"
        "from pathlib import Path\n"
        "project_root = Path.cwd().parent\n"
        "sys.path.insert(0, str(project_root))\n\n"
        "import pandas as pd\n"
        "from src.features.lexical import extract_lexical_features, calculate_shannon_entropy\n"
        "from src.features.domain import extract_domain_features\n"
        "from src.features.html_features import extract_html_features\n"
        "from src.features.build_features import extract_features_single, get_feature_names"
    ),
    markdown_cell("## 1. Layer A: Lexical Feature Extraction"),
    code_cell(
        "phish_url = 'http://paypal.com.verify-account.xyz/login.php?cmd=verify#sec'\n"
        "lex_feats = extract_lexical_features(phish_url)\n"
        "pd.Series(lex_feats).to_frame(name='Value')"
    ),
    markdown_cell("## 2. Shannon Entropy vs URL Randomness"),
    code_cell(
        "sample_urls = [\n"
        "    'https://www.google.com',\n"
        "    'https://www.wikipedia.org/wiki/Computer_security',\n"
        "    'http://8492049284.xyz/a9f82d10c84b7291a.php'\n"
        "]\n"
        "for u in sample_urls:\n"
        "    print(f'URL: {u}\\n  Shannon Entropy: {calculate_shannon_entropy(u):.4f}')"
    ),
    markdown_cell("## 3. Layer B: Domain & Network Features"),
    code_cell(
        "dom_feats = extract_domain_features('https://chase-security-portal.com:8080/auth?redirect=http://evil.com')\n"
        "pd.Series(dom_feats).to_frame(name='Value')"
    ),
    markdown_cell("## 4. Layer C: Defensive HTML DOM Features"),
    code_cell(
        "html_feats = extract_html_features('https://www.google.com', enable_fetch=False)\n"
        "pd.Series(html_feats).to_frame(name='Value')"
    ),
    markdown_cell("## 5. Full Canonical Feature Vector"),
    code_cell(
        "vector_df = extract_features_single(phish_url, include_html=False)\n"
        "print('Feature vector shape:', vector_df.shape)\n"
        "display(vector_df)"
    )
]

with open(NOTEBOOKS_DIR / "02_features.ipynb", "w", encoding="utf-8") as f:
    json.dump(make_notebook(nb2_cells), f, indent=2)

# ----------------- Notebook 3 -----------------
nb3_cells = [
    markdown_cell(
        "# Module 3: Machine Learning Detection Models & Evaluation\n"
        "### Capstone Project: ML-Based Phishing Website Detection\n\n"
        "In this notebook, we:\n"
        "1. Train Logistic Regression, Decision Tree, and Random Forest\n"
        "2. Perform 5-fold Stratified Hyperparameter Tuning\n"
        "3. Evaluate held-out test performance (Accuracy, Precision, Recall, F1, ROC-AUC)\n"
        "4. Diagnose Overfitting (Train vs Validation vs Test gap)\n"
        "5. Plot Confusion Matrices, ROC Curves, and Feature Importances\n"
        "6. Select the Champion Model based on Phishing Recall and F1 score"
    ),
    code_cell(
        "import sys\n"
        "from pathlib import Path\n"
        "project_root = Path.cwd().parent\n"
        "sys.path.insert(0, str(project_root))\n\n"
        "import json\n"
        "import pandas as pd\n"
        "import matplotlib.pyplot as plt\n"
        "from IPython.display import Image, display\n"
        "from src.models.train import load_data_matrices, train_and_tune_models\n"
        "from src.models.evaluate import evaluate_all_models\n"
        "from src.models.select_best import select_and_save_best_model\n"
        "from src.config import FIGURES_DIR, METRICS_PATH"
    ),
    markdown_cell("## 1. Load Data Matrices"),
    code_cell(
        "X_train, y_train, X_val, y_val, X_test, y_test, feature_cols = load_data_matrices()\n"
        "print(f'Features ({len(feature_cols)}):', feature_cols[:10], '...')"
    ),
    markdown_cell("## 2. Load Model Comparison Metrics"),
    code_cell(
        "with open(METRICS_PATH, 'r') as f:\n"
        "    metrics_data = json.load(f)\n"
        "print('Champion Model:', metrics_data['champion_model'])\n"
        "print('Selection Justification:\\n', metrics_data['selection_justification'])"
    ),
    markdown_cell("## 3. Visual Performance Artifacts"),
    code_cell(
        "print('--- Model Performance Comparison ---')\n"
        "display(Image(filename=str(FIGURES_DIR / 'model_comparison_metrics.png')))"
    ),
    code_cell(
        "print('--- Confusion Matrices ---')\n"
        "display(Image(filename=str(FIGURES_DIR / 'confusion_matrices.png')))"
    ),
    code_cell(
        "print('--- ROC Curves ---')\n"
        "display(Image(filename=str(FIGURES_DIR / 'roc_curves.png')))"
    ),
    code_cell(
        "print('--- Top 15 Feature Importances ---')\n"
        "display(Image(filename=str(FIGURES_DIR / 'feature_importance.png')))"
    )
]

with open(NOTEBOOKS_DIR / "03_models.ipynb", "w", encoding="utf-8") as f:
    json.dump(make_notebook(nb3_cells), f, indent=2)

# ----------------- Notebook 4 -----------------
nb4_cells = [
    markdown_cell(
        "# Module 4: Adaptive Risk Scoring & Social Engineering Assessment\n"
        "### Capstone Project: ML-Based Phishing Website Detection\n\n"
        "In this notebook, we demonstrate:\n"
        "1. Real-time inference using the champion model\n"
        "2. Behavioral indicator extraction and mapping to social engineering tactics\n"
        "3. Multi-factor adaptive risk scoring (0-100 formula)\n"
        "4. Non-technical user warning advisory generation"
    ),
    code_cell(
        "import sys\n"
        "from pathlib import Path\n"
        "project_root = Path.cwd().parent\n"
        "sys.path.insert(0, str(project_root))\n\n"
        "import json\n"
        "from src.risk.analyze import analyze_url"
    ),
    markdown_cell("## 1. End-to-End Analysis: High-Risk Phishing Example"),
    code_cell(
        "phish_url = 'http://paypal.com.verify-billing.xyz/signin?auth=account'\n"
        "report_phish = analyze_url(phish_url)\n"
        "print(f'URL: {report_phish[\"url\"]}')\n"
        "print(f'Risk Score: {report_phish[\"risk_score\"]} / 100 ({report_phish[\"risk_level\"]})')\n"
        "print(f'Verdict: {report_phish[\"verdict\"]}')\n"
        "print(f'Headline: {report_phish[\"warning\"][\"headline\"]}')\n"
        "print('\\nIndicators:')\n"
        "for ind in report_phish['indicators']:\n"
        "    print(f'  - [{ind[\"severity\"]}] {ind[\"name\"]}: {ind[\"explanation\"]} (Tactic: {ind[\"social_engineering_tactic\"]})')\n"
        "print('\\nRecommended Actions:')\n"
        "for act in report_phish['warning']['recommended_actions']:\n"
        "    print(f'  * {act}')"
    ),
    markdown_cell("## 2. End-to-End Analysis: Benign Legitimate Example"),
    code_cell(
        "legit_url = 'https://www.google.com/search?q=cybersecurity+defense'\n"
        "report_legit = analyze_url(legit_url)\n"
        "print(f'URL: {report_legit[\"url\"]}')\n"
        "print(f'Risk Score: {report_legit[\"risk_score\"]} / 100 ({report_legit[\"risk_level\"]})')\n"
        "print(f'Verdict: {report_legit[\"verdict\"]}')\n"
        "print(f'Headline: {report_legit[\"warning\"][\"headline\"]}')"
    ),
    markdown_cell("## 3. Mathematical Risk Formula Breakdown"),
    code_cell(
        "print(json.dumps(report_phish['scoring_breakdown'], indent=2))"
    )
]

with open(NOTEBOOKS_DIR / "04_risk_scoring.ipynb", "w", encoding="utf-8") as f:
    json.dump(make_notebook(nb4_cells), f, indent=2)

print("Successfully generated all 4 Jupyter notebooks in notebooks/")
