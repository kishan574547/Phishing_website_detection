"""
Feature Vector Builder and Pipeline Orchestrator.
Combines Lexical (Layer A), Domain/Network (Layer B), and optional HTML (Layer C)
into a strictly ordered, validated numerical feature vector.
Ensures identical feature ordering across training, validation, testing, and production inference.
Caches processed feature matrices to disk.
"""
import json
import sys
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional
import pandas as pd
import numpy as np

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src import config as app_config
from src.config import (
    PROCESSED_DATA_DIR, MODELS_DIR, FEATURE_NAMES_PATH,
    HTML_FEATURE_EXTRACTION_ENABLED
)
from src.features.lexical import extract_lexical_features
from src.features.domain import extract_domain_features
from src.features.html_features import extract_html_features, DEFAULT_HTML_FEATURES
from src.utils.logger import get_logger

logger = get_logger("feature_builder")

# Fixed canonical feature names ordering
LEXICAL_FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_at",
    "num_question_marks",
    "num_equals",
    "num_ampersands",
    "num_percent",
    "num_digits",
    "subdomain_count",
    "is_ip_address",
    "is_shortener",
    "suspicious_keyword_count",
    "shannon_entropy",
    "digit_to_letter_ratio",
    "has_double_slash_in_path",
    "suspicious_tld",
    "is_punycode",
    "brand_in_subdomain_or_path"
]

DOMAIN_FEATURE_NAMES = [
    "is_https",
    "has_custom_port",
    "subdomain_mismatch",
    "redirect_count_indicator",
    "domain_age_days",
    "registration_length_days",
    "dns_record_exists",
    "ssl_cert_valid"
]

HTML_FEATURE_NAMES = list(DEFAULT_HTML_FEATURES.keys())

def get_feature_names(include_html: bool = False) -> List[str]:
    """Returns canonical ordered list of feature column names."""
    names = list(LEXICAL_FEATURE_NAMES) + list(DOMAIN_FEATURE_NAMES)
    if include_html:
        names += list(HTML_FEATURE_NAMES)
    return names

def save_feature_names(names: List[str], path: Path = FEATURE_NAMES_PATH) -> None:
    """Saves ordered feature name list to JSON artifact."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(names, f, indent=2)
    logger.info(f"Saved feature list ({len(names)} features) to {path}")

def load_feature_names(path: Path = FEATURE_NAMES_PATH) -> List[str]:
    """Loads ordered feature names from JSON artifact, or defaults if not found."""
    if path.exists():
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"Could not load feature names from {path}: {e}")
    return get_feature_names(include_html=False)

def extract_features_single(
    url: str,
    include_html: bool = False,
    enable_network: bool = False
) -> pd.DataFrame:
    """
    Extracts features for a single URL and returns a 1-row DataFrame
    with canonical column ordering. Used directly by real-time prediction endpoints.
    Enforces OFFLINE_MODE: skips live HTML fetch when OFFLINE_MODE is True.
    """
    lex = extract_lexical_features(url)
    dom = extract_domain_features(url, enable_network=enable_network)
    combined = {**lex, **dom}

    html_skipped_offline = bool(include_html and app_config.OFFLINE_MODE)
    if include_html:
        html = extract_html_features(url, enable_fetch=(not app_config.OFFLINE_MODE))
        combined.update(html)

    cols = get_feature_names(include_html=include_html)
    row = {c: combined.get(c, 0.0) for c in cols}
    df = pd.DataFrame([row], columns=cols)
    df.attrs["html_skipped_offline"] = html_skipped_offline
    return df

def extract_features_batch(
    urls: List[str],
    include_html: bool = False,
    enable_network: bool = False
) -> pd.DataFrame:
    """
    Extracts features for a list of URLs with canonical column ordering.
    """
    records = []
    cols = get_feature_names(include_html=include_html)

    for url in urls:
        lex = extract_lexical_features(url)
        dom = extract_domain_features(url, enable_network=enable_network)
        combined = {**lex, **dom}
        if include_html:
            html = extract_html_features(url, enable_fetch=False)
            combined.update(html)
        records.append({c: combined.get(c, 0.0) for c in cols})

    df = pd.DataFrame(records, columns=cols)
    return df

def build_and_cache_dataset_features(
    include_html: bool = False,
    force_recompute: bool = False
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Loads train.csv, val.csv, test.csv from data/processed/,
    computes feature matrices, and caches them to disk.
    Returns (X_train, X_val, X_test).
    """
    suffix = "_with_html" if include_html else ""
    cache_train = PROCESSED_DATA_DIR / f"features_train{suffix}.csv"
    cache_val = PROCESSED_DATA_DIR / f"features_val{suffix}.csv"
    cache_test = PROCESSED_DATA_DIR / f"features_test{suffix}.csv"

    if not force_recompute and cache_train.exists() and cache_val.exists() and cache_test.exists():
        logger.info(f"Loading cached feature sets from {PROCESSED_DATA_DIR}...")
        train_feat = pd.read_csv(cache_train)
        val_feat = pd.read_csv(cache_val)
        test_feat = pd.read_csv(cache_test)
        cols = [c for c in train_feat.columns if c not in ["url", "label", "domain"]]
        save_feature_names(cols)
        return train_feat, val_feat, test_feat

    logger.info("Extracting features across train, validation, and test partitions...")
    train_df = pd.read_csv(PROCESSED_DATA_DIR / "train.csv")
    val_df = pd.read_csv(PROCESSED_DATA_DIR / "val.csv")
    test_df = pd.read_csv(PROCESSED_DATA_DIR / "test.csv")

    cols = get_feature_names(include_html=include_html)
    save_feature_names(cols)

    # Batch feature extraction
    logger.info(f"Extracting features for {len(train_df)} training URLs...")
    X_train_df = extract_features_batch(train_df["url"].tolist(), include_html=include_html)
    X_train_df["label"] = train_df["label"].values
    X_train_df["domain"] = train_df["domain"].values
    X_train_df["url"] = train_df["url"].values

    logger.info(f"Extracting features for {len(val_df)} validation URLs...")
    X_val_df = extract_features_batch(val_df["url"].tolist(), include_html=include_html)
    X_val_df["label"] = val_df["label"].values
    X_val_df["domain"] = val_df["domain"].values
    X_val_df["url"] = val_df["url"].values

    logger.info(f"Extracting features for {len(test_df)} test URLs...")
    X_test_df = extract_features_batch(test_df["url"].tolist(), include_html=include_html)
    X_test_df["label"] = test_df["label"].values
    X_test_df["domain"] = test_df["domain"].values
    X_test_df["url"] = test_df["url"].values

    # Cache to disk
    X_train_df.to_csv(cache_train, index=False)
    X_val_df.to_csv(cache_val, index=False)
    X_test_df.to_csv(cache_test, index=False)
    logger.info(f"Cached feature datasets to {PROCESSED_DATA_DIR}")

    return X_train_df, X_val_df, X_test_df

if __name__ == "__main__":
    build_and_cache_dataset_features(include_html=False, force_recompute=True)
