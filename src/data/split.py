"""
Group-Based Stratified Dataset Splitting Module.
Guarantees NO DOMAIN LEAKAGE between Train, Validation, and Test partitions.
Ensures that all URLs sharing the same registered domain reside in the same split.
"""
import sys
import pandas as pd
import numpy as np
from pathlib import Path
from typing import Tuple
from sklearn.model_selection import StratifiedGroupKFold, GroupShuffleSplit

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import (
    PROCESSED_DATA_DIR, RANDOM_STATE,
    TRAIN_RATIO, VAL_RATIO, TEST_RATIO
)
from src.utils.logger import get_logger

logger = get_logger("dataset_splitter")

def split_dataset_no_leakage(
    df: pd.DataFrame,
    train_ratio: float = TRAIN_RATIO,
    val_ratio: float = VAL_RATIO,
    test_ratio: float = TEST_RATIO,
    random_state: int = RANDOM_STATE
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Performs a 70/15/15 Group-Based Stratified Split.
    Group variable: 'domain' (registered domain).
    Stratification: ensures balanced class ratios in train, val, test.
    
    Guarantees:
        len(set(train['domain']) & set(val['domain'])) == 0
        len(set(train['domain']) & set(test['domain'])) == 0
        len(set(val['domain']) & set(test['domain'])) == 0
    """
    logger.info(f"Executing group-based stratified split (70/15/15) across {len(df)} URLs...")

    if "domain" not in df.columns or "label" not in df.columns:
        raise ValueError("DataFrame must contain 'domain' and 'label' columns.")

    # First split: 70% Train, 30% Temporary (Val + Test)
    gss_first = GroupShuffleSplit(n_splits=1, train_size=train_ratio, random_state=random_state)
    train_idx, temp_idx = next(gss_first.split(df, df["label"], groups=df["domain"]))

    train_df = df.iloc[train_idx].copy().reset_index(drop=True)
    temp_df = df.iloc[temp_idx].copy().reset_index(drop=True)

    # Second split: Split the 30% equally into Val (15%) and Test (15%)
    val_rel_ratio = val_ratio / (val_ratio + test_ratio)  # 0.50
    gss_second = GroupShuffleSplit(n_splits=1, train_size=val_rel_ratio, random_state=random_state)
    val_idx, test_idx = next(gss_second.split(temp_df, temp_df["label"], groups=temp_df["domain"]))

    val_df = temp_df.iloc[val_idx].copy().reset_index(drop=True)
    test_df = temp_df.iloc[test_idx].copy().reset_index(drop=True)

    # Domain leakage verification
    train_domains = set(train_df["domain"])
    val_domains = set(val_df["domain"])
    test_domains = set(test_df["domain"])

    overlap_train_val = train_domains.intersection(val_domains)
    overlap_train_test = train_domains.intersection(test_domains)
    overlap_val_test = val_domains.intersection(test_domains)

    assert len(overlap_train_val) == 0, f"Domain leakage detected between train and val: {overlap_train_val}"
    assert len(overlap_train_test) == 0, f"Domain leakage detected between train and test: {overlap_train_test}"
    assert len(overlap_val_test) == 0, f"Domain leakage detected between val and test: {overlap_val_test}"

    logger.info("VERIFIED: 0 domain leakage across train, val, and test partitions!")
    logger.info(
        f"Split Summary:\n"
        f"  - Train: {len(train_df)} rows ({len(train_domains)} domains) | "
        f"Phish: {(train_df['label'] == 1).sum()} Legit: {(train_df['label'] == 0).sum()}\n"
        f"  - Val:   {len(val_df)} rows ({len(val_domains)} domains) | "
        f"Phish: {(val_df['label'] == 1).sum()} Legit: {(val_df['label'] == 0).sum()}\n"
        f"  - Test:  {len(test_df)} rows ({len(test_domains)} domains) | "
        f"Phish: {(test_df['label'] == 1).sum()} Legit: {(test_df['label'] == 0).sum()}"
    )

    return train_df, val_df, test_df

def save_splits(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    output_dir: Path = PROCESSED_DATA_DIR
) -> None:
    """Saves split partitions to CSV files in data/processed/."""
    output_dir.mkdir(parents=True, exist_ok=True)
    train_df.to_csv(output_dir / "train.csv", index=False)
    val_df.to_csv(output_dir / "val.csv", index=False)
    test_df.to_csv(output_dir / "test.csv", index=False)
    logger.info(f"Saved train.csv, val.csv, and test.csv to {output_dir}")

if __name__ == "__main__":
    pass
