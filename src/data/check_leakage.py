"""
Domain Leakage Verification Script.
Ensures zero registered domain overlap between Train, Validation, and Test sets.
Critical defensive evaluation safeguard preventing target memorization across splits.
"""
import sys
import pandas as pd
from pathlib import Path
from typing import Dict, Any

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import PROCESSED_DATA_DIR
from src.utils.helpers import extract_registered_domain
from src.utils.logger import get_logger

logger = get_logger("domain_leakage_verifier")

def check_domain_leakage(processed_dir: Path = PROCESSED_DATA_DIR) -> Dict[str, Any]:
    """
    Validates that registered domains in train, val, and test splits are mutually exclusive.
    Prints formatted report and returns summary dict.
    """
    train_path = processed_dir / "train.csv"
    val_path = processed_dir / "val.csv"
    test_path = processed_dir / "test.csv"

    for p in [train_path, val_path, test_path]:
        if not p.exists():
            raise FileNotFoundError(f"Missing split file: {p}. Please run data pipeline first.")

    train_df = pd.read_csv(train_path)
    val_df = pd.read_csv(val_path)
    test_df = pd.read_csv(test_path)

    # Extract or use existing domain column
    for df, name in [(train_df, "Train"), (val_df, "Val"), (test_df, "Test")]:
        if "domain" not in df.columns or df["domain"].isnull().any():
            df["domain"] = df["url"].apply(extract_registered_domain)

    train_domains = set(train_df["domain"].str.lower().dropna())
    val_domains = set(val_df["domain"].str.lower().dropna())
    test_domains = set(test_df["domain"].str.lower().dropna())

    overlap_train_val = train_domains.intersection(val_domains)
    overlap_train_test = train_domains.intersection(test_domains)
    overlap_val_test = val_domains.intersection(test_domains)

    total_overlap = len(overlap_train_val) + len(overlap_train_test) + len(overlap_val_test)

    print("\n" + "=" * 65)
    print("           DATASET DOMAIN LEAKAGE AUDIT REPORT")
    print("=" * 65)
    print(f" Train Split:       {len(train_df):>5} samples across {len(train_domains):>4} registered domains")
    print(f" Validation Split:  {len(val_df):>5} samples across {len(val_domains):>4} registered domains")
    print(f" Test Split:        {len(test_df):>5} samples across {len(test_domains):>4} registered domains")
    print("-" * 65)
    print(f" Shared Domains (Train ∩ Validation): {len(overlap_train_val):>4}")
    print(f" Shared Domains (Train ∩ Test):       {len(overlap_train_test):>4}")
    print(f" Shared Domains (Validation ∩ Test): {len(overlap_val_test):>4}")
    print("-" * 65)

    if total_overlap == 0:
        print(" [PASSED] ZERO SHARED DOMAINS DETECTED.")
        print("          Strict group-based splitting verified. Generalization bounds intact.")
        print("=" * 65 + "\n")
    else:
        print(f" [FAILED] DATA LEAKAGE DETECTED! Total shared domains: {total_overlap}")
        if overlap_train_val:
            print(f"   Train-Val overlaps: {list(overlap_train_val)[:5]}")
        if overlap_train_test:
            print(f"   Train-Test overlaps: {list(overlap_train_test)[:5]}")
        if overlap_val_test:
            print(f"   Val-Test overlaps: {list(overlap_val_test)[:5]}")
        print("=" * 65 + "\n")
        sys.exit(1)

    return {
        "train_samples": len(train_df),
        "val_samples": len(val_df),
        "test_samples": len(test_df),
        "train_domains": len(train_domains),
        "val_domains": len(val_domains),
        "test_domains": len(test_domains),
        "shared_train_val": len(overlap_train_val),
        "shared_train_test": len(overlap_train_test),
        "shared_val_test": len(overlap_val_test),
        "zero_leakage_verified": total_overlap == 0
    }

if __name__ == "__main__":
    check_domain_leakage()

