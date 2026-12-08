"""
Data Cleaning and Sanitization Module.
Strips whitespace, normalizes URLs, drops invalid or empty rows,
deduplicates, and adds registered domain annotations for group-based splitting.
"""
import sys
import pandas as pd
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.utils.helpers import normalize_url, is_valid_url, extract_registered_domain
from src.utils.logger import get_logger

logger = get_logger("data_cleaning")

def clean_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """
    Cleans raw URL dataset:
    - Drops empty/missing rows
    - Strips whitespace
    - Normalizes URL format
    - Validates minimum URL criteria
    - Removes duplicate normalized URLs
    - Extracts registered domain for group splitting
    - Ensures label is integer 0 or 1
    """
    initial_count = len(df)
    logger.info(f"Starting data cleaning on {initial_count} rows...")

    if "url" not in df.columns:
        raise ValueError("Dataset missing required 'url' column.")

    # Drop nulls
    df = df.dropna(subset=["url"]).copy()
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"] != ""]

    # Normalize URLs
    df["url"] = df["url"].apply(normalize_url)

    # Filter by validity
    df = df[df["url"].apply(is_valid_url)]

    # Deduplicate by normalized URL
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

    # Ensure label column exists and is binary integer
    if "label" in df.columns:
        df["label"] = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)
        df = df[df["label"].isin([0, 1])]

    # Extract registered domain for leakage-free group splitting
    df["domain"] = df["url"].apply(extract_registered_domain)
    # Drop rows where domain couldn't be extracted
    df = df[df["domain"] != "unknown_domain"].reset_index(drop=True)

    final_count = len(df)
    dropped = initial_count - final_count
    logger.info(f"Cleaning complete. Retained {final_count} valid URLs (dropped {dropped} duplicates/malformed rows).")
    return df

if __name__ == "__main__":
    from src.config import RAW_DATA_DIR
    raw_path = RAW_DATA_DIR / "raw_urls.csv"
    if raw_path.exists():
        df_raw = pd.read_csv(raw_path)
        df_clean = clean_dataset(df_raw)
        logger.info(f"Class distribution after cleaning:\n{df_clean['label'].value_counts()}")
