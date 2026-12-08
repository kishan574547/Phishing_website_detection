"""
Class Balancing Module.
Balances the distribution of phishing (1) vs legitimate (0) URLs.
Logs and reports class counts before and after.
"""
import sys
import pandas as pd
from pathlib import Path
from typing import Tuple

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import RANDOM_STATE
from src.utils.logger import get_logger

logger = get_logger("class_balancer")

def balance_dataset(
    df: pd.DataFrame,
    method: str = "undersample",
    random_state: int = RANDOM_STATE
) -> Tuple[pd.DataFrame, dict]:
    """
    Balances class representation.
    Method 'undersample' is preferred for raw URL distributions because:
    1. It preserves 100% genuine, verifiable URL syntax and domain patterns.
    2. Synthetic oversampling (like SMOTE on string tokens) introduces synthetic artifacts
       that do not correspond to real internet routing, DNS, or lexical structures.
    
    Returns:
        (balanced_df, stats_dict)
    """
    counts_before = df["label"].value_counts().to_dict()
    logger.info(f"Class distribution BEFORE balancing: {counts_before}")

    n_phish = (df["label"] == 1).sum()
    n_legit = (df["label"] == 0).sum()

    if n_phish == 0 or n_legit == 0:
        logger.warning("One class is completely empty! Returning original dataframe.")
        return df, {"before": counts_before, "after": counts_before}

    if method == "undersample":
        target_count = min(n_phish, n_legit)
        phish_sample = df[df["label"] == 1].sample(n=target_count, random_state=random_state)
        legit_sample = df[df["label"] == 0].sample(n=target_count, random_state=random_state)
        balanced_df = pd.concat([phish_sample, legit_sample], ignore_index=True)
        balanced_df = balanced_df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)
    else:
        # Default pass-through if balanced or custom
        balanced_df = df.copy()

    counts_after = balanced_df["label"].value_counts().to_dict()
    logger.info(f"Class distribution AFTER balancing: {counts_after}")

    stats = {
        "before": counts_before,
        "after": counts_after,
        "method": method
    }
    return balanced_df, stats

if __name__ == "__main__":
    pass
