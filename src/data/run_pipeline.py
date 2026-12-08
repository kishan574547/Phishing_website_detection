"""
Module 1 End-to-End Execution Script:
Collects, sanitizes, balances, and creates leakage-free splits for the URL dataset.
"""
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.data.blocklist import init_blocklist
from src.data.collect import collect_raw_dataset
from src.data.clean import clean_dataset
from src.data.balance import balance_dataset
from src.data.split import split_dataset_no_leakage, save_splits
from src.utils.logger import get_logger

logger = get_logger("module_1_pipeline")

def run_module_1() -> None:
    logger.info("==================================================")
    logger.info("Starting MODULE 1: Threat Intel & Dataset Pipeline")
    logger.info("==================================================")

    # 1. Initialize threat intel blocklist
    logger.info("Step 1: Initializing Threat Intel Blocklist...")
    init_blocklist()

    # 2. Collect raw dataset (live feeds with fallback)
    logger.info("Step 2: Collecting raw dataset...")
    df_raw = collect_raw_dataset()

    # 3. Clean and sanitize URLs
    logger.info("Step 3: Cleaning and normalizing URLs...")
    df_clean = clean_dataset(df_raw)

    # 4. Balance class distribution
    logger.info("Step 4: Balancing classes via undersampling...")
    df_balanced, stats = balance_dataset(df_clean, method="undersample")

    # 5. Split with zero domain leakage
    logger.info("Step 5: Executing Group-Based Stratified Split (70/15/15)...")
    train_df, val_df, test_df = split_dataset_no_leakage(df_balanced)

    # 6. Save processed splits
    save_splits(train_df, val_df, test_df)

    logger.info("==================================================")
    logger.info("MODULE 1 COMPLETED SUCCESSFULLY!")
    logger.info(f"Processed splits saved to data/processed/")
    logger.info(f"Train size: {len(train_df)}, Val size: {len(val_df)}, Test size: {len(test_df)}")
    logger.info("==================================================")

if __name__ == "__main__":
    run_module_1()
