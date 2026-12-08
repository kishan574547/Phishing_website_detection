"""
Centralized Configuration for ML-Based Phishing Website Detection System.
Provides type-hinted configuration for dataset paths, feature extraction,
model hyperparameters, risk scoring weights, and threat intelligence.
"""
import sys
from pathlib import Path
from typing import List, Dict, Any

# Base Directory Resolution
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# C Engine Directories & Binary
C_ENGINE_DIR = PROJECT_ROOT / "c_engine"
C_ENGINE_BIN = C_ENGINE_DIR / "c_engine.exe" if sys.platform.startswith("win") else C_ENGINE_DIR / "c_engine"

# Data Directories
DATA_DIR = PROJECT_ROOT / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
BLOCKLIST_FILE = DATA_DIR / "threat_intel_blocklist.json"
ROBUSTNESS_DIR = PROJECT_ROOT / "reports" / "robustness"

# Models and Reports
MODELS_DIR = PROJECT_ROOT / "models"
BEST_MODEL_PATH = MODELS_DIR / "best_model.joblib"
METRICS_PATH = MODELS_DIR / "metrics.json"
FEATURE_NAMES_PATH = MODELS_DIR / "feature_names.json"
THRESHOLD_CONFIG_PATH = MODELS_DIR / "threshold_config.json"
REPORTS_DIR = PROJECT_ROOT / "reports"
FIGURES_DIR = REPORTS_DIR / "figures"

# Database path for past scan history & monitoring feedback
DATABASE_PATH = PROJECT_ROOT / "backend" / "phishing_history.db"

# Ensure directories exist
for p in [RAW_DATA_DIR, PROCESSED_DATA_DIR, MODELS_DIR, REPORTS_DIR, FIGURES_DIR, ROBUSTNESS_DIR, DATABASE_PATH.parent]:
    p.mkdir(parents=True, exist_ok=True)

# Central Defensive Scope & Offline-First Settings
OFFLINE_MODE: bool = True               # Strict offline mode default (no real domain scans)
LIVE_FEEDS_ENABLED: bool = False        # Disables external feed downloads in offline mode
WHOIS_FEATURE_ENABLED: bool = False     # WHOIS disabled by default (safe offline operation)
HTML_FEATURE_EXTRACTION_ENABLED: bool = False  # Static DOM inspection behind explicit flag
REDIRECT_ANALYSIS_ENABLED: bool = False        # Opt-in redirect chain analyzer (SSRF-protected)
REDIRECT_MAX_HOPS: int = 5
REDIRECT_TIMEOUT_SEC: float = 3.0
REDIRECT_MAX_BYTES: int = 65_536               # Cap any fallback GET body at 64KB
QR_MAX_UPLOAD_BYTES: int = 2 * 1024 * 1024     # Strict 2MB cap on QR image uploads
PHISHTANK_FEED_URL: str = "http://data.phishtank.com/data/online-valid.csv"
OPENPHISH_FEED_URL: str = "https://openphish.com/feed.txt"
TRANCO_TOP_URL: str = "https://tranco-list.eu/top-1m.csv.zip"
REQUEST_TIMEOUT: int = 4                # Strict 3-5s timeout
REQUEST_SIZE_CAP_BYTES: int = 500_000   # Cap response size at ~500KB
USER_AGENT: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PhishingSecurityScanner/1.0"

# Probability Calibration and Decision Threshold Configuration
# Maximize Recall subject to Precision >= 0.90
PRECISION_FLOOR: float = 0.90
DEFAULT_DECISION_THRESHOLD: float = 0.45
CALIBRATION_METHOD: str = "isotonic"    # "isotonic" or "sigmoid"

# Dataset Split Configuration
RANDOM_STATE: int = 42
TRAIN_RATIO: float = 0.70
VAL_RATIO: float = 0.15
TEST_RATIO: float = 0.15

# Suspicious keywords for lexical analysis
SUSPICIOUS_KEYWORDS: List[str] = [
    "login", "verify", "secure", "account", "update", "bank", "paypal",
    "confirm", "signin", "password", "credential", "wallet", "banking",
    "security", "support", "service", "billing", "auth", "ebay", "amazon",
    "apple", "microsoft", "netflix", "recover", "validation", "token"
]

# Suspicious / High-Abuse TLDs
SUSPICIOUS_TLDS: List[str] = [
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "fit", "buzz",
    "cam", "surf", "cn", "ru", "icu", "rest", "party", "click", "link", "vip"
]

# High-profile brand names for impersonation detection
TARGETED_BRANDS: List[str] = [
    "paypal", "google", "apple", "microsoft", "amazon", "netflix",
    "facebook", "instagram", "chase", "wellsfargo", "bankofamerica",
    "citibank", "dropbox", "ebay", "binance", "coinbase", "whatsapp"
]

# Known URL shortener domains
SHORTENER_DOMAINS: List[str] = [
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "rebrand.ly", "cutt.ly"
]

# Adaptive Risk Scoring Formula Weights
# risk_score (0-100) = model_weight * P(phish) + heuristic_weight * Heuristics + ThreatIntel
RISK_WEIGHTS: Dict[str, float] = {
    "model_prob_weight": 0.65,    # 65% contribution from trained ML probability
    "heuristic_weight": 0.35,     # 35% contribution from rule-based suspicious indicators
    "threat_intel_override": 95.0 # Blocklist hit pushes score to >= 90 (default 95)
}

# Risk Level Classification Thresholds
RISK_THRESHOLDS: Dict[str, Dict[str, Any]] = {
    "LOW": {"min": 0, "max": 33, "label": "Low Risk", "color": "#10b981"},       # Green
    "MEDIUM": {"min": 34, "max": 66, "label": "Medium Risk", "color": "#f59e0b"}, # Amber
    "HIGH": {"min": 67, "max": 100, "label": "High Risk", "color": "#ef4444"}    # Red
}
