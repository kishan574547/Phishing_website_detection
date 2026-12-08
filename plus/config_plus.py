"""
Central configuration for PhishShield Plus (additive extension modules).
Reads PLUS_ENABLED from environment (default True). All network features remain off.
"""
import os
from pathlib import Path


def _env_bool(name: str, default: bool = True) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off", ""}


PLUS_ENABLED: bool = _env_bool("PLUS_ENABLED", default=True)
PLUS_DIR: Path = Path(__file__).resolve().parent
PROJECT_ROOT: Path = PLUS_DIR.parent
PLUS_DB_PATH: Path = PLUS_DIR / "plus_data.db"
PLUS_DATA_DIR: Path = PLUS_DIR / "data"
EXISTING_HISTORY_DB_PATH: Path = PROJECT_ROOT / "backend" / "phishing_history.db"

# Strict offline & safety limits
PLUS_OFFLINE_MODE: bool = True
MAX_EMAIL_UPLOAD_BYTES: int = 2 * 1024 * 1024  # 2MB limit for .eml uploads

# Optional extra CORS origins (comma-separated) + Chromium extension ID regex
PLUS_EXTRA_CORS_ORIGINS: list[str] = [
    o.strip()
    for o in os.environ.get("PLUS_CORS_ORIGINS", "").split(",")
    if o.strip()
]
PLUS_EXTENSION_ORIGIN_REGEX: str = r"^chrome-extension://[a-p]{32}$"
