"""
C99 Engine Subprocess Wrapper.
Invokes the compiled native C binary (c_engine.exe) for URL parsing,
lexical feature extraction, and heuristic rule scoring.
Provides high-performance execution with automatic fallback to pure Python.
"""
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, Any, Optional

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import C_ENGINE_BIN, PROJECT_ROOT
from src.features.lexical import extract_lexical_features as py_extract_lexical
from src.utils.logger import get_logger

logger = get_logger("c_engine_wrapper")

def is_c_engine_available() -> bool:
    """Checks whether the compiled C engine binary exists and is executable."""
    return C_ENGINE_BIN.exists() and C_ENGINE_BIN.is_file()

def extract_features_via_c(url: str, timeout_sec: float = 3.0) -> Dict[str, Any]:
    """
    Calls the native C engine via subprocess.
    Returns:
        dict: {
            "engine": str,
            "url": str,
            "parsed": dict,
            "features": dict,
            "rules": dict
        }
    Falls back gracefully to pure Python lexical extraction if C binary is missing.
    """
    if is_c_engine_available():
        try:
            cmd = [str(C_ENGINE_BIN), "--url", url]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout.strip())
                return data
            else:
                logger.warning(f"C engine returned code {proc.returncode}: {proc.stderr}. Using Python fallback.")
        except Exception as e:
            logger.warning(f"Failed to invoke C engine subprocess: {e}. Falling back to Python.")

    # Pure Python Fallback
    py_features = py_extract_lexical(url)
    return {
        "engine": "python_fallback",
        "url": url,
        "parsed": {},
        "features": py_features,
        "rules": {}
    }

if __name__ == "__main__":
    test_url = "http://paypal.account-verify.xyz/login.php?user=@secure"
    res = extract_features_via_c(test_url)
    print("Engine used:", res.get("engine"))
    print("Features extracted:", len(res.get("features", {})))
    print("Heuristic score:", res.get("rules", {}).get("risk_score"))

