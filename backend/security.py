"""
Optional API Key authentication dependency for administrative/protected endpoints.
- When env var API_KEY is unset or empty: allows open local development access.
- When env var API_KEY is set: requires matching `X-API-Key` HTTP header.
"""
import hmac
import os
from typing import Optional
from fastapi import Header, HTTPException


def verify_api_key(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")) -> None:
    """Validates `X-API-Key` header against `API_KEY` environment variable if configured."""
    expected_key = os.environ.get("API_KEY", "").strip()
    if not expected_key:
        # Local dev open access when API_KEY is not configured
        return None
    provided = (x_api_key or "").strip()
    if not provided or not hmac.compare_digest(provided, expected_key):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: missing or invalid X-API-Key header."
        )
    return None
