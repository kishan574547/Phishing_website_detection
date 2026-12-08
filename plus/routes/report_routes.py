"""
Additive API route serving plus/data/report_channels.json to the frontend.
"""
from fastapi import APIRouter, HTTPException

from plus.services.report_channels import load_report_channels


router = APIRouter()


@router.get("/report-channels")
def get_report_channels():
    """Return official reporting channels per country (read-only from JSON)."""
    try:
        return load_report_channels()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Could not load reporting channels: {exc}")
