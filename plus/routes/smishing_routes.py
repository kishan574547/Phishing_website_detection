"""
Phase 2 API Routes: Indian Smishing & Multilingual Scanner (/api/plus/smishing-scan).
"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from plus.services.smishing import get_smishing_samples, scan_indian_smishing


router = APIRouter()


class SmishingScanRequest(BaseModel):
    message: str = Field(..., min_length=2, max_length=10000, description="SMS/WhatsApp message text")


@router.post("/smishing-scan")
def smishing_scan_endpoint(payload: SmishingScanRequest):
    """Scan SMS/WhatsApp text across Indian & multilingual smishing scam packs."""
    try:
        return scan_indian_smishing(payload.message)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Smishing scan failed: {exc}")


@router.get("/smishing-samples")
def smishing_samples_endpoint():
    """Return 30+ clearly labeled SYNTHETIC multi-language Indian smishing test samples."""
    samples = get_smishing_samples()
    return {"count": len(samples), "samples": samples}
