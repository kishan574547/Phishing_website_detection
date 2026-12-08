"""
API routes for scan history audits, user feedback submissions, and continuous monitoring telemetry.
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from typing import Optional, List, Dict, Any
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from backend.schemas import FeedbackRequest, MonitoringResponse
from backend.database import fetch_history, record_feedback, get_monitoring_metrics
from backend.security import verify_api_key
from src.utils.logger import get_logger

logger = get_logger("monitoring_routes")
router = APIRouter(prefix="/api", tags=["Monitoring & Feedback"])

@router.get("/history", dependencies=[Depends(verify_api_key)])
def get_scan_history(
    limit: int = Query(50, ge=1, le=200),
    search: Optional[str] = Query(None, description="Optional search term to filter scanned URLs")
):
    """Retrieves chronological history of analyzed URLs from SQLite storage."""
    records = fetch_history(limit=limit, search=search)
    return {
        "count": len(records),
        "history": records
    }

@router.post("/feedback", dependencies=[Depends(verify_api_key)])
def submit_feedback(payload: FeedbackRequest):
    """
    Submits user feedback to mark a prediction as false positive or false negative.
    correct_label: 0 for Legitimate, 1 for Phishing.
    """
    success = record_feedback(payload.analysis_id, payload.correct_label)
    if not success:
        raise HTTPException(status_code=404, detail=f"Scan record with ID {payload.analysis_id} not found.")
    
    label_text = "Phishing (1)" if payload.correct_label == 1 else "Legitimate (0)"
    logger.info(f"Recorded user feedback for analysis ID {payload.analysis_id}: ground truth is {label_text}")
    return {
        "status": "success",
        "message": f"Feedback recorded successfully. Ground truth updated to {label_text}."
    }

@router.get("/monitoring", response_model=MonitoringResponse)
def get_monitoring_dashboard_data():
    """Returns continuous monitoring metrics: FP/FN counts, FPR/FNR rates, risk distribution, top indicators."""
    metrics = get_monitoring_metrics()
    return metrics
