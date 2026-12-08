"""
API routes for URL threat analysis and batch evaluation.
"""
import io
import csv
import json
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from backend.schemas import AnalyzeRequest, BatchAnalyzeRequest, AnalysisResponse, DirectReportRequest
from backend.database import insert_scan_record, get_db_connection
from backend.security import verify_api_key
from src.risk.analyze import analyze_url
from src.risk.message_scanner import scan_message
from src.risk.qr_scanner import scan_qr_image_bytes
from src.reports.analyst_report import generate_analyst_report_html
from src.config import ROBUSTNESS_DIR, QR_MAX_UPLOAD_BYTES
from src.utils.helpers import is_valid_url
from src.utils.logger import get_logger

class MessageScanRequest(BaseModel):
    message: str = Field(..., min_length=2, max_length=10000, description="SMS, WhatsApp, or email message text")

logger = get_logger("analyze_routes")
router = APIRouter(prefix="/api", tags=["Analysis"])

@router.post("/analyze", response_model=AnalysisResponse)
def analyze_single_url(payload: AnalyzeRequest):
    """Scans and analyzes a single URL for phishing and social engineering deception."""
    try:
        result = analyze_url(
            payload.url,
            include_html=payload.include_html,
            enable_redirect=payload.enable_redirect,
        )
        scan_id = insert_scan_record(result)
        result["id"] = scan_id
        return result
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        logger.error(f"Error analyzing URL {payload.url}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Internal analysis error processing URL.")

@router.post("/analyze/batch")
def analyze_batch_urls(payload: BatchAnalyzeRequest):
    """Scans multiple URLs in batch and records each result."""
    results = []
    for u in payload.urls:
        if not is_valid_url(u):
            continue
        try:
            res = analyze_url(u, include_html=payload.include_html)
            scan_id = insert_scan_record(res)
            res["id"] = scan_id
            results.append(res)
        except Exception as e:
            logger.warning(f"Error scanning URL {u} in batch: {e}")
            continue

    return {
        "processed_count": len(results),
        "results": results
    }

MAX_CSV_BYTES = 5 * 1024 * 1024  # 5MB strict upload limit

@router.post("/analyze/upload-csv")
async def analyze_csv_upload(file: UploadFile = File(...)):
    """Upload a CSV file with a 'url' column to scan in batch (max 5MB)."""
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only CSV files (.csv) are supported.")
    
    content = await file.read()
    if len(content) > MAX_CSV_BYTES:
        raise HTTPException(status_code=413, detail="File too large. Maximum supported CSV size is 5MB.")

    text = content.decode("utf-8", errors="ignore")
    reader = csv.reader(io.StringIO(text))
    
    header = next(reader, None)
    if not header:
        raise HTTPException(status_code=400, detail="CSV file is empty.")

    url_idx = 0
    # Locate 'url' column if present
    for idx, col in enumerate(header):
        if col.strip().lower() == "url":
            url_idx = idx
            break

    urls_to_scan = []
    for row in reader:
        if row and len(row) > url_idx and row[url_idx].strip():
            urls_to_scan.append(row[url_idx].strip())
        if len(urls_to_scan) >= 100:  # Cap at 100 per CSV upload
            break

    results = []
    for u in urls_to_scan:
        if is_valid_url(u):
            try:
                res = analyze_url(u, include_html=False)
                scan_id = insert_scan_record(res)
                res["id"] = scan_id
                results.append(res)
            except Exception:
                continue

    return {
        "uploaded_filename": file.filename,
        "scanned_count": len(results),
        "results": results
    }

@router.post("/message-scan")
def analyze_message_text(payload: MessageScanRequest):
    """
    Scans raw SMS, WhatsApp, or email text for social engineering traps:
    Extracts embedded URLs, analyzes urgency/fear language, and computes composite threat score.
    """
    try:
        res = scan_message(payload.message)
        return res
    except Exception as e:
        logger.error(f"Error scanning message: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Internal error analyzing message text.")


ALLOWED_QR_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}
ALLOWED_QR_MIME_PREFIXES = ("image/png", "image/jpeg", "image/jpg", "image/webp", "image/bmp", "image/gif")


@router.post("/qr-scan")
async def scan_qr_code_image(file: UploadFile = File(...)):
    """
    Offline QR-code image scanner (Quishing countermeasure).
    Accepts image uploads up to 2MB, decodes the QR payload locally,
    and runs extracted URLs through the defensive phishing detection pipeline.
    """
    filename = (file.filename or "").lower()
    content_type = (file.content_type or "").lower()
    has_valid_ext = any(filename.endswith(ext) for ext in ALLOWED_QR_EXTENSIONS)
    has_valid_mime = any(content_type.startswith(m) for m in ALLOWED_QR_MIME_PREFIXES)
    if not (has_valid_ext or has_valid_mime):
        raise HTTPException(status_code=400, detail="Only image files (.png, .jpg, .jpeg, .webp, .bmp, .gif) are allowed.")

    content = await file.read()
    if len(content) > QR_MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Image too large. Maximum supported size is 2MB.")

    try:
        qr_res = scan_qr_image_bytes(content)
        if qr_res.get("is_url") and qr_res.get("analysis"):
            scan_id = insert_scan_record(qr_res["analysis"])
            qr_res["analysis"]["id"] = scan_id
        return qr_res
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        logger.error(f"Error scanning QR image: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Internal error decoding QR image.")

@router.get("/reports/export/{scan_id}", response_class=HTMLResponse, dependencies=[Depends(verify_api_key)])
def export_analyst_report_by_id(scan_id: int):
    """Generates and returns a publication-ready HTML/PDF Security Analyst Report for a past scan."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail=f"Scan record #{scan_id} not found.")

    row_keys = row.keys()
    stored_top_features = (
        json.loads(row["top_contributing_features_json"])
        if "top_contributing_features_json" in row_keys and row["top_contributing_features_json"]
        else []
    )
    stored_mitre = (
        json.loads(row["mitre_techniques_json"])
        if "mitre_techniques_json" in row_keys and row["mitre_techniques_json"]
        else []
    )
    stored_principles = (
        json.loads(row["social_engineering_principles_json"])
        if "social_engineering_principles_json" in row_keys and row["social_engineering_principles_json"]
        else []
    )
    threshold_val = (
        row["threshold_applied"]
        if "threshold_applied" in row_keys and row["threshold_applied"] is not None
        else 0.45
    )

    record = {
        "id": row["id"],
        "url": row["url"],
        "verdict": row["verdict"],
        "label": row["predicted_label"],
        "probability": row["probability"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "threshold_applied": threshold_val,
        "indicators": json.loads(row["indicators_json"]) if row["indicators_json"] else [],
        "warning": json.loads(row["warning_json"]) if row["warning_json"] else {},
        "features": json.loads(row["features_json"]) if row["features_json"] else {},
        "top_contributing_features": stored_top_features,
        "mitre_techniques": stored_mitre,
        "social_engineering_principles": stored_principles,
        "timestamp": row["created_at"]
    }

    # Re-map frameworks dynamically for legacy rows or attack tags
    from src.risk.threat_mapping import map_indicators_to_frameworks
    mapping = map_indicators_to_frameworks(record["indicators"])
    if not record["mitre_techniques"]:
        record["mitre_techniques"] = mapping["mitre_techniques"]
    if not record["social_engineering_principles"]:
        record["social_engineering_principles"] = mapping["social_engineering_principles"]
    record["attack_technique_tags"] = mapping["attack_technique_tags"]

    html = generate_analyst_report_html(record)
    return HTMLResponse(content=html, headers={"Content-Disposition": f'inline; filename="Security_Report_{scan_id}.html"'})

@router.post("/reports/export-direct", response_class=HTMLResponse, dependencies=[Depends(verify_api_key)])
def export_analyst_report_direct(payload: DirectReportRequest):
    """Generates an HTML Security Analyst report from an active validated scan payload."""
    try:
        html = generate_analyst_report_html(payload.model_dump())
        return HTMLResponse(content=html)
    except Exception as e:
        logger.error(f"Error generating analyst report: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to render security report.")

@router.get("/robustness")
def get_adversarial_robustness_metrics():
    """Returns telemetry from the Phase 2 Red Team Adversarial Robustness Lab."""
    metrics_file = ROBUSTNESS_DIR / "robustness_metrics.json"
    if not metrics_file.exists():
        raise HTTPException(status_code=404, detail="Robustness metrics not found. Run robustness lab first.")
    with open(metrics_file, "r", encoding="utf-8") as f:
        return json.load(f)
