"""
Phase 3 API Routes: Offline Email Analyzer (/api/plus/email-scan).
Accepts multipart .eml file upload (<= 2MB) or JSON/form raw email text.
"""
from fastapi import APIRouter, HTTPException, Request, UploadFile

from plus.config_plus import MAX_EMAIL_UPLOAD_BYTES
from plus.services.email_analyzer import analyze_email_bytes, list_email_samples


router = APIRouter()


@router.post("/email-scan")
async def email_scan_endpoint(request: Request):
    """Parse an uploaded .eml file (max 2MB) or pasted raw RFC822 email offline."""
    content_type = (request.headers.get("content-type") or "").lower()
    raw_bytes: bytes = b""

    if "multipart/form-data" in content_type:
        form = await request.form()
        uploaded = form.get("file")
        raw_text = form.get("raw_email")

        if isinstance(uploaded, UploadFile) or hasattr(uploaded, "read"):
            filename = (getattr(uploaded, "filename", "") or "").lower()
            if filename and not (filename.endswith(".eml") or filename.endswith(".txt")):
                raise HTTPException(status_code=400, detail="Only .eml or .txt email files are supported.")
            raw_bytes = await uploaded.read()
            if len(raw_bytes) > MAX_EMAIL_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Email file exceeds maximum 2MB size limit.")
        elif isinstance(raw_text, str) and raw_text.strip():
            raw_bytes = raw_text.encode("utf-8", errors="replace")
        else:
            raise HTTPException(status_code=400, detail="Provide a .eml file upload or raw_email text.")

    elif "application/json" in content_type:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON payload.")
        raw_text = (body or {}).get("raw_email", "")
        if not isinstance(raw_text, str) or not raw_text.strip():
            raise HTTPException(status_code=400, detail="raw_email field must be a non-empty string.")
        raw_bytes = raw_text.encode("utf-8", errors="replace")
        if len(raw_bytes) > MAX_EMAIL_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Email content exceeds maximum 2MB size limit.")
    else:
        raw_bytes = await request.body()
        if len(raw_bytes) > MAX_EMAIL_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Email payload exceeds maximum 2MB size limit.")

    try:
        return analyze_email_bytes(raw_bytes)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Email analysis failed: {exc}")


@router.get("/email-samples")
def email_samples_endpoint():
    """List synthetic offline .eml sample files."""
    samples = list_email_samples()
    return {"count": len(samples), "samples": samples}
