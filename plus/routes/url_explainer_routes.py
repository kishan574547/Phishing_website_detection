"""
Phase 1 API Route: Explainable URL Visualizer (/api/plus/url-explain).
"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from plus.services.url_explainer import explain_url_visual


router = APIRouter()


class UrlExplainRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="URL to dissect visually")


@router.post("/url-explain")
def explain_url_endpoint(payload: UrlExplainRequest):
    """Dissect a URL into risk-labeled structural segments, brand mismatch comparison, and plain-English summary."""
    try:
        return explain_url_visual(payload.url)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"URL explanation failed: {exc}")
