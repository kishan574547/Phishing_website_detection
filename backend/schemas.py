"""
Pydantic Request and Response Schemas with strict validation and sanitization.
"""
from pydantic import BaseModel, Field, field_validator
from typing import List, Dict, Any, Optional

class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="Web address to scan")
    include_html: bool = Field(False, description="Enable static HTML DOM analysis")
    enable_redirect: bool = Field(False, description="Opt-in redirect-chain analysis (requires OFFLINE_MODE=False)")

    @field_validator("url")
    @classmethod
    def sanitize_url(cls, v: str) -> str:
        clean = v.strip()
        if not clean:
            raise ValueError("URL cannot be empty or whitespace only.")
        # Reject control characters or shell injection tokens
        for forbidden in ["\r", "\n", "\0", ";"]:
            if forbidden in clean:
                raise ValueError("URL contains illegal control characters.")
        return clean

class BatchAnalyzeRequest(BaseModel):
    urls: List[str] = Field(..., min_length=1, max_length=200, description="List of URLs to scan (up to 200)")
    include_html: bool = Field(False, description="Enable HTML inspection")

class FeedbackRequest(BaseModel):
    analysis_id: int = Field(..., description="Database ID of the past scan")
    correct_label: int = Field(..., ge=0, le=1, description="Ground truth label: 0 for Legitimate, 1 for Phishing")

class IndicatorSchema(BaseModel):
    id: str
    name: str
    severity: str
    weight: float
    explanation: str
    social_engineering_tactic: str

class WarningSchema(BaseModel):
    status: str
    color: str
    headline: str
    summary: str
    recommended_actions: List[str]
    indicator_count: int

class AnalysisResponse(BaseModel):
    id: Optional[int] = None
    url: str
    verdict: str
    label: int
    probability: float
    risk_score: int
    risk_level: str
    threshold_applied: Optional[float] = 0.45
    html_skipped_offline: Optional[bool] = False
    homoglyph_analysis: Optional[Dict[str, Any]] = None
    redirect_analysis: Optional[Dict[str, Any]] = None
    indicators: List[IndicatorSchema]
    warning: WarningSchema
    features: Dict[str, float]
    top_contributing_features: Optional[List[Dict[str, Any]]] = None
    mitre_techniques: Optional[List[Dict[str, Any]]] = None
    social_engineering_principles: Optional[List[str]] = None
    attack_technique_tags: Optional[List[str]] = None
    timestamp: str


class DirectReportWarningSchema(BaseModel):
    headline: Optional[str] = ""
    summary: Optional[str] = ""
    recommended_actions: List[str] = Field(default_factory=list)


class DirectReportRequest(BaseModel):
    """Strict validation schema for POST /api/reports/export-direct."""
    id: Optional[Any] = "LIVE-SCAN"
    url: str = Field(..., min_length=1, max_length=2048)
    verdict: str = Field(..., min_length=1, max_length=128)
    label: Optional[int] = Field(default=0, ge=0, le=1)
    probability: float = Field(..., ge=0.0, le=1.0)
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: str = Field(..., min_length=1, max_length=32)
    threshold_applied: Optional[float] = Field(default=0.45, ge=0.0, le=1.0)
    indicators: List[Dict[str, Any]] = Field(default_factory=list)
    warning: Optional[DirectReportWarningSchema] = Field(default_factory=DirectReportWarningSchema)
    top_contributing_features: Optional[List[Dict[str, Any]]] = Field(default_factory=list)
    mitre_techniques: Optional[List[Dict[str, Any]]] = Field(default_factory=list)
    social_engineering_principles: Optional[List[str]] = Field(default_factory=list)
    attack_technique_tags: Optional[List[str]] = Field(default_factory=list)
    timestamp: Optional[str] = None

class MonitoringResponse(BaseModel):
    total_scans: int
    total_feedback_submissions: int
    false_positives: int
    false_negatives: int
    true_positives: int
    true_negatives: int
    false_positive_rate: float
    false_negative_rate: float
    risk_distribution: Dict[str, int]
    top_indicators: List[Dict[str, Any]]
    drift_status: Optional[str] = "NORMAL"
    drift_sample_count: Optional[int] = 0
    top_drifting_features: Optional[List[Dict[str, Any]]] = None
