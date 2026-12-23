"""
app/schemas.py — Pydantic v2 request/response schemas for PhishGuard API.
"""

from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class URLRequest(BaseModel):
    url: str = Field(..., description="URL to validate and analyze for phishing indicators.")


class BatchRequest(BaseModel):
    urls: List[str] = Field(..., description="List of URLs to validate and analyze (maximum 100).")


class FeatureDetail(BaseModel):
    name: str
    label: str
    value: float
    category: str
    description: str


class ShapContribution(BaseModel):
    feature: str
    label: str
    value: float
    shap_value: float
    direction: Literal["increases_risk", "decreases_risk", "neutral"]
    explanation: str


class LegacyReason(BaseModel):
    feature: str
    explanation: str
    shap_value: float


class PredictionResponse(BaseModel):
    url: str
    normalized_url: Optional[str] = None
    validation_status: Literal["valid", "invalid"]
    valid: bool
    domain_exists: Optional[bool] = None
    error_code: Optional[str] = None
    hostname: Optional[str] = None
    scheme: Optional[str] = None
    timestamp: str
    label: Literal["Phishing", "Legitimate", "Invalid URL"]
    risk_score: Optional[float] = Field(
        None,
        description="Estimated class probability P(Phishing) from Random Forest predict_proba (0.0 to 1.0). Not a guarantee.",
    )
    confidence: Optional[float] = Field(
        None,
        description="Model class probability for the predicted label (0.0 to 1.0). Not a guarantee of real-world safety.",
    )
    confidence_note: str
    risk_level: Literal["low", "medium", "high", "critical", "invalid"]
    security_status: Literal["phishing_detected", "no_indicators_detected", "invalid_url"]
    recommendation: str
    features: List[FeatureDetail] = Field(default_factory=list)
    explanations: List[ShapContribution] = Field(default_factory=list)
    reasons: List[LegacyReason] = Field(default_factory=list)
    shap_available: bool = False
    shap_base_value: Optional[float] = None
    shap_note: Optional[str] = None
    error_message: Optional[str] = None
    latency_ms: float


class BatchSummary(BaseModel):
    total_submitted: int
    valid_count: int
    invalid_count: int
    phishing_count: int
    legitimate_count: int


class BatchPredictionResponse(BaseModel):
    summary: BatchSummary
    results: List[PredictionResponse]
    latency_ms: float


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    uptime_sec: float
    model_loaded: bool
    model: str
    shap_available: bool
    feature_count: int
    version: str
    model_warning: Optional[str] = None
