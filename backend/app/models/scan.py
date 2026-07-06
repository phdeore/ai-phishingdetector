"""
Pydantic v2 models for the scan API.

All models use strict field definitions. URL validation is handled here so the
router stays clean and the service layer receives only valid data.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, TypeAdapter, ValidationError, field_validator, model_validator
from pydantic.networks import HttpUrl

from app.utils.url_utils import is_private_host

_HTTP_URL_ADAPTER: TypeAdapter[HttpUrl] = TypeAdapter(HttpUrl)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class VerdictLabel(str, Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    PHISHING = "phishing"
    UNKNOWN = "unknown"


class ScanType(str, Enum):
    URL = "url"
    EMAIL = "email"


class ScanStatus(str, Enum):
    PENDING = "pending"
    PROCESSING = "processing"
    COMPLETE = "complete"
    FAILED = "failed"


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class ScanSubmitRequest(BaseModel):
    """Payload for POST /api/v1/scan. Accepts either a URL or raw email text."""

    type: ScanType
    content: str = Field(
        ...,
        min_length=1,
        max_length=50_000,
        description="A URL (type=url) or raw email text/headers+body (type=email)",
        examples=["https://example.com/login?token=abc123"],
    )

    @model_validator(mode="after")
    def validate_content_matches_type(self) -> ScanSubmitRequest:
        if self.type == ScanType.URL:
            try:
                parsed = _HTTP_URL_ADAPTER.validate_python(self.content)
            except ValidationError as exc:
                raise ValueError(f"Invalid URL: {exc}") from exc

            host = str(parsed.host or "")
            if is_private_host(host):
                raise ValueError(f"Scanning private/internal addresses is not permitted: {host}")
        return self


# ---------------------------------------------------------------------------
# VirusTotal sub-schemas (mirror the VT v3 API response shape)
# ---------------------------------------------------------------------------

class VTStats(BaseModel):
    """Aggregated engine vote counts from VirusTotal."""
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    timeout: int = 0


class VTResult(BaseModel):
    """Parsed VirusTotal analysis result."""
    scan_id: str
    url: str
    stats: VTStats
    permalink: str
    raw_response: dict[str, Any] = Field(default_factory=dict, exclude=True)


# ---------------------------------------------------------------------------
# Detection result models
# ---------------------------------------------------------------------------

class ScanMetadata(BaseModel):
    """Enrichment sources consulted during the scan."""
    virustotal_queried: bool = False
    cache_hit: bool = False
    engines_total: int = 0
    engines_malicious: int = 0


class ScanResult(BaseModel):
    """
    The detection payload — same shape for url and email scans.
    risk_score: 0.0 (clean) → 1.0 (confirmed phishing)
    """

    verdict: VerdictLabel
    risk_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    metadata: ScanMetadata
    explanation: str

    @model_validator(mode="after")
    def score_matches_verdict(self) -> ScanResult:
        """Sanity check: verdict and score must be consistent."""
        if self.verdict == VerdictLabel.PHISHING and self.risk_score < 0.6:
            raise ValueError("Phishing verdict requires risk_score >= 0.6")
        return self


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------

class ScanSubmitResponse(BaseModel):
    """Returned immediately by POST /api/v1/scan (202 Accepted)."""
    task_id: str
    status: ScanStatus


class ScanResultResponse(BaseModel):
    """Returned by GET /api/v1/result/{id}."""
    task_id: str
    scan_type: ScanType
    status: ScanStatus
    input_content: str
    result: ScanResult | None = None
    error_message: str | None = None
    created_at: datetime
    updated_at: datetime


class ScanSummary(BaseModel):
    """One row in the history list — lighter than the full result."""
    task_id: str
    scan_type: ScanType
    status: ScanStatus
    verdict: VerdictLabel | None = None
    risk_score: float | None = None
    created_at: datetime


class ScanHistoryResponse(BaseModel):
    """Returned by GET /api/v1/history."""
    items: list[ScanSummary]
    total: int
    limit: int
    offset: int


class ErrorDetail(BaseModel):
    """Standardised error envelope."""
    code: str
    message: str
    retry_after: int | None = None
