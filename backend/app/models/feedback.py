"""Pydantic v2 models for the feedback API."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class Vote(str, Enum):
    UP = "up"
    DOWN = "down"


class FeedbackRequest(BaseModel):
    """Payload for POST /api/v1/feedback."""
    scan_id: str = Field(..., description="The task_id of the scan being rated")
    vote: Vote


class FeedbackResponse(BaseModel):
    scan_id: str
    vote: Vote
    created_at: datetime
