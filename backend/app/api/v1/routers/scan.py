"""
Scan router — POST /api/v1/scan

The router is intentionally thin:
  - Receives validated request
  - Delegates all business logic to ScanOrchestrator
  - Returns a task_id immediately; detection runs in the background

No scoring, no HTTP client calls, no persistence logic here.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, status

from app.core.dependencies import CurrentUserId, ScanOrchestratorDep
from app.models.scan import ScanSubmitRequest, ScanSubmitResponse

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/scan", tags=["scan"])


@router.post(
    "",
    response_model=ScanSubmitResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Submit a URL or email for phishing detection",
    description=(
        "Accepts a URL or raw email text and schedules a background scan. "
        "Returns a task_id immediately — poll GET /api/v1/result/{id} for the outcome."
    ),
    responses={
        401: {"description": "Missing or invalid bearer token"},
        422: {"description": "Request payload failed validation"},
    },
)
async def submit_scan(
    payload: ScanSubmitRequest,
    user_id: CurrentUserId,
    orchestrator: ScanOrchestratorDep,
) -> ScanSubmitResponse:
    logger.info("Scan submitted", extra={"type": payload.type, "user_id": user_id})
    return await orchestrator.submit_scan(user_id=user_id, request=payload)
