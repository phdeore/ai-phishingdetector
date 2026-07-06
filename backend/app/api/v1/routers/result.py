"""
Result router — GET /api/v1/result/{id}

Poll for the outcome of a background scan submitted via POST /api/v1/scan.
"""

from __future__ import annotations

from fastapi import APIRouter, status

from app.core.dependencies import CurrentUserId, ScanOrchestratorDep
from app.models.scan import ScanResultResponse

router = APIRouter(prefix="/result", tags=["result"])


@router.get(
    "/{task_id}",
    response_model=ScanResultResponse,
    status_code=status.HTTP_200_OK,
    summary="Poll for a scan's result",
    responses={
        401: {"description": "Missing or invalid bearer token"},
        404: {"description": "Scan not found or not owned by the current user"},
    },
)
async def get_result(
    task_id: str,
    user_id: CurrentUserId,
    orchestrator: ScanOrchestratorDep,
) -> ScanResultResponse:
    return await orchestrator.get_result(user_id=user_id, task_id=task_id)
