"""
History router — GET /api/v1/history

Paginated scan history for the authenticated user.
"""

from __future__ import annotations

from fastapi import APIRouter, Query, status

from app.core.dependencies import CurrentUserId, ScanOrchestratorDep
from app.models.scan import ScanHistoryResponse

router = APIRouter(prefix="/history", tags=["history"])


@router.get(
    "",
    response_model=ScanHistoryResponse,
    status_code=status.HTTP_200_OK,
    summary="List past scans for the authenticated user",
    responses={401: {"description": "Missing or invalid bearer token"}},
)
async def get_history(
    user_id: CurrentUserId,
    orchestrator: ScanOrchestratorDep,
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> ScanHistoryResponse:
    return await orchestrator.get_history(user_id=user_id, limit=limit, offset=offset)
