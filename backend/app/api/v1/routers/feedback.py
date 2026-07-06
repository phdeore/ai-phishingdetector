"""
Feedback router — POST /api/v1/feedback

Thumbs up/down on a scan's verdict — closes the feedback loop.
"""

from __future__ import annotations

from fastapi import APIRouter, status

from app.core.dependencies import CurrentUserId, FeedbackServiceDep
from app.models.feedback import FeedbackRequest, FeedbackResponse

router = APIRouter(prefix="/feedback", tags=["feedback"])


@router.post(
    "",
    response_model=FeedbackResponse,
    status_code=status.HTTP_200_OK,
    summary="Submit thumbs up/down feedback on a scan's verdict",
    responses={
        401: {"description": "Missing or invalid bearer token"},
        404: {"description": "Scan not found or not owned by the current user"},
    },
)
async def submit_feedback(
    payload: FeedbackRequest,
    user_id: CurrentUserId,
    feedback_service: FeedbackServiceDep,
) -> FeedbackResponse:
    return await feedback_service.submit_feedback(user_id=user_id, request=payload)
