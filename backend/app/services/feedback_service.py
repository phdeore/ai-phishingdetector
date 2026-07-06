"""FeedbackService — records thumbs up/down votes on a scan's verdict."""

from __future__ import annotations

from app.core.exceptions import ResourceNotFoundError
from app.models.feedback import FeedbackRequest, FeedbackResponse
from app.services.scan_repository import ScanRepository


class FeedbackService:
    def __init__(self, repository: ScanRepository) -> None:
        self._repository = repository

    async def submit_feedback(self, user_id: str, request: FeedbackRequest) -> FeedbackResponse:
        scan = await self._repository.get_owned_scan(task_id=request.scan_id, user_id=user_id)
        if scan is None:
            raise ResourceNotFoundError("scan", request.scan_id)

        row = await self._repository.upsert_feedback(
            scan_id=request.scan_id, user_id=user_id, vote=request.vote.value
        )
        return FeedbackResponse(
            scan_id=row["scan_id"],
            vote=row["vote"],
            created_at=row["created_at"],
        )
