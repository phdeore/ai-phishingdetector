"""Unit tests for FeedbackService."""

from __future__ import annotations

import pytest

from app.core.exceptions import ResourceNotFoundError
from app.models.feedback import FeedbackRequest, Vote
from app.services.feedback_service import FeedbackService
from tests.fakes import OTHER_USER_ID, TEST_USER_ID, FakeScanRepository


class TestSubmitFeedback:
    @pytest.mark.asyncio
    async def test_records_vote_for_owned_scan(self) -> None:
        repository = FakeScanRepository()
        await repository.insert_scan(
            task_id="s1", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
        )
        service = FeedbackService(repository=repository)

        response = await service.submit_feedback(
            user_id=TEST_USER_ID, request=FeedbackRequest(scan_id="s1", vote=Vote.UP)
        )
        assert response.scan_id == "s1"
        assert response.vote == Vote.UP

    @pytest.mark.asyncio
    async def test_resubmission_upserts_vote(self) -> None:
        repository = FakeScanRepository()
        await repository.insert_scan(
            task_id="s1", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
        )
        service = FeedbackService(repository=repository)

        await service.submit_feedback(user_id=TEST_USER_ID, request=FeedbackRequest(scan_id="s1", vote=Vote.UP))
        response = await service.submit_feedback(
            user_id=TEST_USER_ID, request=FeedbackRequest(scan_id="s1", vote=Vote.DOWN)
        )
        assert response.vote == Vote.DOWN
        assert len(repository.feedback) == 1

    @pytest.mark.asyncio
    async def test_nonexistent_scan_raises_not_found(self) -> None:
        repository = FakeScanRepository()
        service = FeedbackService(repository=repository)
        with pytest.raises(ResourceNotFoundError):
            await service.submit_feedback(
                user_id=TEST_USER_ID, request=FeedbackRequest(scan_id="does-not-exist", vote=Vote.UP)
            )

    @pytest.mark.asyncio
    async def test_other_users_scan_raises_not_found(self) -> None:
        repository = FakeScanRepository()
        await repository.insert_scan(
            task_id="s2", user_id=OTHER_USER_ID, scan_type="url", input_content="https://example.com"
        )
        service = FeedbackService(repository=repository)
        with pytest.raises(ResourceNotFoundError):
            await service.submit_feedback(user_id=TEST_USER_ID, request=FeedbackRequest(scan_id="s2", vote=Vote.UP))
