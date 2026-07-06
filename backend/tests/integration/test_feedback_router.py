"""Integration tests for POST /api/v1/feedback."""

from __future__ import annotations

import asyncio

from fastapi.testclient import TestClient

from tests.fakes import OTHER_USER_ID, TEST_USER_ID
from tests.integration._helpers import AUTH_HEADERS


class TestSubmitFeedback:
    def test_valid_feedback_accepted(self, client_with_mocks: TestClient, fake_scan_repository) -> None:
        asyncio.run(
            fake_scan_repository.insert_scan(
                task_id="s1", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
            )
        )
        resp = client_with_mocks.post(
            "/api/v1/feedback", json={"scan_id": "s1", "vote": "up"}, headers=AUTH_HEADERS
        )
        assert resp.status_code == 200
        assert resp.json()["vote"] == "up"

    def test_feedback_on_nonexistent_scan_returns_404(self, client_with_mocks: TestClient) -> None:
        resp = client_with_mocks.post(
            "/api/v1/feedback", json={"scan_id": "does-not-exist", "vote": "up"}, headers=AUTH_HEADERS
        )
        assert resp.status_code == 404

    def test_feedback_on_other_users_scan_returns_404(
        self, client_with_mocks: TestClient, fake_scan_repository
    ) -> None:
        asyncio.run(
            fake_scan_repository.insert_scan(
                task_id="s2", user_id=OTHER_USER_ID, scan_type="url", input_content="https://example.com"
            )
        )
        resp = client_with_mocks.post(
            "/api/v1/feedback", json={"scan_id": "s2", "vote": "up"}, headers=AUTH_HEADERS
        )
        assert resp.status_code == 404

    def test_resubmission_updates_vote(self, client_with_mocks: TestClient, fake_scan_repository) -> None:
        asyncio.run(
            fake_scan_repository.insert_scan(
                task_id="s3", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
            )
        )
        client_with_mocks.post("/api/v1/feedback", json={"scan_id": "s3", "vote": "up"}, headers=AUTH_HEADERS)
        resp = client_with_mocks.post(
            "/api/v1/feedback", json={"scan_id": "s3", "vote": "down"}, headers=AUTH_HEADERS
        )
        assert resp.status_code == 200
        assert resp.json()["vote"] == "down"
        assert len(fake_scan_repository.feedback) == 1

    def test_invalid_vote_value_returns_422(self, client_with_mocks: TestClient) -> None:
        resp = client_with_mocks.post(
            "/api/v1/feedback", json={"scan_id": "s1", "vote": "sideways"}, headers=AUTH_HEADERS
        )
        assert resp.status_code == 422

    def test_missing_auth_returns_401(self, client: TestClient) -> None:
        # Plain `client` fixture — see test_result_router.py for why this avoids
        # needing a configured Supabase client.
        resp = client.post("/api/v1/feedback", json={"scan_id": "s1", "vote": "up"})
        assert resp.status_code == 401
