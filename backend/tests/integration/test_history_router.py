"""Integration tests for GET /api/v1/history."""

from __future__ import annotations

import asyncio

from fastapi.testclient import TestClient

from tests.fakes import OTHER_USER_ID, TEST_USER_ID
from tests.integration._helpers import AUTH_HEADERS


class TestGetHistory:
    def test_empty_history_returns_empty_list(self, client_with_mocks: TestClient) -> None:
        resp = client_with_mocks.get("/api/v1/history", headers=AUTH_HEADERS)
        assert resp.status_code == 200
        body = resp.json()
        assert body["items"] == []
        assert body["total"] == 0

    def test_pagination_params_respected(self, client_with_mocks: TestClient, fake_scan_repository) -> None:
        async def seed() -> None:
            for i in range(5):
                await fake_scan_repository.insert_scan(
                    task_id=f"scan-{i}", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
                )

        asyncio.run(seed())

        resp = client_with_mocks.get("/api/v1/history?limit=2&offset=0", headers=AUTH_HEADERS)
        body = resp.json()
        assert body["total"] == 5
        assert len(body["items"]) == 2
        assert body["limit"] == 2
        assert body["offset"] == 0

    def test_results_scoped_to_authenticated_user(
        self, client_with_mocks: TestClient, fake_scan_repository
    ) -> None:
        async def seed() -> None:
            await fake_scan_repository.insert_scan(
                task_id="mine", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
            )
            await fake_scan_repository.insert_scan(
                task_id="not-mine", user_id=OTHER_USER_ID, scan_type="url", input_content="https://example.com"
            )

        asyncio.run(seed())

        resp = client_with_mocks.get("/api/v1/history", headers=AUTH_HEADERS)
        body = resp.json()
        assert body["total"] == 1
        assert body["items"][0]["task_id"] == "mine"

    def test_missing_auth_returns_401(self, client: TestClient) -> None:
        # Plain `client` fixture — see test_result_router.py for why this avoids
        # needing a configured Supabase client.
        resp = client.get("/api/v1/history")
        assert resp.status_code == 401
