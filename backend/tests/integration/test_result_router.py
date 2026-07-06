"""Integration tests for GET /api/v1/result/{id}."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.fakes import OTHER_USER_ID
from tests.integration._helpers import AUTH_HEADERS, submit_and_wait


class TestGetResult:
    def test_poll_returns_pending_immediately_after_submit(self, client_with_mocks: TestClient) -> None:
        submit_resp = client_with_mocks.post(
            "/api/v1/scan", json={"type": "url", "content": "https://example.com"}, headers=AUTH_HEADERS
        )
        task_id = submit_resp.json()["task_id"]
        result_resp = client_with_mocks.get(f"/api/v1/result/{task_id}", headers=AUTH_HEADERS)
        assert result_resp.status_code == 200
        assert result_resp.json()["status"] in ("pending", "processing", "complete")

    def test_poll_eventually_completes_with_result(self, client_with_mocks: TestClient) -> None:
        body = submit_and_wait(client_with_mocks, {"type": "url", "content": "https://example.com"})
        assert body["status"] == "complete"
        assert body["result"] is not None
        assert body["result"]["verdict"] in ("safe", "suspicious", "phishing", "unknown")

    def test_nonexistent_task_id_returns_404(self, client_with_mocks: TestClient) -> None:
        resp = client_with_mocks.get("/api/v1/result/does-not-exist", headers=AUTH_HEADERS)
        assert resp.status_code == 404

    def test_missing_auth_returns_401(self, client: TestClient) -> None:
        # Uses the plain `client` fixture (no get_current_user_id override) so the
        # real auth dependency runs — it's resolved before the Supabase-backed
        # orchestrator dependency, so this doesn't require a configured Supabase client.
        resp = client.get("/api/v1/result/some-id")
        assert resp.status_code == 401


class TestGetResultCrossUser:
    def test_other_users_scan_returns_404(
        self, client_with_mocks: TestClient, fake_scan_repository
    ) -> None:
        import asyncio

        asyncio.run(
            fake_scan_repository.insert_scan(
                task_id="someone-elses-scan",
                user_id=OTHER_USER_ID,
                scan_type="url",
                input_content="https://example.com",
            )
        )
        resp = client_with_mocks.get("/api/v1/result/someone-elses-scan", headers=AUTH_HEADERS)
        assert resp.status_code == 404
