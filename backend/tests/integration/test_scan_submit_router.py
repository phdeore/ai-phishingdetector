"""
Integration tests for POST /api/v1/scan.

Uses FastAPI's TestClient with DI overrides — no real network calls,
no real Supabase (the fake in-memory repository stands in for it).
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.integration._helpers import AUTH_HEADERS


class TestSubmitScanHappyPath:
    def test_url_scan_returns_202_with_task_id(self, client_with_mocks: TestClient) -> None:
        resp = client_with_mocks.post(
            "/api/v1/scan", json={"type": "url", "content": "https://example.com"}, headers=AUTH_HEADERS
        )
        assert resp.status_code == 202
        body = resp.json()
        assert body["status"] == "pending"
        assert body["task_id"]

    def test_email_scan_returns_202(self, client_with_mocks: TestClient) -> None:
        resp = client_with_mocks.post(
            "/api/v1/scan",
            json={"type": "email", "content": "Please verify your account at https://evil.tk/login"},
            headers=AUTH_HEADERS,
        )
        assert resp.status_code == 202
        assert resp.json()["status"] == "pending"


class TestSubmitScanValidation:
    def test_missing_type_returns_422(self, client_with_mocks: TestClient) -> None:
        resp = client_with_mocks.post("/api/v1/scan", json={"content": "https://example.com"}, headers=AUTH_HEADERS)
        assert resp.status_code == 422

    def test_invalid_url_content_returns_422(self, client_with_mocks: TestClient) -> None:
        resp = client_with_mocks.post(
            "/api/v1/scan", json={"type": "url", "content": "not-a-url"}, headers=AUTH_HEADERS
        )
        assert resp.status_code == 422

    def test_private_ip_url_returns_422(self, client_with_mocks: TestClient) -> None:
        resp = client_with_mocks.post(
            "/api/v1/scan", json={"type": "url", "content": "http://127.0.0.1/admin"}, headers=AUTH_HEADERS
        )
        assert resp.status_code == 422


class TestSubmitScanAuth:
    def test_missing_authorization_header_returns_401(self, client: TestClient) -> None:
        # Uses the plain `client` fixture (no get_current_user_id override) so the
        # real auth dependency runs — it's resolved before the Supabase-backed
        # orchestrator dependency, so this doesn't require a configured Supabase client.
        resp = client.post("/api/v1/scan", json={"type": "url", "content": "https://example.com"})
        assert resp.status_code == 401
