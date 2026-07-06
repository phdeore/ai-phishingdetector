"""
Integration tests for the /api/v1/health endpoints.

Moved out of the old test_scan_router.py when that file was replaced by
per-resource router test files.
"""

from __future__ import annotations

from fastapi.testclient import TestClient


class TestHealthEndpoints:
    def test_liveness_returns_200(self, client: TestClient) -> None:
        resp = client.get("/api/v1/health/live")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    def test_readiness_returns_200(self, client: TestClient) -> None:
        resp = client.get("/api/v1/health/ready")
        assert resp.status_code == 200
