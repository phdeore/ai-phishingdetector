"""Shared helpers for router integration tests."""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

AUTH_HEADERS = {"Authorization": "Bearer test-token"}  # accepted because get_current_user_id is overridden


def submit_and_wait(client: TestClient, payload: dict, timeout: float = 2.0) -> dict:
    """Submit a scan and poll /result/{id} until it leaves pending/processing."""
    submit_resp = client.post("/api/v1/scan", json=payload, headers=AUTH_HEADERS)
    assert submit_resp.status_code == 202, submit_resp.text
    task_id = submit_resp.json()["task_id"]

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result_resp = client.get(f"/api/v1/result/{task_id}", headers=AUTH_HEADERS)
        body = result_resp.json()
        if body["status"] in ("complete", "failed"):
            return body
        time.sleep(0.05)

    raise AssertionError(f"Scan {task_id} did not complete within {timeout}s")
