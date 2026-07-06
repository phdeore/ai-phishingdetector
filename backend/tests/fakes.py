"""
Shared test doubles/constants used by both conftest.py fixtures and
individual unit test modules.

Kept out of conftest.py so it can be imported directly (`from tests.fakes
import ...`) without triggering pytest's own conftest auto-import twice
under two different module names.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

TEST_USER_ID = "11111111-1111-1111-1111-111111111111"
OTHER_USER_ID = "22222222-2222-2222-2222-222222222222"


class FakeScanRepository:
    """In-memory stand-in for SupabaseScanRepository — see ScanRepository Protocol."""

    def __init__(self) -> None:
        self.scans: dict[str, dict[str, Any]] = {}
        self.feedback: dict[tuple[str, str], dict[str, Any]] = {}

    async def insert_scan(
        self, *, task_id: str, user_id: str, scan_type: str, input_content: str
    ) -> None:
        now = datetime.now(timezone.utc)
        self.scans[task_id] = {
            "id": task_id,
            "user_id": user_id,
            "scan_type": scan_type,
            "input_content": input_content,
            "status": "pending",
            "verdict": None,
            "risk_score": None,
            "confidence": None,
            "result": None,
            "error_message": None,
            "created_at": now,
            "updated_at": now,
        }

    async def update_scan(self, *, task_id: str, fields: dict[str, Any]) -> None:
        row = self.scans[task_id]
        row.update(fields)
        row["updated_at"] = datetime.now(timezone.utc)

    async def get_owned_scan(self, *, task_id: str, user_id: str) -> dict[str, Any] | None:
        row = self.scans.get(task_id)
        if row and row["user_id"] == user_id:
            return dict(row)
        return None

    async def list_scans_for_user(
        self, *, user_id: str, limit: int, offset: int
    ) -> tuple[list[dict[str, Any]], int]:
        rows = [r for r in self.scans.values() if r["user_id"] == user_id]
        rows.sort(key=lambda r: r["created_at"], reverse=True)
        total = len(rows)
        return rows[offset : offset + limit], total

    async def upsert_feedback(
        self, *, scan_id: str, user_id: str, vote: str
    ) -> dict[str, Any]:
        row = {
            "scan_id": scan_id,
            "user_id": user_id,
            "vote": vote,
            "created_at": datetime.now(timezone.utc),
        }
        self.feedback[(scan_id, user_id)] = row
        return row
