"""
ScanRepository — the only module that knows the shape of the `scans` and
`feedback` tables and how supabase-py's query builder is called.

Centralising raw Supabase calls here means ScanOrchestrator and
FeedbackService never talk to the Supabase client directly, which keeps
DB-shape knowledge in one place (parallel to how VirusTotalClient isolates
VT's response shape) and lets tests substitute a fake repository instead of
mocking supabase-py's fluent query builder.

IMPORTANT: the client is authenticated with the service-role key, which
bypasses Row Level Security. Every read here MUST explicitly filter by
user_id — RLS is not doing that job for us. See supabase/schema.sql.
"""

from __future__ import annotations

from typing import Any, Protocol

from supabase import AsyncClient

SCANS_TABLE = "scans"
FEEDBACK_TABLE = "feedback"


class ScanRepository(Protocol):
    """Structural type so tests can substitute a fake without inheriting."""

    async def insert_scan(
        self, *, task_id: str, user_id: str, scan_type: str, input_content: str
    ) -> None: ...

    async def update_scan(self, *, task_id: str, fields: dict[str, Any]) -> None: ...

    async def get_owned_scan(self, *, task_id: str, user_id: str) -> dict[str, Any] | None: ...

    async def list_scans_for_user(
        self, *, user_id: str, limit: int, offset: int
    ) -> tuple[list[dict[str, Any]], int]: ...

    async def upsert_feedback(
        self, *, scan_id: str, user_id: str, vote: str
    ) -> dict[str, Any]: ...


class SupabaseScanRepository:
    """Real implementation backed by a Supabase AsyncClient."""

    def __init__(self, client: AsyncClient) -> None:
        self._client = client

    async def insert_scan(
        self, *, task_id: str, user_id: str, scan_type: str, input_content: str
    ) -> None:
        await (
            self._client.table(SCANS_TABLE)
            .insert(
                {
                    "id": task_id,
                    "user_id": user_id,
                    "scan_type": scan_type,
                    "input_content": input_content,
                    "status": "pending",
                }
            )
            .execute()
        )

    async def update_scan(self, *, task_id: str, fields: dict[str, Any]) -> None:
        await self._client.table(SCANS_TABLE).update(fields).eq("id", task_id).execute()

    async def get_owned_scan(self, *, task_id: str, user_id: str) -> dict[str, Any] | None:
        response = (
            await self._client.table(SCANS_TABLE)
            .select("*")
            .eq("id", task_id)
            .eq("user_id", user_id)
            .maybe_single()
            .execute()
        )
        return response.data if response else None

    async def list_scans_for_user(
        self, *, user_id: str, limit: int, offset: int
    ) -> tuple[list[dict[str, Any]], int]:
        response = (
            await self._client.table(SCANS_TABLE)
            .select("*", count="exact")
            .eq("user_id", user_id)
            .order("created_at", desc=True)
            .range(offset, offset + limit - 1)
            .execute()
        )
        return response.data or [], response.count or 0

    async def upsert_feedback(
        self, *, scan_id: str, user_id: str, vote: str
    ) -> dict[str, Any]:
        response = (
            await self._client.table(FEEDBACK_TABLE)
            .upsert(
                {"scan_id": scan_id, "user_id": user_id, "vote": vote},
                on_conflict="scan_id,user_id",
            )
            .execute()
        )
        return response.data[0]
