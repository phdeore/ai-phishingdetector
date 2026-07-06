"""
ScanOrchestrator — persistence + async task lifecycle around scan detection.

Submitting a scan writes a `pending` row and schedules the actual detection
work as a detached asyncio task, returning the task_id immediately. This is
the "async job" half of the pipeline; ScanService/EmailScanner are the pure
detection half (see their docstrings).
"""

from __future__ import annotations

import asyncio
import logging
import uuid

from app.core.exceptions import ResourceNotFoundError
from app.models.scan import (
    ScanResult,
    ScanResultResponse,
    ScanStatus,
    ScanSubmitRequest,
    ScanSubmitResponse,
    ScanSummary,
    ScanType,
    ScanHistoryResponse,
)
from app.services.email_scanner import EmailScanner
from app.services.scan_repository import ScanRepository
from app.services.scan_service import ScanService

logger = logging.getLogger(__name__)

# Strong references to in-flight background tasks — without this, asyncio
# may garbage-collect a task before it completes since nothing else holds
# a reference to it once submit_scan() returns.
_background_tasks: set[asyncio.Task] = set()


class ScanOrchestrator:
    def __init__(
        self,
        scan_service: ScanService,
        email_scanner: EmailScanner,
        repository: ScanRepository,
    ) -> None:
        self._scan_service = scan_service
        self._email_scanner = email_scanner
        self._repository = repository

    async def submit_scan(self, user_id: str, request: ScanSubmitRequest) -> ScanSubmitResponse:
        task_id = str(uuid.uuid4())

        await self._repository.insert_scan(
            task_id=task_id,
            user_id=user_id,
            scan_type=request.type.value,
            input_content=request.content,
        )

        task = asyncio.create_task(self._run_and_persist(task_id, request))
        _background_tasks.add(task)
        task.add_done_callback(_background_tasks.discard)

        return ScanSubmitResponse(task_id=task_id, status=ScanStatus.PENDING)

    async def _run_and_persist(self, task_id: str, request: ScanSubmitRequest) -> None:
        """
        Runs detached from any request context — must never raise, since
        there is no HTTP response left to attach an error to.
        """
        try:
            await self._repository.update_scan(task_id=task_id, fields={"status": "processing"})

            if request.type == ScanType.URL:
                result: ScanResult = await self._scan_service.detect_url(request.content)
            else:
                result = await self._email_scanner.scan_email(request.content)

            await self._repository.update_scan(
                task_id=task_id,
                fields={
                    "status": "complete",
                    "verdict": result.verdict.value,
                    "risk_score": result.risk_score,
                    "confidence": result.confidence,
                    "result": result.model_dump(mode="json"),
                },
            )
        except Exception as exc:  # noqa: BLE001 — detached task, must not raise
            logger.exception("Scan task failed", extra={"task_id": task_id})
            await self._repository.update_scan(
                task_id=task_id,
                fields={"status": "failed", "error_message": str(exc)},
            )

    async def get_result(self, user_id: str, task_id: str) -> ScanResultResponse:
        row = await self._repository.get_owned_scan(task_id=task_id, user_id=user_id)
        if row is None:
            # Deliberately 404 for both "doesn't exist" and "belongs to
            # someone else" — avoids leaking scan-id existence to non-owners.
            raise ResourceNotFoundError("scan", task_id)

        return ScanResultResponse(
            task_id=row["id"],
            scan_type=row["scan_type"],
            status=row["status"],
            input_content=row["input_content"],
            result=row.get("result"),
            error_message=row.get("error_message"),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    async def get_history(self, user_id: str, limit: int, offset: int) -> ScanHistoryResponse:
        rows, total = await self._repository.list_scans_for_user(
            user_id=user_id, limit=limit, offset=offset
        )
        items = [
            ScanSummary(
                task_id=row["id"],
                scan_type=row["scan_type"],
                status=row["status"],
                verdict=row.get("verdict"),
                risk_score=row.get("risk_score"),
                created_at=row["created_at"],
            )
            for row in rows
        ]
        return ScanHistoryResponse(items=items, total=total, limit=limit, offset=offset)
