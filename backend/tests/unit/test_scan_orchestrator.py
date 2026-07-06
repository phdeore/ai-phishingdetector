"""
Unit tests for ScanOrchestrator.

Uses the in-memory FakeScanRepository (see tests/conftest.py) instead of a
real Supabase client, and awaits the internal _run_and_persist coroutine
directly where a test needs deterministic completion rather than racing
the detached asyncio.create_task.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from app.core.exceptions import ResourceNotFoundError
from app.models.scan import ScanStatus, ScanSubmitRequest, ScanType, VTResult, VTStats
from app.services.email_scanner import EmailScanner
from app.services.scan_orchestrator import ScanOrchestrator
from app.services.scan_service import ScanService
from app.services.virustotal import VirusTotalClient
from tests.fakes import OTHER_USER_ID, TEST_USER_ID, FakeScanRepository


def make_orchestrator(repository: FakeScanRepository) -> ScanOrchestrator:
    vt_client = MagicMock(spec=VirusTotalClient)
    vt_client.get_url_report = AsyncMock(
        return_value=VTResult(scan_id="t", url="https://example.com", stats=VTStats(harmless=80), permalink="")
    )
    scan_service = ScanService(vt_client=vt_client)
    email_scanner = EmailScanner(scan_service=scan_service)
    return ScanOrchestrator(scan_service=scan_service, email_scanner=email_scanner, repository=repository)


class TestSubmitScan:
    @pytest.mark.asyncio
    async def test_submit_scan_inserts_pending_row_and_returns_task_id(self) -> None:
        repository = FakeScanRepository()
        orchestrator = make_orchestrator(repository)
        response = await orchestrator.submit_scan(
            user_id=TEST_USER_ID, request=ScanSubmitRequest(type=ScanType.URL, content="https://example.com")
        )
        assert response.status == ScanStatus.PENDING
        assert response.task_id in repository.scans
        assert repository.scans[response.task_id]["user_id"] == TEST_USER_ID


class TestRunAndPersist:
    @pytest.mark.asyncio
    async def test_successful_scan_marks_complete(self) -> None:
        repository = FakeScanRepository()
        orchestrator = make_orchestrator(repository)
        request = ScanSubmitRequest(type=ScanType.URL, content="https://example.com")
        await repository.insert_scan(
            task_id="t1", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
        )
        await orchestrator._run_and_persist("t1", request)
        row = repository.scans["t1"]
        assert row["status"] == "complete"
        assert row["verdict"] is not None
        assert row["result"] is not None

    @pytest.mark.asyncio
    async def test_failed_detection_marks_failed_not_raise(self) -> None:
        repository = FakeScanRepository()
        vt_client = MagicMock(spec=VirusTotalClient)
        vt_client.get_url_report = AsyncMock(side_effect=RuntimeError("boom"))
        scan_service = ScanService(vt_client=vt_client)
        email_scanner = EmailScanner(scan_service=scan_service)
        orchestrator = ScanOrchestrator(scan_service=scan_service, email_scanner=email_scanner, repository=repository)

        # Force detect_url itself to raise by patching it directly, since
        # ScanService normally degrades gracefully on VT errors.
        scan_service.detect_url = AsyncMock(side_effect=RuntimeError("boom"))  # type: ignore[method-assign]

        request = ScanSubmitRequest(type=ScanType.URL, content="https://example.com")
        await repository.insert_scan(
            task_id="t2", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
        )
        await orchestrator._run_and_persist("t2", request)  # must not raise
        row = repository.scans["t2"]
        assert row["status"] == "failed"
        assert row["error_message"] == "boom"


class TestGetResult:
    @pytest.mark.asyncio
    async def test_returns_result_for_owner(self) -> None:
        repository = FakeScanRepository()
        orchestrator = make_orchestrator(repository)
        await repository.insert_scan(
            task_id="t3", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
        )
        response = await orchestrator.get_result(user_id=TEST_USER_ID, task_id="t3")
        assert response.task_id == "t3"
        assert response.status == ScanStatus.PENDING

    @pytest.mark.asyncio
    async def test_missing_scan_raises_not_found(self) -> None:
        repository = FakeScanRepository()
        orchestrator = make_orchestrator(repository)
        with pytest.raises(ResourceNotFoundError):
            await orchestrator.get_result(user_id=TEST_USER_ID, task_id="does-not-exist")

    @pytest.mark.asyncio
    async def test_other_users_scan_raises_not_found(self) -> None:
        repository = FakeScanRepository()
        orchestrator = make_orchestrator(repository)
        await repository.insert_scan(
            task_id="t4", user_id=OTHER_USER_ID, scan_type="url", input_content="https://example.com"
        )
        with pytest.raises(ResourceNotFoundError):
            await orchestrator.get_result(user_id=TEST_USER_ID, task_id="t4")


class TestGetHistory:
    @pytest.mark.asyncio
    async def test_paginates_and_scopes_to_user(self) -> None:
        repository = FakeScanRepository()
        orchestrator = make_orchestrator(repository)
        for i in range(3):
            await repository.insert_scan(
                task_id=f"mine-{i}", user_id=TEST_USER_ID, scan_type="url", input_content="https://example.com"
            )
        await repository.insert_scan(
            task_id="not-mine", user_id=OTHER_USER_ID, scan_type="url", input_content="https://example.com"
        )

        response = await orchestrator.get_history(user_id=TEST_USER_ID, limit=2, offset=0)
        assert response.total == 3
        assert len(response.items) == 2
        assert all(item.task_id.startswith("mine-") for item in response.items)
