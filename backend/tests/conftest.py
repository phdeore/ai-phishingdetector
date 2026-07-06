"""
Shared pytest fixtures.

Key pattern: override FastAPI's DI container to inject mocks,
rather than monkeypatching module-level globals.
This keeps tests isolated and idiomatic FastAPI.
"""

from __future__ import annotations

from typing import AsyncGenerator
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import AsyncClient

from app.core.auth import get_current_user_id
from app.core.dependencies import get_scan_repository, get_vt_client
from app.main import create_app
from app.models.scan import VTResult, VTStats
from app.services.virustotal import VirusTotalClient
from tests.fakes import TEST_USER_ID, FakeScanRepository


# ---------------------------------------------------------------------------
# VT client fixture factory
# ---------------------------------------------------------------------------

def make_vt_result(malicious: int = 0, suspicious: int = 0, harmless: int = 70) -> VTResult:
    """Helper to build VTResult test doubles with sensible defaults."""
    return VTResult(
        scan_id="test-scan-id-abc",
        url="https://example.com",
        stats=VTStats(
            malicious=malicious,
            suspicious=suspicious,
            harmless=harmless,
            undetected=5,
        ),
        permalink="https://www.virustotal.com/gui/url/abc",
    )


@pytest.fixture
def mock_vt_client() -> MagicMock:
    client = MagicMock(spec=VirusTotalClient)
    client.get_url_report = AsyncMock(return_value=make_vt_result())
    return client


@pytest.fixture
def phishing_vt_client() -> MagicMock:
    """VT client that returns a high-malice result."""
    client = MagicMock(spec=VirusTotalClient)
    client.get_url_report = AsyncMock(return_value=make_vt_result(malicious=45, harmless=10))
    return client


# ---------------------------------------------------------------------------
# Fake scan repository fixture — see tests/fakes.py for the implementation.
#
# supabase-py's fluent query builder is awkward to mock directly (each
# chained call must return something chainable), so instead we substitute
# this dict-backed fake wherever ScanRepository is depended on.
# ---------------------------------------------------------------------------

@pytest.fixture
def fake_scan_repository() -> FakeScanRepository:
    return FakeScanRepository()


# ---------------------------------------------------------------------------
# App + HTTP client fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def app_with_mock_vt(mock_vt_client: MagicMock) -> FastAPI:
    app = create_app()
    app.dependency_overrides[get_vt_client] = lambda: mock_vt_client
    return app


@pytest.fixture
def client(app_with_mock_vt: FastAPI) -> TestClient:
    return TestClient(app_with_mock_vt)


@pytest_asyncio.fixture
async def async_client(app_with_mock_vt: FastAPI) -> AsyncGenerator[AsyncClient, None]:
    async with AsyncClient(app=app_with_mock_vt, base_url="http://test") as ac:
        yield ac


@pytest.fixture
def app_with_mocks(app_with_mock_vt: FastAPI, fake_scan_repository: FakeScanRepository) -> FastAPI:
    """App wired with a mocked VT client, a fake scan repository, and a
    fixed authenticated user — used by the scan/result/history/feedback
    router tests, which all sit behind auth and persistence."""
    app_with_mock_vt.dependency_overrides[get_current_user_id] = lambda: TEST_USER_ID
    app_with_mock_vt.dependency_overrides[get_scan_repository] = lambda: fake_scan_repository
    return app_with_mock_vt


@pytest.fixture
def client_with_mocks(app_with_mocks: FastAPI) -> TestClient:
    return TestClient(app_with_mocks, raise_server_exceptions=False)
