"""
FastAPI dependency providers.

Using DI (rather than module-level singletons) means:
  - Tests can override get_vt_client() with a mock in one line.
  - The httpx client lifecycle is managed in one place.
  - No hidden global state.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated

from fastapi import Depends
from supabase import AsyncClient

from app.core.auth import get_current_user_id
from app.core.config import Settings, get_settings
from app.core.supabase import get_supabase_client
from app.services.email_scanner import EmailScanner
from app.services.feedback_service import FeedbackService
from app.services.scan_orchestrator import ScanOrchestrator
from app.services.scan_repository import ScanRepository, SupabaseScanRepository
from app.services.scan_service import ScanService
from app.services.virustotal import VirusTotalClient


@lru_cache
def get_vt_client() -> VirusTotalClient:
    """
    Singleton VirusTotal client.
    Cached so the httpx connection pool is shared across requests.
    """
    return VirusTotalClient(settings=get_settings())


def get_scan_service(
    vt_client: Annotated[VirusTotalClient, Depends(get_vt_client)],
) -> ScanService:
    return ScanService(vt_client=vt_client)


def get_email_scanner(
    scan_service: Annotated[ScanService, Depends(get_scan_service)],
) -> EmailScanner:
    return EmailScanner(scan_service=scan_service)


async def get_scan_repository(
    supabase: Annotated[AsyncClient, Depends(get_supabase_client)],
) -> ScanRepository:
    return SupabaseScanRepository(client=supabase)


def get_scan_orchestrator(
    scan_service: Annotated[ScanService, Depends(get_scan_service)],
    email_scanner: Annotated[EmailScanner, Depends(get_email_scanner)],
    repository: Annotated[ScanRepository, Depends(get_scan_repository)],
) -> ScanOrchestrator:
    return ScanOrchestrator(
        scan_service=scan_service, email_scanner=email_scanner, repository=repository
    )


def get_feedback_service(
    repository: Annotated[ScanRepository, Depends(get_scan_repository)],
) -> FeedbackService:
    return FeedbackService(repository=repository)


# Type aliases for cleaner router signatures
SettingsDep = Annotated[Settings, Depends(get_settings)]
ScanServiceDep = Annotated[ScanService, Depends(get_scan_service)]
CurrentUserId = Annotated[str, Depends(get_current_user_id)]
ScanOrchestratorDep = Annotated[ScanOrchestrator, Depends(get_scan_orchestrator)]
FeedbackServiceDep = Annotated[FeedbackService, Depends(get_feedback_service)]
