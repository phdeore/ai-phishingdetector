"""
Unit tests for ScanService.

VT client is always mocked here — we're testing scoring and
orchestration logic, not HTTP calls.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from app.core.exceptions import VirusTotalRateLimitError, VirusTotalTimeoutError
from app.models.scan import VTResult, VTStats, VerdictLabel
from app.services.scan_service import ScanService
from app.services.virustotal import VirusTotalClient


def make_service(vt_result: VTResult | None = None, vt_error: Exception | None = None) -> ScanService:
    client = MagicMock(spec=VirusTotalClient)
    if vt_error:
        client.get_url_report = AsyncMock(side_effect=vt_error)
    else:
        client.get_url_report = AsyncMock(return_value=vt_result or _clean_vt_result())
    return ScanService(vt_client=client)


def _clean_vt_result() -> VTResult:
    return VTResult(
        scan_id="clean",
        url="https://example.com",
        stats=VTStats(malicious=0, suspicious=0, harmless=80, undetected=5),
        permalink="",
    )


def _phishing_vt_result() -> VTResult:
    return VTResult(
        scan_id="phish",
        url="https://evil.tk",
        stats=VTStats(malicious=60, suspicious=5, harmless=2, undetected=1),
        permalink="",
    )


class TestScanServiceVerdicts:
    @pytest.mark.asyncio
    async def test_clean_url_returns_safe(self) -> None:
        service = make_service(vt_result=_clean_vt_result())
        result = await service.detect_url("https://google.com")
        assert result.verdict == VerdictLabel.SAFE
        assert result.risk_score < 0.35

    @pytest.mark.asyncio
    async def test_phishing_url_returns_phishing_verdict(self) -> None:
        service = make_service(vt_result=_phishing_vt_result())
        result = await service.detect_url("https://evil.tk/steal")
        assert result.verdict == VerdictLabel.PHISHING
        assert result.risk_score >= 0.65

    @pytest.mark.asyncio
    async def test_suspicious_tld_raises_score(self) -> None:
        """Lexical flags alone should push a score above 0."""
        service = make_service(vt_result=_clean_vt_result())
        result = await service.detect_url("https://login-paypal-verify.xyz/account")
        # lexical contributes 0.15 weight — any positive signal is sufficient
        assert result.risk_score > 0.0

    @pytest.mark.asyncio
    async def test_ip_host_url_flagged(self) -> None:
        service = make_service(vt_result=_clean_vt_result())
        result = await service.detect_url("http://185.220.101.1/phish")
        assert result.risk_score > 0.0  # IP host flag contributes via 0.15 lexical weight

    @pytest.mark.asyncio
    async def test_vt_timeout_degrades_confidence(self) -> None:
        """VT timeout + no ML = -0.20 -0.25 = confidence 0.55 max."""
        service = make_service(vt_error=VirusTotalTimeoutError(url="https://example.com"))
        result = await service.detect_url("https://example.com")
        assert result.confidence <= 0.6
        assert result.verdict in VerdictLabel  # still returns a verdict

    @pytest.mark.asyncio
    async def test_vt_rate_limit_degrades_gracefully(self) -> None:
        service = make_service(vt_error=VirusTotalRateLimitError(retry_after=60))
        result = await service.detect_url("https://example.com")
        assert result.metadata.virustotal_queried is False

    @pytest.mark.asyncio
    async def test_metadata_reflects_vt_query(self) -> None:
        service = make_service(vt_result=_clean_vt_result())
        result = await service.detect_url("https://example.com")
        assert result.metadata.virustotal_queried is True
        assert result.metadata.engines_total > 0

    @pytest.mark.asyncio
    async def test_explanation_mentions_malicious_engines(self) -> None:
        service = make_service(vt_result=_phishing_vt_result())
        result = await service.detect_url("https://evil.tk")
        assert "engine" in result.explanation.lower() or "malicious" in result.explanation.lower()
