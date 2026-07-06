"""
Unit tests for EmailScanner.

ScanService's detect_url is exercised via a mocked VT client — these tests
verify EmailScanner's URL-extraction/fallback wiring, not scoring logic
(already covered by test_scan_service.py).
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from app.models.scan import VTResult, VTStats, VerdictLabel
from app.services.email_scanner import EmailScanner
from app.services.scan_service import ScanService
from app.services.virustotal import VirusTotalClient


def make_scanner(vt_result: VTResult | None = None) -> EmailScanner:
    client = MagicMock(spec=VirusTotalClient)
    client.get_url_report = AsyncMock(
        return_value=vt_result
        or VTResult(scan_id="t", url="https://example.com", stats=VTStats(harmless=80), permalink="")
    )
    return EmailScanner(scan_service=ScanService(vt_client=client))


class TestEmailScannerWithUrls:
    @pytest.mark.asyncio
    async def test_scans_first_url_found(self) -> None:
        scanner = make_scanner()
        text = "Please login at https://evil.tk/verify or https://second.com"
        result = await scanner.scan_email(text)
        assert result.verdict in VerdictLabel
        # lexical signal from evil.tk (suspicious TLD) should push score > 0
        assert result.risk_score > 0.0

    @pytest.mark.asyncio
    async def test_phishing_url_in_email_flagged(self) -> None:
        phishing_vt = VTResult(
            scan_id="p", url="https://evil.tk",
            stats=VTStats(malicious=60, suspicious=5, harmless=2, undetected=1), permalink="",
        )
        scanner = make_scanner(vt_result=phishing_vt)
        result = await scanner.scan_email("Urgent: verify now at https://evil.tk/account")
        assert result.verdict == VerdictLabel.PHISHING


class TestEmailScannerWithoutUrls:
    @pytest.mark.asyncio
    async def test_no_url_falls_back_to_keyword_heuristic(self) -> None:
        scanner = make_scanner()
        result = await scanner.scan_email(
            "Your PayPal account has been suspended, please urgent action required to verify."
        )
        assert result.confidence <= 0.3
        assert "no urls found" in result.explanation.lower()

    @pytest.mark.asyncio
    async def test_no_url_no_keywords_returns_unknown(self) -> None:
        scanner = make_scanner()
        result = await scanner.scan_email("Hi, let's catch up for coffee sometime this week.")
        assert result.verdict == VerdictLabel.UNKNOWN

    @pytest.mark.asyncio
    async def test_no_url_with_many_keywords_returns_suspicious(self) -> None:
        scanner = make_scanner()
        text = (
            "Urgent! Your Amazon account login must be confirmed. "
            "Click to verify your account and claim your free prize now, winner!"
        )
        result = await scanner.scan_email(text)
        assert result.verdict == VerdictLabel.SUSPICIOUS
