"""
Unit tests for VirusTotalClient.

Uses respx to intercept httpx calls — no real network traffic.
respx is designed specifically for testing httpx-based code.
"""

from __future__ import annotations

import pytest
import respx
from httpx import Response

from app.core.config import Settings
from app.core.exceptions import (
    VirusTotalAuthError,
    VirusTotalRateLimitError,
    VirusTotalTimeoutError,
    VirusTotalUpstreamError,
)
from app.services.virustotal import VirusTotalClient

VT_BASE = "https://www.virustotal.com/api/v3"

FAKE_VT_RESPONSE = {
    "data": {
        "id": "u-abc123",
        "type": "url",
        "links": {"self": "https://www.virustotal.com/gui/url/abc123"},
        "attributes": {
            "url": "https://example.com",
            "last_analysis_stats": {
                "malicious": 2,
                "suspicious": 1,
                "harmless": 68,
                "undetected": 4,
                "timeout": 0,
            },
        },
    }
}


def make_client() -> VirusTotalClient:
    settings = Settings(virustotal_api_key="test-key-abc")
    return VirusTotalClient(settings=settings)


class TestGetUrlReport:
    @pytest.mark.asyncio
    @respx.mock
    async def test_successful_report_parsed_correctly(self) -> None:
        respx.get(url__regex=r".*/urls/.*").mock(
            return_value=Response(200, json=FAKE_VT_RESPONSE)
        )
        client = make_client()
        result = await client.get_url_report("https://example.com")
        assert result.stats.malicious == 2
        assert result.stats.harmless == 68
        assert result.scan_id == "u-abc123"
        await client.close()

    @pytest.mark.asyncio
    @respx.mock
    async def test_404_returns_empty_result(self) -> None:
        respx.get(url__regex=r".*/urls/.*").mock(return_value=Response(404))
        client = make_client()
        result = await client.get_url_report("https://newdomain.example")
        assert result.scan_id == "no-vt-history"
        assert result.stats.malicious == 0
        await client.close()

    @pytest.mark.asyncio
    @respx.mock
    async def test_401_raises_auth_error(self) -> None:
        respx.get(url__regex=r".*/urls/.*").mock(return_value=Response(401))
        client = make_client()
        with pytest.raises(VirusTotalAuthError):
            await client.get_url_report("https://example.com")
        await client.close()

    @pytest.mark.asyncio
    @respx.mock
    async def test_429_raises_rate_limit_error(self) -> None:
        respx.get(url__regex=r".*/urls/.*").mock(
            return_value=Response(429, headers={"Retry-After": "60"})
        )
        client = make_client()
        with pytest.raises(VirusTotalRateLimitError) as exc_info:
            await client.get_url_report("https://example.com")
        assert exc_info.value.retry_after == 60
        await client.close()

    @pytest.mark.asyncio
    @respx.mock
    async def test_500_raises_upstream_error(self) -> None:
        respx.get(url__regex=r".*/urls/.*").mock(
            return_value=Response(500, text="Internal Server Error")
        )
        client = make_client()
        with pytest.raises(VirusTotalUpstreamError) as exc_info:
            await client.get_url_report("https://example.com")
        assert exc_info.value.status_code == 500
        await client.close()

    @pytest.mark.asyncio
    @respx.mock
    async def test_timeout_raises_timeout_error(self) -> None:
        import httpx
        respx.get(url__regex=r".*/urls/.*").mock(side_effect=httpx.TimeoutException("timed out"))
        client = make_client()
        with pytest.raises(VirusTotalTimeoutError):
            await client.get_url_report("https://example.com")
        await client.close()

    @pytest.mark.asyncio
    async def test_missing_api_key_raises_auth_error(self) -> None:
        settings = Settings(virustotal_api_key="")
        client = VirusTotalClient(settings=settings)
        with pytest.raises(VirusTotalAuthError, match="not set"):
            await client.get_url_report("https://example.com")
        await client.close()
