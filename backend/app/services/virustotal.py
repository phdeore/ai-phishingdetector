"""
Async VirusTotal v3 API client.

Design principles:
- Single responsibility: only knows how to talk to VT. No scoring logic here.
- All network calls go through a shared httpx.AsyncClient (connection pooling).
- Raises typed domain exceptions — never raw httpx errors.
- The client is injected via FastAPI's dependency system (see dependencies.py),
  so tests can swap it for a mock without patching globals.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.config import Settings
from app.core.exceptions import (
    VirusTotalAuthError,
    VirusTotalRateLimitError,
    VirusTotalTimeoutError,
    VirusTotalUpstreamError,
)
from app.models.scan import VTResult, VTStats
from app.utils.url_utils import url_to_vt_id

logger = logging.getLogger(__name__)


class VirusTotalClient:
    """
    Thin async wrapper around VirusTotal API v3 URL endpoint.

    Lifecycle:
        - Instantiated once at app startup via lifespan context.
        - Shared across all requests (httpx.AsyncClient reuses connections).
        - Closed cleanly on app shutdown.
    """

    def __init__(self, settings: Settings) -> None:
        self._api_key = settings.virustotal_api_key
        self._base_url = settings.vt_base_url
        self._timeout = settings.vt_timeout_seconds

        self._client = httpx.AsyncClient(
            headers={
                "x-apikey": self._api_key,
                "Accept": "application/json",
                "User-Agent": "PhishingDetector/1.0",
            },
            timeout=httpx.Timeout(self._timeout),
            # Connection pool: keep-alive for subsequent requests
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
        )

    async def close(self) -> None:
        await self._client.aclose()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def get_url_report(self, url: str) -> VTResult:
        """
        Fetch the existing URL analysis report from VirusTotal.

        VT caches scan results; this returns the last known verdict without
        consuming a scan quota. For fresh scans, call submit_url_for_scan first.
        """
        vt_id = url_to_vt_id(url)
        endpoint = f"{self._base_url}/urls/{vt_id}"

        logger.info("Querying VirusTotal for URL report", extra={"url": url})

        response = await self._make_request("GET", endpoint)
        return self._parse_url_report(response, url)

    async def submit_url_for_scan(self, url: str) -> str:
        """
        Submit a URL for a fresh VirusTotal scan.
        Returns the analysis ID which can be polled for results.
        This consumes one API quota unit — use sparingly.
        """
        endpoint = f"{self._base_url}/urls"
        response = await self._make_request("POST", endpoint, data={"url": url})
        return response.get("data", {}).get("id", "")

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _make_request(
        self,
        method: str,
        endpoint: str,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Execute HTTP request, map all failure modes to typed exceptions.
        Callers never see raw httpx errors.
        """
        if not self._api_key:
            raise VirusTotalAuthError("VIRUSTOTAL_API_KEY environment variable is not set")

        try:
            if method == "GET":
                resp = await self._client.get(endpoint)
            else:
                resp = await self._client.post(endpoint, data=data)

        except httpx.TimeoutException as exc:
            logger.warning("VirusTotal request timed out", extra={"endpoint": endpoint})
            raise VirusTotalTimeoutError(url=endpoint) from exc

        except httpx.NetworkError as exc:
            logger.error("VirusTotal network error", extra={"error": str(exc)})
            raise VirusTotalUpstreamError(status_code=0, detail=str(exc)) from exc

        return self._handle_response(resp)

    def _handle_response(self, resp: httpx.Response) -> dict[str, Any]:
        """Map HTTP status codes to typed domain exceptions."""
        if resp.status_code == 200:
            return resp.json()

        if resp.status_code == 401:
            raise VirusTotalAuthError("Invalid or missing VirusTotal API key")

        if resp.status_code == 403:
            raise VirusTotalAuthError("VirusTotal API key does not have permission for this endpoint")

        if resp.status_code == 429:
            retry_after = self._parse_retry_after(resp)
            logger.warning("VirusTotal rate limit hit", extra={"retry_after": retry_after})
            raise VirusTotalRateLimitError(retry_after=retry_after)

        if resp.status_code == 404:
            # URL not yet in VT database — not an error, just no history
            return {}

        raise VirusTotalUpstreamError(
            status_code=resp.status_code,
            detail=resp.text[:200],
        )

    @staticmethod
    def _parse_retry_after(resp: httpx.Response) -> int | None:
        raw = resp.headers.get("Retry-After")
        try:
            return int(raw) if raw else None
        except ValueError:
            return None

    @staticmethod
    def _parse_url_report(data: dict[str, Any], original_url: str) -> VTResult:
        """
        Extract the fields we care about from VT's nested response structure.
        VT API v3 response shape:
          data.id, data.attributes.last_analysis_stats, data.links.self
        """
        if not data:
            # 404 path — URL has no VT history
            return VTResult(
                scan_id="no-vt-history",
                url=original_url,
                stats=VTStats(),
                permalink="",
            )

        attrs = data.get("data", {}).get("attributes", {})
        stats_raw = attrs.get("last_analysis_stats", {})

        stats = VTStats(
            malicious=stats_raw.get("malicious", 0),
            suspicious=stats_raw.get("suspicious", 0),
            harmless=stats_raw.get("harmless", 0),
            undetected=stats_raw.get("undetected", 0),
            timeout=stats_raw.get("timeout", 0),
        )

        return VTResult(
            scan_id=data.get("data", {}).get("id", ""),
            url=attrs.get("url", original_url),
            stats=stats,
            permalink=data.get("data", {}).get("links", {}).get("self", ""),
            raw_response=data,
        )
