"""
Domain-specific exceptions.

Raising typed exceptions (rather than raw HTTPException) from service layer keeps
business logic decoupled from HTTP transport. The middleware converts these to
appropriate HTTP responses.
"""


class PhishingDetectorError(Exception):
    """Base exception for all application errors."""


class VirusTotalTimeoutError(PhishingDetectorError):
    """Raised when VirusTotal does not respond within the configured timeout."""

    def __init__(self, url: str) -> None:
        self.url = url
        super().__init__(f"VirusTotal timed out scanning: {url}")


class VirusTotalRateLimitError(PhishingDetectorError):
    """Raised when VirusTotal returns HTTP 429 (rate limit exceeded)."""

    def __init__(self, retry_after: int | None = None) -> None:
        self.retry_after = retry_after
        msg = "VirusTotal rate limit exceeded"
        if retry_after:
            msg += f" — retry after {retry_after}s"
        super().__init__(msg)


class VirusTotalAuthError(PhishingDetectorError):
    """Raised when the VirusTotal API key is missing or invalid (HTTP 401/403)."""


class VirusTotalUpstreamError(PhishingDetectorError):
    """Raised for unexpected non-2xx responses from VirusTotal."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        super().__init__(f"VirusTotal error {status_code}: {detail}")


class InvalidURLError(PhishingDetectorError):
    """Raised when the submitted URL fails validation."""

    def __init__(self, url: str) -> None:
        self.url = url
        super().__init__(f"Invalid or unsupported URL: {url}")


class UnauthenticatedError(PhishingDetectorError):
    """Raised when no valid bearer token is present."""


class InvalidTokenError(PhishingDetectorError):
    """Raised when the JWT signature/claims fail verification."""


class ForbiddenError(PhishingDetectorError):
    """Raised when an authenticated user attempts to access another user's resource."""


class ResourceNotFoundError(PhishingDetectorError):
    """Raised when a requested scan/feedback resource does not exist."""

    def __init__(self, resource: str, resource_id: str) -> None:
        self.resource = resource
        self.resource_id = resource_id
        super().__init__(f"{resource} not found: {resource_id}")
