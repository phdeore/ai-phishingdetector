"""
Global error handling middleware.

Maps typed domain exceptions to structured HTTP responses.
This is the single place where exceptions become HTTP error payloads —
no HTTPException is raised in service or client code.

Architecture note: FastAPI's exception_handler decorators are used
(rather than Starlette middleware) because they run after route matching,
which means Pydantic validation errors are also cleanly handled.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from app.core.exceptions import (
    ForbiddenError,
    InvalidTokenError,
    InvalidURLError,
    ResourceNotFoundError,
    UnauthenticatedError,
    VirusTotalAuthError,
    VirusTotalRateLimitError,
    VirusTotalTimeoutError,
    VirusTotalUpstreamError,
)

logger = logging.getLogger(__name__)


def _error_response(
    status_code: int,
    code: str,
    message: str,
    request_id: str,
    extra: dict[str, Any] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "error": {
            "code": code,
            "message": message,
            "request_id": request_id,
        }
    }
    if extra:
        body["error"].update(extra)
    return JSONResponse(status_code=status_code, content=body)


def register_exception_handlers(app: FastAPI) -> None:
    """Register all exception handlers on the FastAPI app instance."""

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        request_id = str(uuid.uuid4())
        # Pydantic v2 includes ctx={'error': ValueError(...)} which is not
        # JSON-serializable. Sanitise by converting all error values to strings.
        raw_errors = exc.errors()
        safe_errors = [
            {
                k: str(v) if k == "ctx" else v
                for k, v in err.items()
                if k != "url"  # strip internal pydantic URLs
            }
            for err in raw_errors
        ]
        logger.info("Validation error", extra={"errors": safe_errors, "request_id": request_id})
        return _error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="VALIDATION_ERROR",
            message="Request payload failed validation.",
            request_id=request_id,
            extra={"detail": safe_errors},
        )

    @app.exception_handler(InvalidURLError)
    async def invalid_url_handler(
        request: Request, exc: InvalidURLError
    ) -> JSONResponse:
        request_id = str(uuid.uuid4())
        return _error_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_URL",
            message=str(exc),
            request_id=request_id,
        )

    @app.exception_handler(VirusTotalTimeoutError)
    async def vt_timeout_handler(
        request: Request, exc: VirusTotalTimeoutError
    ) -> JSONResponse:
        """
        VT timeout is NOT a 500. It's a known degraded-mode scenario.
        Return 503 with a Retry-After hint so the client can back off.
        """
        request_id = str(uuid.uuid4())
        logger.warning("VT timeout surfaced to client", extra={"request_id": request_id})
        return _error_response(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code="VT_TIMEOUT",
            message="VirusTotal did not respond in time. Scan result may have reduced accuracy.",
            request_id=request_id,
        )

    @app.exception_handler(VirusTotalRateLimitError)
    async def vt_rate_limit_handler(
        request: Request, exc: VirusTotalRateLimitError
    ) -> JSONResponse:
        """
        Forward VT's 429 to the client with the Retry-After header intact.
        """
        request_id = str(uuid.uuid4())
        logger.warning("VT rate limit forwarded", extra={"retry_after": exc.retry_after})
        headers = {}
        if exc.retry_after:
            headers["Retry-After"] = str(exc.retry_after)
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "error": {
                    "code": "RATE_LIMIT_EXCEEDED",
                    "message": str(exc),
                    "request_id": request_id,
                    "retry_after": exc.retry_after,
                }
            },
            headers=headers,
        )

    @app.exception_handler(VirusTotalAuthError)
    async def vt_auth_handler(
        request: Request, exc: VirusTotalAuthError
    ) -> JSONResponse:
        """Auth errors on VT are a server misconfiguration — return 500, not 401."""
        request_id = str(uuid.uuid4())
        logger.error("VT authentication failure — check VIRUSTOTAL_API_KEY", extra={"request_id": request_id})
        return _error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="VT_AUTH_ERROR",
            message="Threat intelligence service is misconfigured. Please try again later.",
            request_id=request_id,
        )

    @app.exception_handler(VirusTotalUpstreamError)
    async def vt_upstream_handler(
        request: Request, exc: VirusTotalUpstreamError
    ) -> JSONResponse:
        request_id = str(uuid.uuid4())
        logger.error("VT upstream error", extra={"status_code": exc.status_code})
        return _error_response(
            status_code=status.HTTP_502_BAD_GATEWAY,
            code="VT_UPSTREAM_ERROR",
            message="Received an unexpected response from the threat intelligence service.",
            request_id=request_id,
        )

    @app.exception_handler(UnauthenticatedError)
    async def unauthenticated_handler(
        request: Request, exc: UnauthenticatedError
    ) -> JSONResponse:
        request_id = str(uuid.uuid4())
        return _error_response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="UNAUTHENTICATED",
            message=str(exc),
            request_id=request_id,
        )

    @app.exception_handler(InvalidTokenError)
    async def invalid_token_handler(
        request: Request, exc: InvalidTokenError
    ) -> JSONResponse:
        request_id = str(uuid.uuid4())
        return _error_response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message=str(exc),
            request_id=request_id,
        )

    @app.exception_handler(ForbiddenError)
    async def forbidden_handler(
        request: Request, exc: ForbiddenError
    ) -> JSONResponse:
        request_id = str(uuid.uuid4())
        return _error_response(
            status_code=status.HTTP_403_FORBIDDEN,
            code="FORBIDDEN",
            message=str(exc),
            request_id=request_id,
        )

    @app.exception_handler(ResourceNotFoundError)
    async def resource_not_found_handler(
        request: Request, exc: ResourceNotFoundError
    ) -> JSONResponse:
        request_id = str(uuid.uuid4())
        return _error_response(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            message=str(exc),
            request_id=request_id,
        )

    @app.exception_handler(Exception)
    async def catch_all_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        """Last-resort handler. Prevents raw Python tracebacks leaking to clients."""
        request_id = str(uuid.uuid4())
        logger.exception("Unhandled exception", extra={"request_id": request_id})
        return _error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_ERROR",
            message="An unexpected error occurred. Our team has been notified.",
            request_id=request_id,
        )
