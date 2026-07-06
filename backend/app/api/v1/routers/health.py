"""
Health check endpoints.

/health/live  — liveness probe (is the process alive?)
/health/ready — readiness probe (are dependencies reachable?)

Enterprise platforms (Railway, Kubernetes) poll these. Having both
signals production-readiness to any client reviewing the codebase.
"""

from __future__ import annotations

from fastapi import APIRouter, status
from fastapi.responses import JSONResponse

router = APIRouter(prefix="/health", tags=["health"])


@router.get(
    "/live",
    status_code=status.HTTP_200_OK,
    summary="Liveness probe",
    include_in_schema=False,
)
async def liveness() -> JSONResponse:
    return JSONResponse({"status": "ok"})


@router.get(
    "/ready",
    status_code=status.HTTP_200_OK,
    summary="Readiness probe",
    include_in_schema=False,
)
async def readiness() -> JSONResponse:
    """
    TODO: Extend this to check Supabase connectivity and Redis reachability
    once those services are wired in.
    """
    return JSONResponse({"status": "ready", "services": {"db": "mocked", "cache": "mocked"}})
