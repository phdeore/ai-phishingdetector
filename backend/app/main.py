"""
Application entry point.

Uses the lifespan context manager (FastAPI 0.93+) to manage the httpx
client lifecycle — ensuring connections are cleanly closed on shutdown.
This is preferred over @app.on_event which is deprecated.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.routers import feedback, health, history, result, scan
from app.core.config import get_settings
from app.core.dependencies import get_vt_client
from app.core.logging import configure_logging
from app.core.supabase import get_supabase_client
from app.middleware.error_handler import register_exception_handlers

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Startup: initialise shared resources (httpx client, Supabase client).
    Shutdown: close connections gracefully.
    """
    configure_logging()
    # Warm up the singletons so the first request doesn't bear init cost
    get_vt_client()
    try:
        await get_supabase_client()
    except Exception:
        # Supabase not configured yet (no credentials) — the app should
        # still boot; scan/result/history/feedback endpoints will fail
        # until SUPABASE_URL/SUPABASE_SERVICE_ROLE_KEY are set.
        logger.warning("Supabase client could not be initialised — check SUPABASE_* env vars")
    yield
    # Clean shutdown of the shared httpx connection pool
    await get_vt_client().close()


def create_app() -> FastAPI:  # noqa: F821
    settings = get_settings()

    app = FastAPI(
        title="AI Phishing Detector API",
        description=(
            "Cloud-native phishing detection engine combining VirusTotal threat intelligence "
            "with ML-based URL and email analysis."
        ),
        version="1.0.0",
        docs_url="/docs" if settings.app_env != "production" else None,
        redoc_url="/redoc" if settings.app_env != "production" else None,
        lifespan=lifespan,
    )

    # CORS — tighten origins in production
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000"] if settings.app_env == "development" else [],
        allow_credentials=True,
        allow_methods=["POST", "GET"],
        allow_headers=["Authorization", "Content-Type"],
    )

    # Register exception handlers before routers
    register_exception_handlers(app)

    # Mount routers
    API_PREFIX = "/api/v1"
    app.include_router(health.router, prefix=API_PREFIX)
    app.include_router(scan.router, prefix=API_PREFIX)
    app.include_router(result.router, prefix=API_PREFIX)
    app.include_router(history.router, prefix=API_PREFIX)
    app.include_router(feedback.router, prefix=API_PREFIX)

    return app


app = create_app()
