"""
Supabase client provider.

Server-side only: uses the SERVICE ROLE key (bypasses RLS) because all
authorization decisions (scoping rows to a verified user_id) are enforced
in application code via the verified JWT — see app/core/auth.py and
app/services/scan_repository.py.

Cached as a module-level singleton, lazily created on first use and warmed
up at app startup (see lifespan() in app/main.py), mirroring the pattern
used for get_vt_client() in dependencies.py.
"""

from __future__ import annotations

import asyncio
import logging

from supabase import AsyncClient, create_async_client

from app.core.config import get_settings

logger = logging.getLogger(__name__)

_client: AsyncClient | None = None
_lock = asyncio.Lock()


async def get_supabase_client() -> AsyncClient:
    """
    Lazily create and cache the async Supabase client.

    Guarded with a lock (rather than @lru_cache) because construction is
    itself async — @lru_cache can't await, and without a lock concurrent
    first-requests could race and create the client twice.
    """
    global _client
    if _client is None:
        async with _lock:
            if _client is None:
                settings = get_settings()
                if not settings.supabase_url or not settings.supabase_service_role_key:
                    logger.warning(
                        "Supabase not configured — SUPABASE_URL/SUPABASE_SERVICE_ROLE_KEY missing"
                    )
                _client = await create_async_client(
                    settings.supabase_url, settings.supabase_service_role_key
                )
    return _client
