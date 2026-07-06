"""
Authentication dependency — verifies Supabase-issued JWT bearer tokens.

We do NOT implement login/register; Supabase Auth (client-side SDK) issues
the token. This module's only job is to verify the token's signature and
expiry, then extract the user id (JWT 'sub' claim) for use in scoping our
own queries — see app/services/scan_repository.py for where user_id is
applied as an explicit filter (RLS is bypassed server-side via the
service-role key, so this is the real authorization boundary).

Verification uses the project's JWKS endpoint (asymmetric ES256 signing
keys), confirmed live against a real Supabase-issued token — this project
is on Supabase's current key-rotation model, not the legacy shared
HS256 "JWT Secret". PyJWKClient handles fetching + caching the public keys
and matching by `kid`.
"""

from __future__ import annotations

import logging
from typing import Annotated

import jwt
from fastapi import Header

from app.core.config import get_settings
from app.core.exceptions import InvalidTokenError, UnauthenticatedError

logger = logging.getLogger(__name__)

_jwks_client: jwt.PyJWKClient | None = None


def _get_jwks_client() -> jwt.PyJWKClient:
    global _jwks_client
    if _jwks_client is None:
        settings = get_settings()
        jwks_url = f"{settings.supabase_url}/auth/v1/.well-known/jwks.json"
        _jwks_client = jwt.PyJWKClient(jwks_url, cache_keys=True)
    return _jwks_client


async def get_current_user_id(
    authorization: Annotated[str | None, Header()] = None,
) -> str:
    """
    Extract and verify the bearer token from the Authorization header.
    Returns the Supabase user id (uuid string) from the 'sub' claim.
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise UnauthenticatedError("Missing or malformed Authorization header")

    token = authorization.removeprefix("Bearer ").strip()

    try:
        signing_key = _get_jwks_client().get_signing_key_from_jwt(token)
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=[signing_key.algorithm_name],
            audience="authenticated",  # Supabase's default JWT audience claim
        )
    except jwt.PyJWTError as exc:
        logger.info("JWT verification failed", extra={"error": str(exc)})
        raise InvalidTokenError(f"Invalid or expired token: {exc}") from exc

    user_id = payload.get("sub")
    if not user_id:
        raise InvalidTokenError("Token missing 'sub' claim")

    return user_id
