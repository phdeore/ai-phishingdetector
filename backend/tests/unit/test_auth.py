"""
Unit tests for the get_current_user_id auth dependency.

Tokens are signed locally with a generated EC key pair (ES256 — matching
the real Supabase project's signing algorithm, confirmed via live testing).
`_get_jwks_client` is monkeypatched to return a stub whose
`get_signing_key_from_jwt` resolves to our test key, so no network call to
a real JWKS endpoint is needed.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app.core import auth as auth_module
from app.core.auth import get_current_user_id
from app.core.exceptions import InvalidTokenError, UnauthenticatedError

TEST_USER_ID = "11111111-1111-1111-1111-111111111111"

_private_key = ec.generate_private_key(ec.SECP256R1())
_public_key = _private_key.public_key()
_wrong_private_key = ec.generate_private_key(ec.SECP256R1())


@dataclass
class _StubSigningKey:
    key: object
    algorithm_name: str = "ES256"


class _StubJwksClient:
    def get_signing_key_from_jwt(self, token: str) -> _StubSigningKey:
        return _StubSigningKey(key=_public_key)


@pytest.fixture(autouse=True)
def _stub_jwks_client(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth_module, "_get_jwks_client", lambda: _StubJwksClient())


def make_token(*, sub: str | None = TEST_USER_ID, exp_delta: int = 3600, aud: str = "authenticated") -> str:
    payload = {"sub": sub, "aud": aud, "exp": int(time.time()) + exp_delta}
    if sub is None:
        del payload["sub"]
    return jwt.encode(payload, _private_key, algorithm="ES256")


class TestGetCurrentUserId:
    @pytest.mark.asyncio
    async def test_valid_token_returns_user_id(self) -> None:
        token = make_token()
        user_id = await get_current_user_id(authorization=f"Bearer {token}")
        assert user_id == TEST_USER_ID

    @pytest.mark.asyncio
    async def test_missing_header_raises_unauthenticated(self) -> None:
        with pytest.raises(UnauthenticatedError):
            await get_current_user_id(authorization=None)

    @pytest.mark.asyncio
    async def test_malformed_header_raises_unauthenticated(self) -> None:
        with pytest.raises(UnauthenticatedError):
            await get_current_user_id(authorization="Basic abc123")

    @pytest.mark.asyncio
    async def test_expired_token_raises_invalid_token(self) -> None:
        token = make_token(exp_delta=-3600)
        with pytest.raises(InvalidTokenError):
            await get_current_user_id(authorization=f"Bearer {token}")

    @pytest.mark.asyncio
    async def test_wrong_signature_raises_invalid_token(self) -> None:
        token = jwt.encode(
            {"sub": TEST_USER_ID, "aud": "authenticated", "exp": int(time.time()) + 3600},
            _wrong_private_key,
            algorithm="ES256",
        )
        with pytest.raises(InvalidTokenError):
            await get_current_user_id(authorization=f"Bearer {token}")

    @pytest.mark.asyncio
    async def test_missing_sub_claim_raises_invalid_token(self) -> None:
        token = make_token(sub=None)
        with pytest.raises(InvalidTokenError):
            await get_current_user_id(authorization=f"Bearer {token}")

    @pytest.mark.asyncio
    async def test_malformed_token_raises_invalid_token(self) -> None:
        with pytest.raises(InvalidTokenError):
            await get_current_user_id(authorization="Bearer not-a-jwt")

    @pytest.mark.asyncio
    async def test_wrong_audience_raises_invalid_token(self) -> None:
        token = make_token(aud="something-else")
        with pytest.raises(InvalidTokenError):
            await get_current_user_id(authorization=f"Bearer {token}")
