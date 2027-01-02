from __future__ import annotations

import threading
import time
from typing import Any

import httpx
import jwt
from fastapi import HTTPException, Request, status
from jwt.algorithms import RSAAlgorithm

from .config import settings

ALLOWED_JWT_ALGS = ["RS256"]


class JWKSCache:
    def __init__(self, jwks_url: str, ttl_s: int, cooldown_s: int) -> None:
        self._jwks_url = jwks_url
        self._ttl_s = ttl_s
        self._cooldown_s = cooldown_s
        self._lock = threading.Lock()
        self._keys: dict[str, dict[str, Any]] = {}
        self._fetched_at = 0.0
        self._last_attempt_at = 0.0

    def _fetch_jwks(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and self._keys and (now - self._fetched_at) < self._ttl_s:
            return
        if force and self._last_attempt_at and (now - self._last_attempt_at) < self._cooldown_s:
            return

        self._last_attempt_at = now
        try:
            with httpx.Client(timeout=settings.http_timeout_s) as client:
                resp = client.get(self._jwks_url)
                resp.raise_for_status()
                body = resp.json()
        except Exception as exc:
            if not self._keys:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Identity provider JWKS unavailable",
                ) from exc
            return

        raw_keys = body.get("keys")
        if not isinstance(raw_keys, list):
            if not self._keys:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Invalid JWKS payload",
                )
            return

        parsed: dict[str, dict[str, Any]] = {}
        for jwk in raw_keys:
            kid = jwk.get("kid")
            if isinstance(kid, str) and kid:
                parsed[kid] = jwk
        self._keys = parsed
        self._fetched_at = now

    def get_key(self, kid: str) -> dict[str, Any] | None:
        with self._lock:
            now = time.monotonic()
            if not self._keys or (now - self._fetched_at) >= self._ttl_s:
                self._fetch_jwks(force=False)
            if kid in self._keys:
                return self._keys[kid]
            self._fetch_jwks(force=True)
            return self._keys.get(kid)


_jwks_cache = JWKSCache(
    jwks_url=settings.kc_jwks_url,
    ttl_s=settings.jwks_cache_ttl_s,
    cooldown_s=settings.jwks_refresh_cooldown_s,
)


def _extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
        )
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Authorization header scheme",
        )
    return parts[1].strip()


def verify_svc_order_token(request: Request) -> dict[str, Any]:
    token = _extract_bearer_token(request)
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed JWT header",
        ) from exc

    if header.get("alg") not in ALLOWED_JWT_ALGS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Disallowed JWT algorithm",
        )

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing JWT kid header",
        )

    jwk = _jwks_cache.get_key(kid)
    if not jwk or jwk.get("kty") != "RSA":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unknown JWT signing key",
        )

    try:
        public_key = RSAAlgorithm.from_jwk(jwk)
        claims = jwt.decode(
            token,
            key=public_key,
            algorithms=ALLOWED_JWT_ALGS,
            audience=settings.jwt_audience,
            issuer=settings.kc_issuer,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired JWT",
        ) from exc

    raw_scope = claims.get("scope", "")
    scopes = set(raw_scope.split()) if isinstance(raw_scope, str) else set()
    azp = str(claims.get("azp", ""))

    if azp != "svc-order" or "payment:init" not in scopes:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: svc-order token with payment:init scope required",
        )

    return {"sub": str(claims.get("sub", "")), "azp": azp, "scopes": scopes}


class ServiceTokenClient:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._token: str | None = None
        self._expires_at = 0.0

    def get_token(self) -> str:
        with self._lock:
            now = time.monotonic()
            if self._token and now < self._expires_at:
                return self._token

            if not settings.kc_svc_payment_secret:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Service client credentials not configured",
                )

            try:
                with httpx.Client(timeout=settings.http_timeout_s) as client:
                    resp = client.post(
                        settings.kc_token_url,
                        data={
                            "grant_type": "client_credentials",
                            "client_id": settings.kc_svc_payment_client_id,
                            "client_secret": settings.kc_svc_payment_secret,
                        },
                    )
                    resp.raise_for_status()
                    body = resp.json()
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Unable to obtain svc-payment token from IdP",
                ) from exc

            access_token = body.get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="IdP returned invalid service token response",
                )

            expires_in = int(body.get("expires_in", 60))
            self._token = access_token
            self._expires_at = now + max(1, expires_in - 30)
            return self._token


svc_payment_token_client = ServiceTokenClient()
