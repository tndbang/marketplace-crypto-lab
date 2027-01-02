import time
from typing import Any

import httpx
import jwt
from fastapi import HTTPException, Request

from app import config

_jwks_cache: dict[str, Any] = {"keys": None, "fetched_at": 0.0}
_JWKS_CACHE_TTL_S = 300.0


def _get_jwks(force_refresh: bool = False) -> dict[str, Any]:
    now = time.time()
    if (
        not force_refresh
        and _jwks_cache["keys"] is not None
        and (now - _jwks_cache["fetched_at"]) < _JWKS_CACHE_TTL_S
    ):
        return _jwks_cache["keys"]

    try:
        resp = httpx.get(config.KC_JWKS_URL, timeout=config.HTTP_TIMEOUT_S)
        resp.raise_for_status()
        jwks = resp.json()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"JWKS unavailable: {exc}") from exc

    _jwks_cache["keys"] = jwks
    _jwks_cache["fetched_at"] = now
    return jwks


def _find_signing_key(kid: str) -> Any:
    jwks = _get_jwks(force_refresh=False)
    for jwk_dict in jwks.get("keys", []):
        if jwk_dict.get("kid") == kid:
            return jwt.algorithms.RSAAlgorithm.from_jwk(jwk_dict)

    # Refresh once in case Keycloak rotated signing keys
    jwks = _get_jwks(force_refresh=True)
    for jwk_dict in jwks.get("keys", []):
        if jwk_dict.get("kid") == kid:
            return jwt.algorithms.RSAAlgorithm.from_jwk(jwk_dict)

    return None


def verify_jwt_token(token: str) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid JWT header: {exc}") from exc

    alg = header.get("alg")
    if alg not in config.ALLOWED_JWT_ALGS:
        raise HTTPException(status_code=401, detail=f"Disallowed JWT alg: {alg}")

    kid = header.get("kid")
    if not kid:
        raise HTTPException(status_code=401, detail="Missing JWT kid")

    public_key = _find_signing_key(kid)
    if public_key is None:
        raise HTTPException(status_code=401, detail=f"Unknown JWT kid: {kid}")

    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=config.ALLOWED_JWT_ALGS,
            issuer=config.KC_ISSUER,
            audience=config.EXPECTED_AUD,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"JWT verification failed: {exc}") from exc

    return claims


def extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    return auth_header[len("Bearer ") :].strip()


def get_current_user(request: Request) -> dict[str, Any]:
    token = extract_bearer_token(request)
    claims = verify_jwt_token(token)
    tenant_id = claims.get("tenant_id")
    if tenant_id == "":
        tenant_id = None
    return {
        "sub": claims.get("sub", ""),
        "role": claims.get("role", ""),
        "tenant_id": tenant_id,
        "azp": claims.get("azp", ""),
        "scope": claims.get("scope", ""),
    }


def require_service_token(request: Request, expected_azp: str, required_scope: str) -> dict[str, Any]:
    user = get_current_user(request)
    scopes = set((user.get("scope") or "").split())
    if user.get("azp") != expected_azp or required_scope not in scopes:
        raise HTTPException(
            status_code=403,
            detail=f"Service token requires azp={expected_azp} and scope={required_scope}",
        )
    return user


def fetch_service_access_token(client_id: str, client_secret: str) -> str:
    try:
        resp = httpx.post(
            config.KC_TOKEN_URL,
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
            },
            timeout=config.HTTP_TIMEOUT_S,
        )
        resp.raise_for_status()
        return resp.json()["access_token"]
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Failed to acquire service token: {exc}") from exc

