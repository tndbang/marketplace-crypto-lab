import base64
import json
import os
import re
import threading
import time
from typing import Any

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException

from app import config

_VERSION_RE = re.compile(r"^vault:v(\d+):")

_metrics_lock = threading.Lock()
_kms_calls_total = 0

_cache_lock = threading.Lock()
_dek_cache: dict[tuple[str, int], tuple[bytes, float]] = {}


def get_kms_calls_total() -> int:
    with _metrics_lock:
        return _kms_calls_total


def _inc_kms_calls() -> None:
    global _kms_calls_total
    with _metrics_lock:
        _kms_calls_total += 1


def _parse_key_version(wrapped_dek: str) -> int:
    match = _VERSION_RE.match(wrapped_dek)
    if not match:
        raise HTTPException(status_code=502, detail="Unexpected Vault ciphertext format")
    return int(match.group(1))


def _vault_post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    if not config.VAULT_SVC_ORDER_TOKEN:
        raise HTTPException(status_code=503, detail="Vault token not configured")
    url = f"{config.VAULT_ADDR}/v1/{path.lstrip('/')}"
    headers = {"X-Vault-Token": config.VAULT_SVC_ORDER_TOKEN}
    _inc_kms_calls()
    try:
        resp = httpx.post(url, json=payload, headers=headers, timeout=config.HTTP_TIMEOUT_S)
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"KMS (Vault) unavailable or rejected request: {exc}",
        ) from exc


def _wrap_dek(dek: bytes) -> tuple[str, int]:
    plaintext_b64 = base64.b64encode(dek).decode("ascii")
    body = _vault_post(
        f"transit/encrypt/{config.VAULT_KEK_NAME}",
        {"plaintext": plaintext_b64},
    )
    wrapped_dek = body["data"]["ciphertext"]
    key_version = _parse_key_version(wrapped_dek)
    return wrapped_dek, key_version


def _unwrap_dek(wrapped_dek: str, key_version: int) -> bytes:
    cache_key = (wrapped_dek, key_version)
    now = time.time()

    if config.DEK_CACHE_TTL > 0:
        with _cache_lock:
            entry = _dek_cache.get(cache_key)
            if entry is not None:
                cached_dek, expires_at = entry
                if now < expires_at:
                    return cached_dek
                _dek_cache.pop(cache_key, None)

    body = _vault_post(
        f"transit/decrypt/{config.VAULT_KEK_NAME}",
        {"ciphertext": wrapped_dek},
    )
    dek = base64.b64decode(body["data"]["plaintext"])

    if config.DEK_CACHE_TTL > 0:
        with _cache_lock:
            _dek_cache[cache_key] = (dek, now + config.DEK_CACHE_TTL)

    return dek


def build_aad(tenant_id: str, order_id: str, key_version: int) -> str:
    return f"{tenant_id}:{order_id}:v{key_version}"


def encrypt_pii(tenant_id: str, order_id: str, pii: dict[str, Any]) -> dict[str, Any]:
    """Return DB column values for PII storage based on SECURITY_MODE / ENCRYPTION_ENABLED."""
    if not config.ENCRYPTION_ENABLED:
        return {
            "pii_plaintext_json": pii,
            "pii_ciphertext_b64": None,
            "pii_nonce_b64": None,
            "pii_aad": None,
            "wrapped_dek": None,
            "key_version": None,
        }

    dek = os.urandom(32)
    nonce = os.urandom(12)
    wrapped_dek, key_version = _wrap_dek(dek)
    aad_str = build_aad(tenant_id, order_id, key_version)
    plaintext = json.dumps(pii, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad_str.encode("utf-8"))

    if config.DEK_CACHE_TTL > 0:
        with _cache_lock:
            _dek_cache[(wrapped_dek, key_version)] = (dek, time.time() + config.DEK_CACHE_TTL)

    return {
        "pii_plaintext_json": None,
        "pii_ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "pii_nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "pii_aad": aad_str,
        "wrapped_dek": wrapped_dek,
        "key_version": key_version,
    }


def decrypt_pii(row: dict[str, Any]) -> dict[str, Any]:
    """Decrypt PII from an order DB row."""
    if row.get("pii_plaintext_json") is not None:
        return row["pii_plaintext_json"]

    wrapped_dek = row.get("wrapped_dek")
    ciphertext_b64 = row.get("pii_ciphertext_b64")
    nonce_b64 = row.get("pii_nonce_b64")
    aad_str = row.get("pii_aad")
    key_version = row.get("key_version")

    if not all([wrapped_dek, ciphertext_b64, nonce_b64, aad_str, key_version]):
        raise HTTPException(status_code=500, detail="Incomplete encrypted PII fields")

    dek = _unwrap_dek(wrapped_dek, int(key_version))
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    try:
        plaintext = AESGCM(dek).decrypt(nonce, ciphertext, aad_str.encode("utf-8"))
    except InvalidTag as exc:
        raise HTTPException(status_code=500, detail="PII authentication tag mismatch") from exc

    return json.loads(plaintext.decode("utf-8"))

