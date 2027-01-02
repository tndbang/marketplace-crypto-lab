from __future__ import annotations

import base64
import hashlib
import hmac
import re
import threading
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException, Request, status

from .config import settings

COVERED_COMPONENTS = (
    "@method",
    "@target-uri",
    "content-digest",
    "x-webhook-timestamp",
    "x-webhook-nonce",
)

_SIG_INPUT_RE = re.compile(
    r'^sig1=\(([^)]*)\);created=(\d+);keyid="([^"]+)";alg="([^"]+)"$'
)
_SIG_VALUE_RE = re.compile(r"^sig1=:([A-Za-z0-9+/=]+):$")

_key_cache_lock = threading.Lock()
_key_cache: dict[str, tuple[float, Ed25519PublicKey]] = {}


def _load_trusted_public_key(key_id: str) -> Ed25519PublicKey:
    if key_id not in settings.trusted_psp_key_ids:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Untrusted webhook signing keyid",
        )

    pub_path = Path(settings.psp_keys_dir) / f"{key_id}.pub"
    if not pub_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Webhook public key not available",
        )

    try:
        mtime = pub_path.stat().st_mtime
        with _key_cache_lock:
            cached = _key_cache.get(key_id)
            if cached is not None and cached[0] == mtime:
                return cached[1]
            pub_pem = pub_path.read_bytes()
            key_obj = serialization.load_pem_public_key(pub_pem)
            if not isinstance(key_obj, Ed25519PublicKey):
                raise ValueError("Public key is not Ed25519")
            _key_cache[key_id] = (mtime, key_obj)
            return key_obj
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Failed to load webhook public key",
        ) from exc


def _compute_content_digest(raw_body: bytes) -> str:
    digest_b64 = base64.b64encode(hashlib.sha256(raw_body).digest()).decode("ascii")
    return f"sha-256=:{digest_b64}:"


def _build_signature_base(
    *,
    method: str,
    target_uri: str,
    content_digest: str,
    timestamp: str,
    nonce: str,
    sig_params: str,
) -> str:
    lines = [
        f'"@method": {method.upper()}',
        f'"@target-uri": {target_uri}',
        f'"content-digest": {content_digest}',
        f'"x-webhook-timestamp": {timestamp}',
        f'"x-webhook-nonce": {nonce}',
        f'"@signature-params": {sig_params}',
    ]
    return "\n".join(lines)


def verify_rfc9421(request: Request, raw_body: bytes) -> dict[str, Any]:
    """Verify RFC 9530 Content-Digest, timestamp skew, and RFC 9421 Ed25519 signature.

    Uses fixed WEBHOOK_TARGET_URI (never Host header) and strict keyid allow-list.
    Raises HTTP 401 on any verification failure.
    """
    content_digest = request.headers.get("Content-Digest", "").strip()
    sig_input = request.headers.get("Signature-Input", "").strip()
    sig_header = request.headers.get("Signature", "").strip()
    ts_header = request.headers.get("X-Webhook-Timestamp", "").strip()
    nonce = request.headers.get("X-Webhook-Nonce", "").strip()

    if not content_digest or not sig_input or not sig_header or not ts_header or not nonce:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing required RFC 9421 / RFC 9530 webhook headers",
        )

    # 1. Verify Content-Digest (RFC 9530) in constant time
    expected_digest = _compute_content_digest(raw_body)
    if not hmac.compare_digest(content_digest, expected_digest):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Content-Digest mismatch",
        )

    # 2. Parse Signature-Input and verify covered components + algorithm
    match_in = _SIG_INPUT_RE.match(sig_input)
    if not match_in:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed Signature-Input header",
        )

    raw_components, created_str, key_id, alg = match_in.groups()
    components = tuple(tok.strip().strip('"') for tok in raw_components.split() if tok.strip())
    if components != COVERED_COMPONENTS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Signature-Input covered components mismatch",
        )
    if alg != "ed25519":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Disallowed webhook signature algorithm",
        )

    # 3. Verify timestamp freshness (+/- 300s) and consistency with created
    try:
        ts_val = int(ts_header)
        created_val = int(created_str)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook timestamp header",
        ) from exc

    now = int(time.time())
    if abs(now - ts_val) > settings.timestamp_skew_s or abs(now - created_val) > settings.timestamp_skew_s:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Webhook timestamp outside allowed skew window",
        )

    # 4. Load trusted Ed25519 public key (allow-list enforced)
    pub_key = _load_trusted_public_key(key_id)

    # 5. Parse Signature value
    match_sig = _SIG_VALUE_RE.match(sig_header)
    if not match_sig:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed Signature header",
        )
    try:
        sig_bytes = base64.b64decode(match_sig.group(1), validate=True)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid base64 in Signature header",
        ) from exc

    # 6. Reconstruct exact RFC 9421 signature base with FIXED target URI
    sig_params = sig_input[len("sig1="):]
    sig_base = _build_signature_base(
        method=request.method.upper(),
        target_uri=settings.webhook_target_uri,
        content_digest=content_digest,
        timestamp=ts_header,
        nonce=nonce,
        sig_params=sig_params,
    )

    try:
        pub_key.verify(sig_bytes, sig_base.encode("utf-8"))
    except InvalidSignature as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook Ed25519 signature",
        ) from exc

    return {
        "key_id": key_id,
        "timestamp": ts_val,
        "nonce": nonce,
    }
