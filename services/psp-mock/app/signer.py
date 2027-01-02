from __future__ import annotations

import base64
import hashlib
import os
import threading
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ACTIVE_KEY_ID = "psp-webhook-key-01"
OLD_KEY_ID = "psp-old-key-00"
PUBLIC_KEYS_DIR = Path(os.getenv("PSP_PUBLIC_KEYS_DIR", "/keys"))
PRIVATE_KEYS_DIR = Path(os.getenv("PSP_PRIVATE_KEYS_DIR", "/app/runtime_keys"))
COVERED_COMPONENTS = (
    "@method",
    "@target-uri",
    "content-digest",
    "x-webhook-timestamp",
    "x-webhook-nonce",
)


def compute_content_digest(raw_body: bytes) -> str:
    digest_b64 = base64.b64encode(hashlib.sha256(raw_body).digest()).decode("ascii")
    return f"sha-256=:{digest_b64}:"


def build_signature_params(created: int, key_id: str) -> str:
    components_str = " ".join(f'"{c}"' for c in COVERED_COMPONENTS)
    return f'({components_str});created={created};keyid="{key_id}";alg="ed25519"'


def build_signature_base(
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


class KeyManager:
    """Manages Ed25519 keypairs for psp-mock.

    Private keys stay inside psp-mock's internal directory (/app/runtime_keys).
    Only the active trusted public key (psp-webhook-key-01.pub) is exported to
    the shared read-only volume (/keys) for payment-adapter.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._keys: dict[str, Ed25519PrivateKey] = {}
        self._forged_key: Ed25519PrivateKey | None = None
        self._initialized = False

    def init_keys(self) -> None:
        with self._lock:
            if self._initialized:
                return
            PRIVATE_KEYS_DIR.mkdir(parents=True, exist_ok=True)
            PUBLIC_KEYS_DIR.mkdir(parents=True, exist_ok=True)

            active_priv = Ed25519PrivateKey.generate()
            old_priv = Ed25519PrivateKey.generate()
            self._forged_key = Ed25519PrivateKey.generate()

            self._keys[ACTIVE_KEY_ID] = active_priv
            self._keys[OLD_KEY_ID] = old_priv

            # Persist private keys strictly inside psp-mock's private dir
            for key_id, priv in self._keys.items():
                priv_pem = priv.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                priv_path = PRIVATE_KEYS_DIR / f"{key_id}.key"
                priv_path.write_bytes(priv_pem)
                try:
                    os.chmod(priv_path, 0o600)
                except OSError:
                    pass

            # Export ONLY the active trusted public key atomically to /keys
            pub_pem = active_priv.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            tmp_pub = PUBLIC_KEYS_DIR / f".{ACTIVE_KEY_ID}.pub.tmp"
            final_pub = PUBLIC_KEYS_DIR / f"{ACTIVE_KEY_ID}.pub"
            tmp_pub.write_bytes(pub_pem)
            os.replace(tmp_pub, final_pub)

            self._initialized = True

    def get_active_key(self) -> Ed25519PrivateKey:
        self.init_keys()
        return self._keys[ACTIVE_KEY_ID]

    def get_old_key(self) -> Ed25519PrivateKey:
        self.init_keys()
        return self._keys[OLD_KEY_ID]

    def get_forged_key(self) -> Ed25519PrivateKey:
        self.init_keys()
        assert self._forged_key is not None
        return self._forged_key


class ReplayStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_nonce: dict[str, tuple[bytes, dict[str, str]]] = {}
        self._last: tuple[bytes, dict[str, str]] | None = None

    def save(self, nonce: str, raw_body: bytes, headers: dict[str, str]) -> None:
        with self._lock:
            copied = (bytes(raw_body), dict(headers))
            self._by_nonce[nonce] = copied
            self._last = copied

    def get(self, nonce: str | None) -> tuple[bytes, dict[str, str]] | None:
        with self._lock:
            if nonce and nonce in self._by_nonce:
                return self._by_nonce[nonce]
            return self._last


key_manager = KeyManager()
replay_store = ReplayStore()


def sign_webhook_request(
    *,
    method: str = "POST",
    target_uri: str,
    raw_body: bytes,
    nonce: str,
    timestamp: int | None = None,
    key_id: str = ACTIVE_KEY_ID,
    signing_key: Ed25519PrivateKey | None = None,
) -> dict[str, str]:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    ts_str = str(ts)
    priv = signing_key if signing_key is not None else key_manager.get_active_key()

    content_digest = compute_content_digest(raw_body)
    sig_params = build_signature_params(created=ts, key_id=key_id)
    sig_base = build_signature_base(
        method=method,
        target_uri=target_uri,
        content_digest=content_digest,
        timestamp=ts_str,
        nonce=nonce,
        sig_params=sig_params,
    )
    signature_bytes = priv.sign(sig_base.encode("utf-8"))
    signature_b64 = base64.b64encode(signature_bytes).decode("ascii")

    return {
        "Content-Type": "application/json",
        "Content-Digest": content_digest,
        "Signature-Input": f"sig1={sig_params}",
        "Signature": f"sig1=:{signature_b64}:",
        "X-Webhook-Timestamp": ts_str,
        "X-Webhook-Nonce": nonce,
    }
