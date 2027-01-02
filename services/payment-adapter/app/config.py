from __future__ import annotations

import os
from dataclasses import dataclass


def _derive_token_url(jwks_url: str) -> str:
    explicit = os.getenv("KC_TOKEN_URL", "").strip()
    if explicit:
        return explicit
    suffix = "/protocol/openid-connect/certs"
    if jwks_url.endswith(suffix):
        return jwks_url[: -len(suffix)] + "/protocol/openid-connect/token"
    return jwks_url


def _parse_trusted_key_ids() -> frozenset[str]:
    raw = os.getenv("PSP_TRUSTED_KEY_IDS", "psp-webhook-key-01").strip()
    ids = {item.strip() for item in raw.split(",") if item.strip()}
    return frozenset(ids)


@dataclass(frozen=True)
class Settings:
    security_mode: str
    database_url: str
    order_service_url: str
    psp_url: str
    kc_jwks_url: str
    kc_token_url: str
    kc_issuer: str
    kc_svc_payment_client_id: str
    kc_svc_payment_secret: str
    vault_addr: str
    vault_svc_payment_token: str
    webhook_target_uri: str
    psp_keys_dir: str
    trusted_psp_key_ids: frozenset[str]
    jwt_audience: str = "payment-adapter"
    policy_version: str = "v1.0.0"
    http_timeout_s: float = 5.0
    jwks_cache_ttl_s: int = 300
    jwks_refresh_cooldown_s: int = 10
    timestamp_skew_s: int = 300
    nonce_processing_stale_s: int = 60
    nonce_ttl_s: int = 600
    audit_advisory_lock_key: int = 219220517


def load_settings() -> Settings:
    mode = os.getenv("SECURITY_MODE", "mitigated").strip().lower()
    if mode not in {"baseline", "mitigated"}:
        raise ValueError(
            f"SECURITY_MODE must be 'baseline' or 'mitigated', got {mode!r}"
        )

    kc_jwks_url = os.getenv(
        "KC_JWKS_URL",
        "http://keycloak:8080/realms/marketplace/protocol/openid-connect/certs",
    ).strip()

    return Settings(
        security_mode=mode,
        database_url=os.getenv("DATABASE_URL", "").strip(),
        order_service_url=os.getenv(
            "ORDER_SERVICE_URL", "http://order-service:8001"
        ).rstrip("/"),
        psp_url=os.getenv("PSP_URL", "http://psp-mock:8003").rstrip("/"),
        kc_jwks_url=kc_jwks_url,
        kc_token_url=_derive_token_url(kc_jwks_url),
        kc_issuer=os.getenv(
            "KC_ISSUER", "http://localhost:8080/realms/marketplace"
        ).rstrip("/"),
        kc_svc_payment_client_id=os.getenv(
            "KC_SVC_PAYMENT_CLIENT_ID", "svc-payment"
        ).strip(),
        kc_svc_payment_secret=os.getenv("KC_SVC_PAYMENT_SECRET", "").strip(),
        vault_addr=os.getenv("VAULT_ADDR", "http://vault:8200").rstrip("/"),
        vault_svc_payment_token=os.getenv("VAULT_SVC_PAYMENT_TOKEN", "").strip(),
        webhook_target_uri=os.getenv(
            "WEBHOOK_TARGET_URI", "http://envoy:8000/webhooks/psp"
        ).strip(),
        psp_keys_dir=os.getenv("PSP_KEYS_DIR", "/keys").strip(),
        trusted_psp_key_ids=_parse_trusted_key_ids(),
    )


settings = load_settings()
