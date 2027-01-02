import os


def _env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None or val == "":
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


SECURITY_MODE: str = os.getenv("SECURITY_MODE", "mitigated").strip().lower()
IS_MITIGATED: bool = SECURITY_MODE == "mitigated"

# Optional benchmark overrides (default to SECURITY_MODE behavior)
OPA_ENABLED: bool = _env_bool("OPA_ENABLED", IS_MITIGATED)
ENCRYPTION_ENABLED: bool = _env_bool("ENCRYPTION_ENABLED", IS_MITIGATED)

DEK_CACHE_TTL: int = int(os.getenv("DEK_CACHE_TTL", "60"))
OPA_URL: str = os.getenv("OPA_URL", "http://opa:8181").rstrip("/")
VAULT_ADDR: str = os.getenv("VAULT_ADDR", "http://vault:8200").rstrip("/")
VAULT_SVC_ORDER_TOKEN: str = os.getenv("VAULT_SVC_ORDER_TOKEN", "")
VAULT_KEK_NAME: str = os.getenv("VAULT_KEK_NAME", "kek-pii-orders")

DATABASE_URL: str = os.getenv("DATABASE_URL", "")
KC_JWKS_URL: str = os.getenv(
    "KC_JWKS_URL",
    "http://keycloak:8080/realms/marketplace/protocol/openid-connect/certs",
)
KC_ISSUER: str = os.getenv("KC_ISSUER", "http://localhost:8080/realms/marketplace")
KC_TOKEN_URL: str = os.getenv(
    "KC_TOKEN_URL",
    "http://keycloak:8080/realms/marketplace/protocol/openid-connect/token",
)
KC_SVC_ORDER_SECRET: str = os.getenv("KC_SVC_ORDER_SECRET", "")
PAYMENT_ADAPTER_URL: str = os.getenv("PAYMENT_ADAPTER_URL", "http://payment-adapter:8002").rstrip("/")

POLICY_VERSION: str = "v1.0.0"
EXPECTED_AUD: str = "order-api"
ALLOWED_JWT_ALGS: list[str] = ["RS256"]
HTTP_TIMEOUT_S: float = float(os.getenv("HTTP_TIMEOUT_S", "5.0"))

