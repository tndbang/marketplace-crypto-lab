#!/bin/sh
set -eu

# Always talk to the local Vault instance when run via:
#   docker compose exec vault sh /vault/init-vault.sh
export VAULT_ADDR="${VAULT_LOCAL_ADDR:-http://127.0.0.1:8200}"
export VAULT_TOKEN="${VAULT_ROOT_TOKEN:-${VAULT_DEV_ROOT_TOKEN_ID:-}}"

: "${VAULT_TOKEN:?VAULT_ROOT_TOKEN or VAULT_DEV_ROOT_TOKEN_ID must be set}"
: "${VAULT_SVC_ORDER_TOKEN:?VAULT_SVC_ORDER_TOKEN must be set}"
: "${VAULT_SVC_PAYMENT_TOKEN:?VAULT_SVC_PAYMENT_TOKEN must be set}"

echo "[init-vault] Checking Vault status at ${VAULT_ADDR}..."
vault status >/dev/null

# Enable transit secrets engine if not already enabled
if vault secrets list -format=json | grep -q '"transit/"'; then
    echo "[init-vault] transit/ already enabled."
else
    echo "[init-vault] Enabling transit secrets engine..."
    vault secrets enable transit
fi

# Create non-exportable KEK for PII envelope encryption
if vault read transit/keys/kek-pii-orders >/dev/null 2>&1; then
    echo "[init-vault] Key kek-pii-orders already exists."
else
    echo "[init-vault] Creating kek-pii-orders (aes256-gcm96, exportable=false)..."
    vault write -f transit/keys/kek-pii-orders type=aes256-gcm96 exportable=false
fi

# Policy for order-service: encrypt/decrypt only on kek-pii-orders
vault policy write svc-order-policy - <<'EOF'
path "transit/encrypt/kek-pii-orders" {
  capabilities = ["update"]
}

path "transit/decrypt/kek-pii-orders" {
  capabilities = ["update"]
}
EOF

# Policy for payment-adapter: NO permission on kek-pii-orders (for P3_UNAUTH_KMS_CALL -> 403)
vault policy write svc-payment-policy - <<'EOF'
path "secret/data/payment-none" {
  capabilities = ["read"]
}
EOF

# Create deterministic lab service tokens from environment variables
if VAULT_TOKEN="$VAULT_SVC_ORDER_TOKEN" vault token lookup >/dev/null 2>&1; then
    echo "[init-vault] Token for svc-order already exists."
else
    echo "[init-vault] Creating svc-order token..."
    vault token create \
        -id="$VAULT_SVC_ORDER_TOKEN" \
        -policy="svc-order-policy" \
        -display-name="svc-order" \
        -orphan \
        -no-default-policy >/dev/null
fi

if VAULT_TOKEN="$VAULT_SVC_PAYMENT_TOKEN" vault token lookup >/dev/null 2>&1; then
    echo "[init-vault] Token for svc-payment already exists."
else
    echo "[init-vault] Creating svc-payment token..."
    vault token create \
        -id="$VAULT_SVC_PAYMENT_TOKEN" \
        -policy="svc-payment-policy" \
        -display-name="svc-payment" \
        -orphan \
        -no-default-policy >/dev/null
fi

echo "[init-vault] Done. KEK info:"
vault read -field=latest_version transit/keys/kek-pii-orders | xargs -I{} echo "  kek-pii-orders latest_version={}"
