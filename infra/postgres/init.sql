-- Marketplace Crypto Lab schema (Track B + D + E)

CREATE TABLE IF NOT EXISTS listings (
    listing_id TEXT PRIMARY KEY,
    seller_id  TEXT NOT NULL,
    tenant_id  TEXT NOT NULL,
    title      TEXT NOT NULL,
    price      BIGINT NOT NULL,
    currency   TEXT NOT NULL,
    status     TEXT NOT NULL
);

CREATE SEQUENCE IF NOT EXISTS orders_seq START 1;

CREATE TABLE IF NOT EXISTS orders (
    order_id           TEXT PRIMARY KEY DEFAULT ('ord_' || lpad(nextval('orders_seq')::text, 4, '0')),
    buyer_id           TEXT NOT NULL,
    seller_id          TEXT NOT NULL,
    tenant_id          TEXT NOT NULL,
    listing_id         TEXT NOT NULL REFERENCES listings(listing_id),
    amount             BIGINT NOT NULL,
    currency           TEXT NOT NULL,
    state              TEXT NOT NULL,
    pii_plaintext_json JSONB NULL,
    pii_ciphertext_b64 TEXT NULL,
    pii_nonce_b64      TEXT NULL,
    pii_aad            TEXT NULL,
    wrapped_dek        TEXT NULL,
    key_version        INT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Tie sequence ownership to orders.order_id so TRUNCATE ... RESTART IDENTITY resets ord_0001
ALTER SEQUENCE orders_seq OWNED BY orders.order_id;

CREATE TABLE IF NOT EXISTS payment_intents (
    payment_intent_id TEXT PRIMARY KEY,
    order_id          TEXT NOT NULL REFERENCES orders(order_id),
    psp_token         TEXT NOT NULL,
    amount            BIGINT NOT NULL,
    currency          TEXT NOT NULL,
    idempotency_key   TEXT UNIQUE NOT NULL,
    status            TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS used_nonces (
    nonce       TEXT PRIMARY KEY,
    key_id      TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('processing', 'done')),
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id               BIGSERIAL PRIMARY KEY,
    trace_id         TEXT NOT NULL,
    ts               TIMESTAMPTZ NOT NULL,
    actor            TEXT NOT NULL,
    action           TEXT NOT NULL,
    resource         TEXT NOT NULL,
    authn_status     TEXT NOT NULL,
    authz_decision   TEXT NOT NULL,
    policy_version   TEXT NULL,
    kms_key_id       TEXT NULL,
    kms_key_version  INT NULL,
    state_transition TEXT NULL,
    redacted         BOOL NOT NULL DEFAULT TRUE,
    prev_hash        TEXT NOT NULL,
    entry_hash       TEXT NOT NULL
);

-- Enforce append-only semantics on audit_logs
CREATE OR REPLACE FUNCTION prevent_audit_log_modification()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only: % operation is forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs;
CREATE TRIGGER trg_audit_logs_append_only
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_audit_log_modification();
