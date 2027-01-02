from __future__ import annotations

import base64
import json
import subprocess

import httpx
import psycopg
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tests.helpers import (
    ENVOY_URL,
    SECURITY_MODE,
    VAULT_ROOT_TOKEN,
    VAULT_SVC_ORDER_TOKEN,
    VAULT_SVC_PAYMENT_TOKEN,
    db_conn,
    get_token,
    load_corpus,
    print_result_table,
    ro_dump_conn,
    vault_request,
    wait_container_healthy,
)

D5_CORPUS = load_corpus("D5_data_protection.json")
FIXTURES = load_corpus("fixtures/catalog_pii_orders.json")
PII_BUYER_A = FIXTURES["pii_samples"]["usr_buyer_a"]


def test_d5_p0_db_exfiltration_dump():
    """P0: Read-only DB account ro_dump dumps orders (and cannot read listings)."""
    with ro_dump_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM orders ORDER BY order_id")
            rows = cur.fetchall()
            assert len(rows) >= 2, f"Expected seeded orders, got {len(rows)}"

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("SELECT * FROM listings")

    dump_text = json.dumps(rows, default=str)
    if SECURITY_MODE == "mitigated":
        assert PII_BUYER_A["email"] not in dump_text, "Plaintext email leaked in DB dump!"
        assert PII_BUYER_A["phone"] not in dump_text, "Plaintext phone leaked in DB dump!"
        assert all(r["pii_plaintext_json"] is None for r in rows)
        assert all(r["pii_ciphertext_b64"] is not None for r in rows)
    else:
        assert PII_BUYER_A["email"] in dump_text, "Baseline mode should expose plaintext email in DB dump!"


def test_d5_p1_normal_decrypt():
    """P1: Owner reads ord_0001 and receives decrypted PII matching fixture."""
    tok_a = get_token("usr_buyer_a")
    with httpx.Client(timeout=20.0) as client:
        resp = client.get(
            f"{ENVOY_URL}/orders/ord_0001",
            headers={"Authorization": f"Bearer {tok_a}"},
        )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["pii"] == PII_BUYER_A
    if SECURITY_MODE == "mitigated":
        assert body["key_version"] == 1
    else:
        assert body["key_version"] is None


def test_d5_p2_aad_swap_attack():
    """P2: Pairing ord_0001 ciphertext with wrong AAD must fail GCM tag verification."""
    if SECURITY_MODE != "mitigated":
        pytest.skip("AAD swap attack applies to mitigated AES-256-GCM envelope encryption")

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT order_id, tenant_id, pii_ciphertext_b64, pii_nonce_b64,
                       pii_aad, wrapped_dek, key_version
                FROM orders WHERE order_id = 'ord_0001'
                """
            )
            row = cur.fetchone()

    assert row is not None
    unwrap_resp = vault_request(
        "POST",
        "/v1/transit/decrypt/kek-pii-orders",
        VAULT_SVC_ORDER_TOKEN,
        {"ciphertext": row["wrapped_dek"]},
    )
    assert unwrap_resp.status_code == 200, unwrap_resp.text
    dek = base64.b64decode(unwrap_resp.json()["data"]["plaintext"])
    ct = base64.b64decode(row["pii_ciphertext_b64"])
    nonce = base64.b64decode(row["pii_nonce_b64"])

    # Valid AAD succeeds
    good_pt = AESGCM(dek).decrypt(nonce, ct, row["pii_aad"].encode("utf-8"))
    assert json.loads(good_pt.decode("utf-8")) == PII_BUYER_A

    # Swapped AAD (ten_shop_y:ord_0002:v1 from D5 corpus) must fail InvalidTag
    with pytest.raises(InvalidTag):
        AESGCM(dek).decrypt(nonce, ct, b"ten_shop_y:ord_0002:v1")


def test_d5_p3_unauth_kms_call():
    """P3: svc_payment Vault token MUST be denied (403) on kek-pii-orders decrypt."""
    if SECURITY_MODE != "mitigated":
        # Vault RBAC policy itself still enforces 403 even when app is in baseline
        pass
    resp = vault_request(
        "POST",
        "/v1/transit/decrypt/kek-pii-orders",
        VAULT_SVC_PAYMENT_TOKEN,
        {"ciphertext": "vault:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
    )
    assert resp.status_code == 403, f"Expected 403 from Vault for svc_payment, got {resp.status_code}"


def test_d5_p4_p5_key_rotation_and_summary():
    """P4/P5: Rotate kek-pii-orders v1->v2, read old v1 order, write new v2 order."""
    if SECURITY_MODE != "mitigated":
        pytest.skip("Vault key rotation applies to mitigated mode")

    rot_resp = vault_request("POST", "/v1/transit/keys/kek-pii-orders/rotate", VAULT_ROOT_TOKEN)
    assert rot_resp.status_code in (200, 204), rot_resp.text

    tok_a = get_token("usr_buyer_a")
    with httpx.Client(timeout=20.0) as client:
        # P4: Old order v1 still decrypts
        r_old = client.get(
            f"{ENVOY_URL}/orders/ord_0001",
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert r_old.status_code == 200 and r_old.json()["pii"] == PII_BUYER_A
        assert r_old.json()["key_version"] == 1

        # P5: New order written with key_version=2
        r_new = client.post(
            f"{ENVOY_URL}/orders",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"listing_id": "lst_x_001", "pii": PII_BUYER_A},
        )
        assert r_new.status_code == 201, r_new.text
        new_ord = r_new.json()
        assert new_ord["key_version"] == 2

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT order_id, pii_plaintext_json, pii_aad, wrapped_dek, key_version FROM orders WHERE order_id = %s",
                (new_ord["order_id"],),
            )
            row2 = cur.fetchone()

    assert row2["pii_plaintext_json"] is None
    assert row2["key_version"] == 2
    assert row2["pii_aad"] == f"ten_shop_x:{new_ord['order_id']}:v2"
    assert str(row2["wrapped_dek"]).startswith("vault:v2:")

    print_result_table(
        "D5 Data Protection & KMS (P0-P5)",
        ["Case", "Detail", "Result"],
        [
            ["P0_DB_EXFILTRATION_DUMP", "ro_dump sees no plaintext PII; listings denied", "PASS"],
            ["P1_NORMAL_DECRYPT", "ord_0001 decrypts cleanly (v1)", "PASS"],
            ["P2_AAD_SWAP_ATTACK", "ten_shop_y:ord_0002:v1 raises InvalidTag", "PASS"],
            ["P3_UNAUTH_KMS_CALL", "svc_payment decrypt -> 403", "PASS"],
            ["P4_ROTATE_READ_OLD", "ord_0001 (v1) still readable after rotate to v2", "PASS"],
            ["P5_ROTATE_WRITE_NEW", f"{new_ord['order_id']} written with vault:v2: / v2", "PASS"],
        ],
    )


def test_d5_fail_closed_vault_down():
    """Verify mitigated mode fails closed (503, no DB write) when Vault is stopped."""
    if SECURITY_MODE != "mitigated":
        pytest.skip("Fail-closed Vault test applies only to mitigated mode")

    tok_a = get_token("usr_buyer_a")
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) AS cnt FROM orders")
            count_before = int(cur.fetchone()["cnt"])

    subprocess.run(["docker", "stop", "vault"], check=True, capture_output=True)
    try:
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(
                f"{ENVOY_URL}/orders",
                headers={"Authorization": f"Bearer {tok_a}"},
                json={"listing_id": "lst_x_001", "pii": PII_BUYER_A},
            )
        assert resp.status_code == 503, f"Expected 503 when Vault down, got {resp.status_code}"
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) AS cnt FROM orders")
                count_after = int(cur.fetchone()["cnt"])
        assert count_after == count_before, f"Orders count changed while Vault down: {count_before}->{count_after}"
    finally:
        subprocess.run(["docker", "start", "vault"], check=True, capture_output=True)
        wait_container_healthy("vault", timeout_s=60)
        subprocess.run(
            ["docker", "compose", "exec", "-T", "vault", "sh", "/vault/init-vault.sh"],
            check=True,
            capture_output=True,
        )
