from contextlib import contextmanager
from typing import Any, Generator

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app import config


@contextmanager
def get_conn() -> Generator[psycopg.Connection, None, None]:
    conn = psycopg.connect(config.DATABASE_URL, row_factory=dict_row)
    try:
        yield conn
    finally:
        conn.close()


def get_listing(listing_id: str) -> dict[str, Any] | None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM listings WHERE listing_id = %s", (listing_id,))
            return cur.fetchone()


def update_listing(listing_id: str, fields: dict[str, Any]) -> dict[str, Any] | None:
    allowed = {"title", "price", "status"}
    updates = {k: v for k, v in fields.items() if k in allowed and v is not None}
    if not updates:
        return get_listing(listing_id)

    set_clause = ", ".join(f"{col} = %s" for col in updates.keys())
    params = list(updates.values()) + [listing_id]
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"UPDATE listings SET {set_clause} WHERE listing_id = %s RETURNING *",
                params,
            )
            row = cur.fetchone()
        conn.commit()
        return row


def allocate_order_id() -> str:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 'ord_' || lpad(nextval('orders_seq')::text, 4, '0') AS order_id")
            return cur.fetchone()["order_id"]


def insert_order(order_data: dict[str, Any]) -> dict[str, Any]:
    pii_plain = order_data.get("pii_plaintext_json")
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO orders (
                    order_id, buyer_id, seller_id, tenant_id, listing_id,
                    amount, currency, state,
                    pii_plaintext_json, pii_ciphertext_b64, pii_nonce_b64,
                    pii_aad, wrapped_dek, key_version
                ) VALUES (
                    %(order_id)s, %(buyer_id)s, %(seller_id)s, %(tenant_id)s, %(listing_id)s,
                    %(amount)s, %(currency)s, %(state)s,
                    %(pii_plaintext_json)s, %(pii_ciphertext_b64)s, %(pii_nonce_b64)s,
                    %(pii_aad)s, %(wrapped_dek)s, %(key_version)s
                )
                RETURNING *
                """,
                {
                    **order_data,
                    "pii_plaintext_json": Jsonb(pii_plain) if pii_plain is not None else None,
                },
            )
            row = cur.fetchone()
        conn.commit()
        return row


def get_order(order_id: str) -> dict[str, Any] | None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM orders WHERE order_id = %s", (order_id,))
            return cur.fetchone()


def update_order_state(order_id: str, new_state: str) -> dict[str, Any] | None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE orders SET state = %s WHERE order_id = %s RETURNING *",
                (new_state, order_id),
            )
            row = cur.fetchone()
        conn.commit()
        return row


def payment_intent_matches(payment_intent_id: str, order_id: str) -> bool:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM payment_intents WHERE payment_intent_id = %s AND order_id = %s",
                (payment_intent_id, order_id),
            )
            return cur.fetchone() is not None

