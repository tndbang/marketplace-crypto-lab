from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .config import settings

_pool: ConnectionPool | None = None


def init_pool() -> None:
    global _pool
    if _pool is not None:
        return
    if not settings.database_url:
        raise RuntimeError("DATABASE_URL must be configured")
    _pool = ConnectionPool(
        conninfo=settings.database_url,
        min_size=2,
        max_size=20,
        open=True,
        kwargs={"row_factory": dict_row},
    )


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


@contextmanager
def get_conn() -> Iterator[Any]:
    if _pool is None:
        raise RuntimeError("Database connection pool not initialized")
    with _pool.connection() as conn:
        yield conn


def insert_payment_intent(
    *,
    payment_intent_id: str,
    order_id: str,
    psp_token: str,
    amount: int,
    currency: str,
    idempotency_key: str,
    status_val: str = "PENDING",
) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO payment_intents (
                        payment_intent_id, order_id, psp_token,
                        amount, currency, idempotency_key, status
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    RETURNING payment_intent_id, order_id, psp_token,
                              amount, currency, idempotency_key, status, created_at
                    """,
                    (
                        payment_intent_id,
                        order_id,
                        psp_token,
                        amount,
                        currency,
                        idempotency_key,
                        status_val,
                    ),
                )
                return cur.fetchone()


def get_payment_intent(payment_intent_id: str) -> dict[str, Any] | None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT payment_intent_id, order_id, psp_token,
                       amount, currency, idempotency_key, status, created_at
                FROM payment_intents
                WHERE payment_intent_id = %s
                """,
                (payment_intent_id,),
            )
            return cur.fetchone()


def update_payment_intent_status(payment_intent_id: str, new_status: str) -> None:
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE payment_intents
                    SET status = %s
                    WHERE payment_intent_id = %s
                    """,
                    (new_status, payment_intent_id),
                )
