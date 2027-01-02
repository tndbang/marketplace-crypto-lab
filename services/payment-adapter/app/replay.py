from __future__ import annotations

from fastapi import HTTPException, status

from .config import settings
from .db import get_conn


def reserve_nonce(nonce: str, key_id: str) -> None:
    """Atomically reserve a webhook nonce with status='processing'.

    - If nonce does not exist: insert as 'processing'.
    - If nonce exists with status='done': reject with 409 Conflict.
    - If nonce exists with status='processing' and older than 60s: reclaim for retry.
    - If nonce exists with status='processing' and fresh: reject with 409 Conflict.
    """
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO used_nonces (nonce, key_id, status, received_at, expires_at)
                    VALUES (%s, %s, 'processing', NOW(), NOW() + (%s * INTERVAL '1 second'))
                    ON CONFLICT (nonce) DO NOTHING
                    RETURNING nonce
                    """,
                    (nonce, key_id, settings.nonce_ttl_s),
                )
                if cur.fetchone() is not None:
                    return

                cur.execute(
                    """
                    SELECT status,
                           EXTRACT(EPOCH FROM (NOW() - received_at)) AS age_s
                    FROM used_nonces
                    WHERE nonce = %s
                    FOR UPDATE
                    """,
                    (nonce,),
                )
                row = cur.fetchone()
                if row is None:
                    # Rare concurrent delete race: retry insert
                    cur.execute(
                        """
                        INSERT INTO used_nonces (nonce, key_id, status, received_at, expires_at)
                        VALUES (%s, %s, 'processing', NOW(), NOW() + (%s * INTERVAL '1 second'))
                        """,
                        (nonce, key_id, settings.nonce_ttl_s),
                    )
                    return

                if row["status"] == "done":
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Replay detected: nonce already processed",
                    )

                age_s = float(row["age_s"] or 0.0)
                if age_s > settings.nonce_processing_stale_s:
                    cur.execute(
                        """
                        UPDATE used_nonces
                        SET key_id = %s,
                            status = 'processing',
                            received_at = NOW(),
                            expires_at = NOW() + (%s * INTERVAL '1 second')
                        WHERE nonce = %s
                        """,
                        (key_id, settings.nonce_ttl_s, nonce),
                    )
                    return

                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Duplicate webhook request currently processing",
                )


def mark_nonce_done(nonce: str) -> None:
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE used_nonces SET status = 'done' WHERE nonce = %s",
                    (nonce,),
                )


def release_nonce(nonce: str) -> None:
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM used_nonces WHERE nonce = %s AND status = 'processing'",
                    (nonce,),
                )
