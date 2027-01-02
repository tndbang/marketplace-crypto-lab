from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timezone
from typing import Any

import httpx

from .helpers import (
    ENVOY_URL,
    EVIDENCE_DIR,
    SECURITY_MODE,
    db_conn,
    get_token,
    load_corpus,
)


def seed_database(reset_audit: bool = False) -> dict[str, Any]:
    """Deterministically seed listings, orders (via Envoy API), and payment_intents.

    Uses random.seed(42) and reads fixtures from tests/corpus/fixtures/catalog_pii_orders.json.
    Outputs evidence/seed_summary.json without any PII or tokens.
    """
    random.seed(42)
    fixtures = load_corpus("fixtures/catalog_pii_orders.json")
    listings = fixtures["listings"]
    pii_buyer_a = fixtures["pii_samples"]["usr_buyer_a"]

    # 1. Reset business tables (and optionally audit_logs)
    with db_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                tables = "listings, orders, payment_intents, used_nonces"
                if reset_audit:
                    tables += ", audit_logs"
                cur.execute(f"TRUNCATE {tables} RESTART IDENTITY CASCADE;")
                for lst in listings:
                    cur.execute(
                        """
                        INSERT INTO listings (
                            listing_id, seller_id, tenant_id, title, price, currency, status
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            lst["listing_id"],
                            lst["seller_id"],
                            lst["tenant_id"],
                            lst["title"],
                            lst["price"],
                            lst["currency"],
                            lst["status"],
                        ),
                    )

    # 2. Create ord_0001 and ord_0002 through Envoy so PII follows SECURITY_MODE
    tok_buyer_a = get_token("usr_buyer_a")
    headers = {"Authorization": f"Bearer {tok_buyer_a}"}
    created_orders: list[dict[str, Any]] = []

    with httpx.Client(timeout=20.0) as client:
        for _ in range(2):
            resp = client.post(
                f"{ENVOY_URL}/orders",
                headers=headers,
                json={"listing_id": "lst_x_001", "pii": pii_buyer_a},
            )
            resp.raise_for_status()
            created_orders.append(resp.json())

        # Transition ord_0001 to PAYMENT_PENDING and create pi_0001
        pay_resp = client.post(
            f"{ENVOY_URL}/orders/ord_0001/pay",
            headers=headers,
        )
        pay_resp.raise_for_status()
        pay_data = pay_resp.json()

    # 3. Insert pi_0002 directly for ord_0002 (stays CREATED) so W6 hits state_machine -> 409
    with db_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO payment_intents (
                        payment_intent_id, order_id, psp_token,
                        amount, currency, idempotency_key, status
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        "pi_0002",
                        "ord_0002",
                        "tok_sandbox_9999_0002",
                        1500000,
                        "VND",
                        "idem_pi_0002",
                        "PENDING",
                    ),
                )

    summary = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "security_mode": SECURITY_MODE,
        "random_seed": 42,
        "counts": {
            "listings": len(listings),
            "orders": len(created_orders),
            "payment_intents": 2,
        },
        "order_ids": [o["order_id"] for o in created_orders],
        "payment_intent_ids": [
            pay_data["payment_intent"]["payment_intent_id"],
            "pi_0002",
        ],
    }

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    summary_path = EVIDENCE_DIR / "seed_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed marketplace-crypto-lab database")
    parser.add_argument(
        "--reset-audit",
        action="store_true",
        help="Also truncate audit_logs table for a fresh chain",
    )
    args = parser.parse_args()
    summary = seed_database(reset_audit=args.reset_audit)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
