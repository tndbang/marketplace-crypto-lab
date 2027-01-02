from __future__ import annotations

import httpx

from tests.helpers import (
    PSP_URL,
    SECURITY_MODE,
    WEBHOOK_TARGET_URI,
    db_conn,
    load_corpus,
    print_result_table,
)

D4_CORPUS = load_corpus("D4_transaction_flows.json")

_CASE_VARIANT = {
    "W1_VALID_CAPTURE": "VALID",
    "W2_TAMPERED_AMOUNT": "TAMPERED_AMOUNT",
    "W3_FORGED_KEY": "INVALID_SIG",
    "W4_REPLAY_EXACT": "REPLAY_EXACT",
    "W5_STALE_TIMESTAMP": "EXPIRED_TS",
    "W6_INVALID_STATE": "VALID",
    "W7_ROTATED_PSP_KEY": "ROTATED_KEY",
}


def _prepare_d4_state() -> dict[str, dict]:
    with db_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("UPDATE orders SET state = 'PAYMENT_PENDING' WHERE order_id = 'ord_0001'")
                cur.execute("UPDATE orders SET state = 'CREATED' WHERE order_id = 'ord_0002'")
                cur.execute("DELETE FROM used_nonces WHERE nonce IN ('n_0001','n_0002','n_0003','n_0004','n_0005','n_0006')")
                cur.execute("SELECT order_id, payment_intent_id, psp_token, amount, currency FROM payment_intents")
                rows = cur.fetchall()
    return {r["order_id"]: r for r in rows}


def test_d4_webhook_matrix():
    """Run W1-W7 through psp-mock /simulate/webhook targeting Envoy."""
    intents_by_order = _prepare_d4_state()
    table_rows: list[list[str]] = []
    failures: list[str] = []

    with httpx.Client(timeout=20.0) as client:
        for case in D4_CORPUS["webhook_cases"]:
            cid = case["case_id"]
            order_id = case["order_id"]
            intent = intents_by_order[order_id]
            variant = _CASE_VARIANT[cid]

            payload = {
                "order_id": order_id,
                "payment_intent_id": intent["payment_intent_id"],
                "psp_token": intent["psp_token"],
                "amount": int(intent["amount"]),
                "currency": intent["currency"],
                "event_state": case["event_state"],
                "nonce": case["nonce"],
            }

            sim_resp = client.post(
                f"{PSP_URL}/simulate/webhook",
                json={
                    "case_id": variant,
                    "target_url": WEBHOOK_TARGET_URI,
                    "payload": payload,
                },
            )
            assert sim_resp.status_code == 200, f"{cid} simulator error: {sim_resp.text}"
            actual = int(sim_resp.json()["status_code"])

            if SECURITY_MODE == "mitigated":
                exp_map = {"ALLOW": 200, "DENY_401": 401, "DENY_409": 409}
                expected = exp_map[case["expected"]]
            else:
                expected = 200

            ok = actual == expected
            table_rows.append([cid, variant, order_id, case["nonce"], str(expected), str(actual), "PASS" if ok else "FAIL"])
            if not ok:
                failures.append(f"{cid}: expected {expected}, got {actual}")

    print_result_table(
        f"D4 Webhook & State Machine Matrix (mode={SECURITY_MODE})",
        ["Case", "Variant", "Order", "Nonce", "Expected", "Actual", "Result"],
        table_rows,
    )
    assert not failures, "; ".join(failures)
