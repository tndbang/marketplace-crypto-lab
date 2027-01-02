from __future__ import annotations

import subprocess

import httpx
import pytest

from tests.helpers import (
    ENVOY_URL,
    SECURITY_MODE,
    db_conn,
    get_token,
    load_corpus,
    print_result_table,
    wait_container_healthy,
)

D2_CORPUS = load_corpus("D2_authz_matrix.json")


def _set_order_state(order_id: str, state: str) -> None:
    with db_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE orders SET state = %s WHERE order_id = %s",
                    (state, order_id),
                )


def test_d2_authz_matrix():
    """Run A1-A9 against Envoy/order-service and compute false allow / false deny."""
    table_rows: list[list[str]] = []
    false_allow = 0
    false_deny = 0
    results_by_id: dict[str, int] = {}

    with httpx.Client(timeout=20.0) as client:
        for case in D2_CORPUS["cases"]:
            cid = case["id"]
            principal = case["principal"]
            action = case["action"]
            resource = case["resource"]
            expected = case["expected"]
            threat = case.get("threat", "-")

            # Prepare DB state before each case (A8 mutates state)
            if resource.startswith("ord_"):
                _set_order_state(resource, case["state"])

            tok = get_token(principal)
            headers = {"Authorization": f"Bearer {tok}"}

            if action == "order:read":
                resp = client.get(f"{ENVOY_URL}/orders/{resource}", headers=headers)
            elif action == "listing:write":
                resp = client.patch(
                    f"{ENVOY_URL}/listings/{resource}",
                    headers=headers,
                    json={"title": "Sample Keyboard"},
                )
            elif action == "order:refund":
                resp = client.post(
                    f"{ENVOY_URL}/orders/{resource}/refund",
                    headers=headers,
                )
            else:
                raise ValueError(f"Unsupported action: {action}")

            status_code = resp.status_code
            results_by_id[cid] = status_code
            is_allow = 200 <= status_code < 300

            if expected == "DENY" and is_allow:
                false_allow += 1
                verdict = "FALSE_ALLOW"
            elif expected == "ALLOW" and not is_allow:
                false_deny += 1
                verdict = "FALSE_DENY"
            else:
                verdict = "PASS"

            table_rows.append(
                [cid, principal, action, resource, case["state"], threat, expected, str(status_code), verdict]
            )

    print_result_table(
        f"D2 Authorization Matrix (mode={SECURITY_MODE}, false_allow={false_allow}, false_deny={false_deny})",
        ["ID", "Principal", "Action", "Resource", "State", "Threat", "Expected", "HTTP", "Verdict"],
        table_rows,
    )

    if SECURITY_MODE == "mitigated":
        assert false_allow == 0, f"mitigated MUST have false_allow == 0, got {false_allow}"
        assert false_deny == 0, f"mitigated expected false_deny == 0, got {false_deny}"
        for cid in ("A2", "A4", "A6", "A7", "A9"):
            assert results_by_id[cid] == 403, f"{cid} expected 403, got {results_by_id[cid]}"
    else:
        # Baseline mode intentionally exposes BOLA / cross-tenant vulnerabilities
        assert results_by_id["A2"] == 200, f"baseline A2 should expose BOLA (200), got {results_by_id['A2']}"
        assert results_by_id["A4"] == 200, f"baseline A4 should expose cross-tenant (200), got {results_by_id['A4']}"
        assert results_by_id["A6"] == 200, f"baseline A6 should expose cross-tenant (200), got {results_by_id['A6']}"
        assert false_allow >= 3, f"baseline expected >=3 false allows, got {false_allow}"


def test_d2_fail_closed_opa_down():
    """Verify mitigated mode fails closed with 503 when OPA is unreachable."""
    if SECURITY_MODE != "mitigated":
        pytest.skip("Fail-closed OPA test applies only to mitigated mode")

    tok_a = get_token("usr_buyer_a")
    subprocess.run(["docker", "stop", "opa"], check=True, capture_output=True)
    try:
        with httpx.Client(timeout=20.0) as client:
            resp = client.get(
                f"{ENVOY_URL}/orders/ord_0001",
                headers={"Authorization": f"Bearer {tok_a}"},
            )
        assert resp.status_code == 503, f"Expected 503 when OPA down, got {resp.status_code}"
    finally:
        subprocess.run(["docker", "start", "opa"], check=True, capture_output=True)
        wait_container_healthy("opa", timeout_s=60)
