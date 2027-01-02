from __future__ import annotations

import httpx
import pytest

from tests.helpers import (
    ENVOY_URL,
    load_corpus,
    make_forged_jwt,
    order_service_internal,
    print_result_table,
)

D1_CORPUS = load_corpus("D1_identities_tokens.json")
TOKEN_CASES = D1_CORPUS["token_test_cases"]


def test_d1_token_matrix():
    """Run T1-T6 via Envoy (and verify direct order-service rejection on T3).

    Note: Envoy jwt_authn returns 403 'Audiences in Jwt are not allowed' on
    valid-signature audience mismatch (T3_WRONG_AUD), while order-service
    itself returns 401. Both layers reject T3.
    """
    table_rows: list[list[str]] = []
    failures: list[str] = []

    with httpx.Client(timeout=20.0) as client:
        for case in TOKEN_CASES:
            case_id = case["case_id"]
            expected = 200 if case["expected"] == "ALLOW" else 401
            tok = make_forged_jwt(case_id)
            resp = client.get(
                f"{ENVOY_URL}/orders/ord_0001",
                headers={"Authorization": f"Bearer {tok}"},
            )
            svc_status, _ = order_service_internal(
                "GET",
                "/orders/ord_0001",
                {"Authorization": f"Bearer {tok}"},
            )

            if case_id == "T3_WRONG_AUD":
                envoy_ok = resp.status_code == 403 and "audience" in resp.text.lower()
                svc_ok = svc_status == 401
                ok = envoy_ok and svc_ok
                exp_label = "403(gw)/401(svc)"
                act_label = f"{resp.status_code}/{svc_status}"
            else:
                ok = resp.status_code == expected and svc_status == expected
                exp_label = str(expected)
                act_label = f"{resp.status_code}/{svc_status}"

            table_rows.append(
                [
                    case_id,
                    case["alg"],
                    case["iss"],
                    case["aud"],
                    case["kid"],
                    exp_label,
                    act_label,
                    "PASS" if ok else "FAIL",
                ]
            )
            if not ok:
                failures.append(f"{case_id}: expected {exp_label}, got {act_label}")

    print_result_table(
        "D1 Token Validation Matrix (T1-T6 — Envoy/order-service)",
        ["Case", "Alg", "Iss", "Aud", "Kid", "Expected", "Actual", "Result"],
        table_rows,
    )
    assert not failures, "; ".join(failures)
