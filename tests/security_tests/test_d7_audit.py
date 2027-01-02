from __future__ import annotations

import copy
import json
import re

import psycopg
import pytest

from tests.helpers import (
    db_conn,
    load_corpus,
    print_result_table,
    verify_audit_chain,
)

FIXTURES = load_corpus("fixtures/catalog_pii_orders.json")
PII_A = FIXTURES["pii_samples"]["usr_buyer_a"]
_RAW_VAULT_CT_RE = re.compile(r"vault:v\d+:[A-Za-z0-9+/=]{20,}")


def _fetch_audit_rows() -> list[dict]:
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM audit_logs ORDER BY id ASC")
            return cur.fetchall()


def test_d7_audit_redaction_and_hash_chain():
    """Verify audit_logs contains no secrets/PII, hash-chain is intact, and tamper is detected."""
    rows = _fetch_audit_rows()
    assert len(rows) > 0, "Expected non-empty audit_logs"

    for row in rows:
        serialized = json.dumps(row, default=str)
        assert "Bearer " not in serialized, f"Bearer token leaked in audit id={row['id']}"
        assert PII_A["email"] not in serialized, f"Email leaked in audit id={row['id']}"
        assert PII_A["phone"] not in serialized, f"Phone leaked in audit id={row['id']}"
        assert PII_A["address"] not in serialized, f"Address leaked in audit id={row['id']}"
        assert not _RAW_VAULT_CT_RE.search(serialized), f"Raw wrapped_dek leaked in audit id={row['id']}"
        assert row["redacted"] is True

    valid, err = verify_audit_chain(rows)
    assert valid, f"Audit hash-chain broken: {err}"

    # Tamper simulation on in-memory copy
    tampered = copy.deepcopy(rows)
    tampered[0]["actor"] = "tampered_actor"
    t_valid, t_err = verify_audit_chain(tampered)
    assert not t_valid, "Tamper detection failed to catch modified audit record!"

    print_result_table(
        "D7 Audit Log Redaction & Integrity",
        ["Check", "Detail", "Result"],
        [
            ["Redaction scan", f"{len(rows)} rows clean (no Bearer/email/phone/address/raw DEK)", "PASS"],
            ["Hash-chain verify", f"All {len(rows)} records valid prev_hash -> entry_hash", "PASS"],
            ["Tamper simulation", f"Detected: {t_err}", "PASS"],
        ],
    )


def test_d7_audit_append_only_trigger():
    """Verify Postgres trigger blocks UPDATE and DELETE on audit_logs."""
    rows = _fetch_audit_rows()
    assert len(rows) > 0
    first_id = rows[0]["id"]

    with db_conn() as conn:
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            with conn.cursor() as cur:
                cur.execute("UPDATE audit_logs SET actor = 'x' WHERE id = %s", (first_id,))
        conn.rollback()

        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            with conn.cursor() as cur:
                cur.execute("DELETE FROM audit_logs WHERE id = %s", (first_id,))
        conn.rollback()
