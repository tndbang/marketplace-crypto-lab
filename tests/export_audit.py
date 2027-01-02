"""Export redacted audit_logs from PostgreSQL to evidence/audit/D7_audit_logs.jsonl and verify hash-chain."""

from __future__ import annotations

import json
import re
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

from .helpers import DB_DSN, EVIDENCE_DIR, format_audit_ts, verify_audit_chain

_RAW_VAULT_CT_RE = re.compile(r"vault:v\d+:(?!\[REDACTED\])[A-Za-z0-9+/=]{8,}")
_BEARER_RE = re.compile(r"Bearer\s+(?!\[REDACTED\])[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)


def export_audit_logs(output_path: Path | None = None) -> Path:
    out = output_path or (EVIDENCE_DIR / "audit" / "D7_audit_logs.jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)

    with psycopg.connect(DB_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM audit_logs ORDER BY id ASC")
            rows = cur.fetchall()

    if not rows:
        raise RuntimeError("audit_logs table is empty; run seed/tests first")

    valid, err = verify_audit_chain(rows)
    if not valid:
        raise RuntimeError(f"Audit hash-chain invalid: {err}")

    with out.open("w", encoding="utf-8") as f:
        for row in rows:
            record = {
                "trace_id": row["trace_id"],
                "ts": format_audit_ts(row["ts"]),
                "actor": row["actor"],
                "action": row["action"],
                "resource": row["resource"],
                "authn_status": row["authn_status"],
                "authz_decision": row["authz_decision"],
                "policy_version": row["policy_version"],
                "kms_key_id": row["kms_key_id"],
                "kms_key_version": row["kms_key_version"],
                "state_transition": row["state_transition"],
                "redacted": bool(row["redacted"]),
                "prev_hash": row["prev_hash"],
                "entry_hash": row["entry_hash"],
            }
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            if _BEARER_RE.search(line) or _RAW_VAULT_CT_RE.search(line):
                raise RuntimeError(f"Unredacted secret detected in audit id={row['id']}")
            f.write(line + "\n")

    print(f"Exported {len(rows)} verified audit records -> {out}")
    return out


if __name__ == "__main__":
    export_audit_logs()
