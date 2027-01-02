from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from .config import settings
from .db import get_conn

GENESIS_HASH = "sha256:" + ("0" * 64)

_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_VAULT_CT_RE = re.compile(r"(vault:v\d+:)[A-Za-z0-9+/=]+")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\+?\d[\d\s\-]{7,}\d")


def canonical_json(record_without_entry_hash: dict[str, Any]) -> str:
    return json.dumps(
        record_without_entry_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_entry_hash(record_without_entry_hash: dict[str, Any]) -> str:
    digest = hashlib.sha256(
        canonical_json(record_without_entry_hash).encode("utf-8")
    ).hexdigest()
    return f"sha256:{digest}"


def redact_text(value: str | None) -> str | None:
    if value is None:
        return None
    out = _BEARER_RE.sub("Bearer [REDACTED]", value)
    out = _VAULT_CT_RE.sub(r"\1[REDACTED]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _PHONE_RE.sub("[REDACTED_PHONE]", out)
    return out


def format_utc_ts(dt: datetime | None = None) -> str:
    target = dt if dt is not None else datetime.now(timezone.utc)
    return target.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def write_audit(
    *,
    trace_id: str,
    actor: str,
    action: str,
    resource: str,
    authn_status: str,
    authz_decision: str,
    policy_version: str | None = None,
    kms_key_id: str | None = None,
    kms_key_version: int | None = None,
    state_transition: str | None = None,
) -> str:
    """Append a redacted, hash-chained record to audit_logs atomically.

    Uses the exact same canonical JSON and pg_advisory_xact_lock key as
    order-service/app/audit.py so both services share one unbroken chain.
    """
    ts_str = format_utc_ts()
    safe_trace_id = redact_text(trace_id) or "trc_unknown"
    safe_actor = redact_text(actor) or "anonymous"
    safe_action = redact_text(action) or "unknown"
    safe_resource = redact_text(resource) or "unknown"
    safe_authn = redact_text(authn_status) or "UNKNOWN"
    safe_authz = redact_text(authz_decision) or "DENY"
    safe_policy_version = redact_text(policy_version)
    safe_kms_key_id = redact_text(kms_key_id)
    safe_state_transition = redact_text(state_transition)

    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT pg_advisory_xact_lock(%s)",
                    (settings.audit_advisory_lock_key,),
                )
                cur.execute(
                    "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
                )
                last_row = cur.fetchone()
                prev_hash = last_row["entry_hash"] if last_row else GENESIS_HASH

                record_for_hash = {
                    "trace_id": safe_trace_id,
                    "ts": ts_str,
                    "actor": safe_actor,
                    "action": safe_action,
                    "resource": safe_resource,
                    "authn_status": safe_authn,
                    "authz_decision": safe_authz,
                    "policy_version": safe_policy_version,
                    "kms_key_id": safe_kms_key_id,
                    "kms_key_version": kms_key_version,
                    "state_transition": safe_state_transition,
                    "redacted": True,
                    "prev_hash": prev_hash,
                }
                entry_hash = compute_entry_hash(record_for_hash)

                cur.execute(
                    """
                    INSERT INTO audit_logs (
                        trace_id, ts, actor, action, resource,
                        authn_status, authz_decision, policy_version,
                        kms_key_id, kms_key_version, state_transition,
                        redacted, prev_hash, entry_hash
                    ) VALUES (
                        %s, %s, %s, %s, %s,
                        %s, %s, %s,
                        %s, %s, %s,
                        %s, %s, %s
                    )
                    """,
                    (
                        safe_trace_id,
                        ts_str,
                        safe_actor,
                        safe_action,
                        safe_resource,
                        safe_authn,
                        safe_authz,
                        safe_policy_version,
                        safe_kms_key_id,
                        kms_key_version,
                        safe_state_transition,
                        True,
                        prev_hash,
                        entry_hash,
                    ),
                )
    return entry_hash
