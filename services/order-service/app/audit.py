import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from app import config, db

_ADVISORY_LOCK_KEY = 9421001
_GENESIS_HASH = "sha256:" + ("0" * 64)

_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_WRAPPED_DEK_RE = re.compile(r"(vault:v\d+:)[A-Za-z0-9+/=]+")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\+84\d{9,10}")


def redact_value(value: Any) -> Any:
    if isinstance(value, str):
        out = _BEARER_RE.sub("Bearer [REDACTED]", value)
        out = _WRAPPED_DEK_RE.sub(r"\1[REDACTED]", out)
        out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
        out = _PHONE_RE.sub("[REDACTED_PHONE]", out)
        return out
    if isinstance(value, dict):
        sensitive = {"email", "phone", "address", "authorization", "wrapped_dek", "token"}
        return {
            k: ("[REDACTED]" if k.lower() in sensitive else redact_value(v))
            for k, v in value.items()
        }
    return value


def canonical_json(record: dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(record_without_hash: dict[str, Any]) -> str:
    digest = hashlib.sha256(canonical_json(record_without_hash).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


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
) -> None:
    ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    actor_clean = redact_value(actor)
    action_clean = redact_value(action)
    resource_clean = redact_value(resource)
    state_clean = redact_value(state_transition) if state_transition else None

    with db.get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (_ADVISORY_LOCK_KEY,))
            cur.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
            last_row = cur.fetchone()
            prev_hash = last_row["entry_hash"] if last_row else _GENESIS_HASH

            record = {
                "trace_id": trace_id,
                "ts": ts_str,
                "actor": actor_clean,
                "action": action_clean,
                "resource": resource_clean,
                "authn_status": authn_status,
                "authz_decision": authz_decision,
                "policy_version": policy_version or config.POLICY_VERSION,
                "kms_key_id": kms_key_id,
                "kms_key_version": kms_key_version,
                "state_transition": state_clean,
                "redacted": True,
                "prev_hash": prev_hash,
            }
            entry_hash = compute_entry_hash(record)

            cur.execute(
                """
                INSERT INTO audit_logs (
                    trace_id, ts, actor, action, resource, authn_status,
                    authz_decision, policy_version, kms_key_id, kms_key_version,
                    state_transition, redacted, prev_hash, entry_hash
                ) VALUES (
                    %(trace_id)s, %(ts)s, %(actor)s, %(action)s, %(resource)s, %(authn_status)s,
                    %(authz_decision)s, %(policy_version)s, %(kms_key_id)s, %(kms_key_version)s,
                    %(state_transition)s, %(redacted)s, %(prev_hash)s, %(entry_hash)s
                )
                """,
                {**record, "entry_hash": entry_hash},
            )
        conn.commit()

