from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row
from rich.console import Console
from rich.table import Table

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = REPO_ROOT / "tests" / "corpus"
EVIDENCE_DIR = REPO_ROOT / "evidence"

# Clear broken SSLKEYLOGFILE on host before creating httpx/ssl clients
_kl = os.environ.get("SSLKEYLOGFILE")
if _kl and not Path(_kl).parent.exists():
    os.environ["SSLKEYLOGFILE"] = ""

load_dotenv(REPO_ROOT / ".env", override=False)

SECURITY_MODE = os.getenv("SECURITY_MODE", "mitigated").strip().lower()
ENVOY_URL = os.getenv("HOST_ENVOY_URL", "http://127.0.0.1:8000").rstrip("/")
KC_URL = os.getenv("HOST_KC_URL", "http://127.0.0.1:8080").rstrip("/")
KC_ISSUER = os.getenv("KC_ISSUER", "http://localhost:8080/realms/marketplace").rstrip("/")
VAULT_URL = os.getenv("HOST_VAULT_URL", "http://127.0.0.1:8200").rstrip("/")
OPA_URL = os.getenv("HOST_OPA_URL", "http://127.0.0.1:8181").rstrip("/")
PSP_URL = os.getenv("HOST_PSP_URL", "http://127.0.0.1:8003").rstrip("/")
WEBHOOK_TARGET_URI = os.getenv("WEBHOOK_TARGET_URI", "http://envoy:8000/webhooks/psp")

POSTGRES_USER = os.getenv("POSTGRES_USER", "marketplace")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "")
POSTGRES_DB = os.getenv("POSTGRES_DB", "marketplace")
RO_DUMP_PASSWORD = os.getenv("RO_DUMP_PASSWORD", "")

DB_DSN = f"postgresql://{POSTGRES_USER}:{POSTGRES_PASSWORD}@127.0.0.1:5432/{POSTGRES_DB}"
RO_DUMP_DSN = f"postgresql://ro_dump:{RO_DUMP_PASSWORD}@127.0.0.1:5432/{POSTGRES_DB}"

VAULT_ROOT_TOKEN = os.getenv("VAULT_ROOT_TOKEN", "")
VAULT_SVC_ORDER_TOKEN = os.getenv("VAULT_SVC_ORDER_TOKEN", "")
VAULT_SVC_PAYMENT_TOKEN = os.getenv("VAULT_SVC_PAYMENT_TOKEN", "")

KC_ADMIN_USER = os.getenv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
KC_ADMIN_PASS = os.getenv("KC_BOOTSTRAP_ADMIN_PASSWORD", "")
KC_SVC_ORDER_SECRET = os.getenv("KC_SVC_ORDER_SECRET", "")
KC_SVC_PAYMENT_SECRET = os.getenv("KC_SVC_PAYMENT_SECRET", "")

LAB_BUYER_PASS = os.getenv("LAB_BUYER_PASS", "")
LAB_SELLER_PASS = os.getenv("LAB_SELLER_PASS", "")
LAB_ADMIN_PASS = os.getenv("LAB_ADMIN_PASS", "")

USER_PASSWORDS = {
    "usr_buyer_a": LAB_BUYER_PASS,
    "usr_buyer_b": LAB_BUYER_PASS,
    "usr_seller_x": LAB_SELLER_PASS,
    "usr_seller_y": LAB_SELLER_PASS,
    "usr_op_admin": LAB_ADMIN_PASS,
}

GENESIS_HASH = "sha256:" + ("0" * 64)

_console = Console(force_terminal=False, width=120)
_token_cache: dict[str, tuple[str, float]] = {}
_kc_fixtures_ready = False

SHORT_LIVED_CLIENT_ID = "cli-tester-short"
WRONG_AUD_CLIENT_ID = "cli-tester-admin-aud"
EVIL_REALM = "evil-idp"


def load_corpus(rel_path: str) -> dict[str, Any]:
    with open(CORPUS_DIR / rel_path, "r", encoding="utf-8") as f:
        return json.load(f)


def db_conn():
    return psycopg.connect(DB_DSN, row_factory=dict_row, autocommit=False)


def ro_dump_conn():
    return psycopg.connect(RO_DUMP_DSN, row_factory=dict_row, autocommit=True)


def get_token(sub: str, client_id: str = "cli-tester", realm: str = "marketplace") -> str:
    """Obtain and briefly cache a valid JWT from Keycloak for a principal."""
    normalized = sub.replace("-", "_")
    cache_key = f"{realm}:{client_id}:{normalized}"
    now = time.monotonic()
    cached = _token_cache.get(cache_key)
    if cached and now < cached[1] and client_id != SHORT_LIVED_CLIENT_ID:
        return cached[0]

    token_url = f"{KC_URL}/realms/{realm}/protocol/openid-connect/token"
    if normalized in {"svc_order", "svc_payment"}:
        cid = normalized.replace("_", "-")
        secret = KC_SVC_ORDER_SECRET if cid == "svc-order" else KC_SVC_PAYMENT_SECRET
        form = {
            "grant_type": "client_credentials",
            "client_id": cid,
            "client_secret": secret,
        }
    else:
        if normalized not in USER_PASSWORDS:
            raise ValueError(f"Unknown principal: {sub}")
        form = {
            "grant_type": "password",
            "client_id": client_id,
            "username": normalized,
            "password": USER_PASSWORDS[normalized],
        }

    with httpx.Client(timeout=30.0) as client:
        resp = client.post(token_url, data=form)
        resp.raise_for_status()
        data = resp.json()

    access_token = data["access_token"]
    expires_in = int(data.get("expires_in", 60))
    if client_id != SHORT_LIVED_CLIENT_ID:
        _token_cache[cache_key] = (access_token, now + max(1, expires_in - 30))
    return access_token


def _kc_admin_headers() -> dict[str, str]:
    with httpx.Client(timeout=30.0) as client:
        resp = client.post(
            f"{KC_URL}/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": KC_ADMIN_USER,
                "password": KC_ADMIN_PASS,
            },
        )
        resp.raise_for_status()
        token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _base_user_mappers(audience: str) -> list[dict[str, Any]]:
    return [
        {
            "name": "sub-username",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-property-mapper",
            "config": {
                "user.attribute": "username",
                "claim.name": "sub",
                "jsonType.label": "String",
                "access.token.claim": "true",
                "id.token.claim": "true",
            },
        },
        {
            "name": "role-attr",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-attribute-mapper",
            "config": {
                "user.attribute": "role",
                "claim.name": "role",
                "jsonType.label": "String",
                "access.token.claim": "true",
                "id.token.claim": "true",
            },
        },
        {
            "name": "tenant-attr",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-attribute-mapper",
            "config": {
                "user.attribute": "tenant_id",
                "claim.name": "tenant_id",
                "jsonType.label": "String",
                "access.token.claim": "true",
                "id.token.claim": "true",
            },
        },
        {
            "name": "audience-mapper",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "config": {
                "included.custom.audience": audience,
                "access.token.claim": "true",
                "id.token.claim": "false",
            },
        },
    ]


def ensure_keycloak_test_fixtures() -> None:
    """Idempotently create Keycloak test clients/realm for signed T2/T3/T4 tokens."""
    global _kc_fixtures_ready
    if _kc_fixtures_ready:
        return

    headers = _kc_admin_headers()
    with httpx.Client(timeout=30.0) as client:
        # 1. T2 short-lived client in marketplace realm (2s TTL)
        r = client.get(
            f"{KC_URL}/admin/realms/marketplace/clients",
            params={"clientId": SHORT_LIVED_CLIENT_ID},
            headers=headers,
        )
        r.raise_for_status()
        if not r.json():
            cr = client.post(
                f"{KC_URL}/admin/realms/marketplace/clients",
                headers=headers,
                json={
                    "clientId": SHORT_LIVED_CLIENT_ID,
                    "enabled": True,
                    "publicClient": True,
                    "directAccessGrantsEnabled": True,
                    "standardFlowEnabled": False,
                    "attributes": {"access.token.lifespan": "2"},
                    "protocolMappers": _base_user_mappers("order-api"),
                },
            )
            cr.raise_for_status()

        # 2. T3 wrong-audience client in marketplace realm (aud=admin-api)
        r = client.get(
            f"{KC_URL}/admin/realms/marketplace/clients",
            params={"clientId": WRONG_AUD_CLIENT_ID},
            headers=headers,
        )
        r.raise_for_status()
        if not r.json():
            cr = client.post(
                f"{KC_URL}/admin/realms/marketplace/clients",
                headers=headers,
                json={
                    "clientId": WRONG_AUD_CLIENT_ID,
                    "enabled": True,
                    "publicClient": True,
                    "directAccessGrantsEnabled": True,
                    "standardFlowEnabled": False,
                    "protocolMappers": _base_user_mappers("admin-api"),
                },
            )
            cr.raise_for_status()

        # 3. T4 second realm 'evil-idp' with valid RS256 signing & aud=order-api
        r = client.get(f"{KC_URL}/admin/realms/{EVIL_REALM}", headers=headers)
        if r.status_code == 404:
            cr = client.post(
                f"{KC_URL}/admin/realms",
                headers=headers,
                json={
                    "realm": EVIL_REALM,
                    "enabled": True,
                    "accessTokenLifespan": 300,
                    "clients": [
                        {
                            "clientId": "cli-tester",
                            "enabled": True,
                            "publicClient": True,
                            "directAccessGrantsEnabled": True,
                            "standardFlowEnabled": False,
                            "protocolMappers": _base_user_mappers("order-api"),
                        }
                    ],
                    "users": [
                        {
                            "username": "usr_buyer_a",
                            "enabled": True,
                            "email": "buyer.a@example.test",
                            "firstName": "Buyer",
                            "lastName": "A",
                            "emailVerified": True,
                            "attributes": {"role": ["buyer"], "tenant_id": [""]},
                            "credentials": [
                                {
                                    "type": "password",
                                    "value": LAB_BUYER_PASS,
                                    "temporary": False,
                                }
                            ],
                        }
                    ],
                },
            )
            cr.raise_for_status()

    _kc_fixtures_ready = True


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def make_forged_jwt(case_id: str) -> str:
    """Return a token matching corpus D1 case_id (T1-T6).

    - T1_VALID: real valid Keycloak JWT for usr_buyer_a.
    - T2_EXPIRED: real RS256 signed JWT from cli-tester-short, waited until expired.
    - T3_WRONG_AUD: real RS256 signed JWT with aud=admin-api.
    - T4_WRONG_ISS: real RS256 signed JWT from realm evil-idp.
    - T5_UNKNOWN_KID: real T1 JWT with header kid replaced by jwks-unknown.
    - T6_ALG_CONFUSION: T1 payload with header alg='none' and empty signature.
    """
    ensure_keycloak_test_fixtures()

    if case_id == "T1_VALID":
        return get_token("usr_buyer_a")

    if case_id == "T2_EXPIRED":
        tok = get_token("usr_buyer_a", client_id=SHORT_LIVED_CLIENT_ID)
        time.sleep(3.5)
        return tok

    if case_id == "T3_WRONG_AUD":
        return get_token("usr_buyer_a", client_id=WRONG_AUD_CLIENT_ID)

    if case_id == "T4_WRONG_ISS":
        return get_token("usr_buyer_a", client_id="cli-tester", realm=EVIL_REALM)

    valid_tok = get_token("usr_buyer_a")
    hdr_b64, pay_b64, sig_b64 = valid_tok.split(".")

    if case_id == "T5_UNKNOWN_KID":
        hdr = json.loads(_b64u_decode(hdr_b64).decode("utf-8"))
        hdr["kid"] = "jwks-unknown"
        new_hdr = _b64u_encode(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
        return f"{new_hdr}.{pay_b64}.{sig_b64}"

    if case_id == "T6_ALG_CONFUSION":
        hdr = {"alg": "none", "typ": "JWT"}
        new_hdr = _b64u_encode(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
        return f"{new_hdr}.{pay_b64}."

    raise ValueError(f"Unsupported token test case: {case_id}")


def order_service_internal(
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    """Call order-service port 8001 inside its container (not published on host)."""
    payload_json = json.dumps(
        {"method": method, "path": path, "headers": headers or {}, "body": body}
    )
    script = """
import json, sys, urllib.request, urllib.error
cfg = json.loads(sys.stdin.read())
hdrs = dict(cfg["headers"])
data = json.dumps(cfg["body"]).encode("utf-8") if cfg["body"] is not None else None
if cfg["body"] is not None:
    hdrs["Content-Type"] = "application/json"
req = urllib.request.Request("http://127.0.0.1:8001" + cfg["path"], data=data, headers=hdrs, method=cfg["method"])
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        raw = r.read().decode("utf-8")
        print(json.dumps({"status": r.status, "body": json.loads(raw) if raw else None}))
except urllib.error.HTTPError as e:
    raw = e.read().decode("utf-8")
    try:
        parsed = json.loads(raw)
    except Exception:
        parsed = raw
    print(json.dumps({"status": e.code, "body": parsed}))
"""
    r = subprocess.run(
        ["docker", "exec", "-i", "order-service", "python", "-c", script],
        input=payload_json,
        text=True,
        capture_output=True,
        check=True,
    )
    out = json.loads(r.stdout.strip())
    return int(out["status"]), out["body"]


def vault_request(
    method: str,
    path: str,
    token: str,
    json_body: dict[str, Any] | None = None,
) -> httpx.Response:
    url = f"{VAULT_URL}{path}"
    with httpx.Client(timeout=10.0) as client:
        return client.request(
            method,
            url,
            headers={"X-Vault-Token": token},
            json=json_body,
        )


def wait_container_healthy(name: str, timeout_s: int = 60) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        r = subprocess.run(
            ["docker", "inspect", name, "--format", "{{.State.Health.Status}}"],
            text=True,
            capture_output=True,
        )
        if r.returncode == 0 and r.stdout.strip() == "healthy":
            return
        time.sleep(2)
    raise TimeoutError(f"Container {name} did not become healthy within {timeout_s}s")


def canonical_audit_json(record_without_entry_hash: dict[str, Any]) -> str:
    return json.dumps(
        record_without_entry_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def format_audit_ts(ts_val: Any) -> str:
    if isinstance(ts_val, datetime):
        return ts_val.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    dt = datetime.fromisoformat(str(ts_val).replace("Z", "+00:00"))
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_audit_entry_hash(row: dict[str, Any], prev_hash: str) -> str:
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
        "redacted": row["redacted"],
        "prev_hash": prev_hash,
    }
    digest = hashlib.sha256(canonical_audit_json(record).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def verify_audit_chain(rows: list[dict[str, Any]]) -> tuple[bool, str | None]:
    prev = GENESIS_HASH
    for idx, row in enumerate(rows):
        if row["prev_hash"] != prev:
            return False, f"prev_hash mismatch at index {idx} (id={row.get('id')})"
        expected = compute_audit_entry_hash(row, prev)
        if row["entry_hash"] != expected:
            return False, f"entry_hash mismatch at index {idx} (id={row.get('id')})"
        prev = row["entry_hash"]
    return True, None


def print_result_table(title: str, columns: list[str], rows: list[list[str]]) -> None:
    table = Table(title=title, show_lines=False)
    for col in columns:
        table.add_column(col)
    for row in rows:
        table.add_row(*row)
    _console.print(table)
