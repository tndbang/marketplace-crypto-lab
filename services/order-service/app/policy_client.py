from typing import Any

import httpx
from fastapi import HTTPException

from app import config


def check_authz(
    user: dict[str, Any],
    action: str,
    resource: dict[str, Any],
) -> bool:
    """Evaluate authorization decision via OPA.

    In baseline mode (or when OPA_ENABLED is explicitly false for benchmarks),
    always returns True to simulate relying solely on the edge gateway.
    In mitigated mode, fails closed (503) if OPA is unreachable or errors.
    """
    if not config.OPA_ENABLED:
        return True

    payload = {
        "input": {
            "user": {
                "sub": user.get("sub", ""),
                "role": user.get("role", ""),
                "tenant_id": user.get("tenant_id"),
            },
            "action": action,
            "resource": {
                "type": resource.get("type", ""),
                "owner_id": resource.get("owner_id", ""),
                "tenant_id": resource.get("tenant_id"),
                "state": resource.get("state", ""),
            },
        }
    }

    url = f"{config.OPA_URL}/v1/data/authz/allow"
    try:
        resp = httpx.post(url, json=payload, timeout=config.HTTP_TIMEOUT_S)
        resp.raise_for_status()
        body = resp.json()
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Policy engine (OPA) unavailable: {exc}",
        ) from exc

    return bool(body.get("result", False))

