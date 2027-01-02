from __future__ import annotations

import json
import os
import re
import time
import uuid
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from .signer import (
    ACTIVE_KEY_ID,
    OLD_KEY_ID,
    key_manager,
    replay_store,
    sign_webhook_request,
)

router = APIRouter()

DEFAULT_TARGET_URI = os.getenv(
    "WEBHOOK_TARGET_URI", "http://envoy:8000/webhooks/psp"
)
_ORD_SUFFIX_RE = re.compile(r"^ord_(\d+)$")
_SUPPORTED_CASES = {
    "VALID",
    "TAMPERED_AMOUNT",
    "INVALID_SIG",
    "REPLAY_EXACT",
    "EXPIRED_TS",
    "ROTATED_KEY",
}


class CreateIntentRequest(BaseModel):
    order_id: str = Field(..., min_length=1, max_length=64)
    amount: int = Field(..., gt=0)
    currency: str = Field(..., min_length=3, max_length=8)


class SimulateWebhookRequest(BaseModel):
    case_id: str = Field(..., min_length=1, max_length=64)
    target_url: str | None = Field(default=None, min_length=1, max_length=512)
    payload: dict[str, Any] = Field(default_factory=dict)


@router.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "psp-mock",
        "active_key_id": ACTIVE_KEY_ID,
    }


@router.post("/intents", status_code=status.HTTP_201_CREATED)
def create_intent(body: CreateIntentRequest) -> dict[str, Any]:
    match = _ORD_SUFFIX_RE.match(body.order_id.strip())
    if match:
        suffix = match.group(1)
        intent_id = f"pi_{suffix}"
        psp_token = f"tok_sandbox_9999_{suffix}"
    else:
        rand = uuid.uuid4().hex[:8]
        intent_id = f"pi_{rand}"
        psp_token = f"tok_sandbox_9999_{rand}"

    return {
        "payment_intent_id": intent_id,
        "psp_token": psp_token,
        "order_id": body.order_id,
        "amount": body.amount,
        "currency": body.currency,
        "status": "PENDING",
    }


@router.post("/simulate/webhook")
def simulate_webhook(body: SimulateWebhookRequest) -> dict[str, Any]:
    case_id = body.case_id.strip().upper()
    if case_id not in _SUPPORTED_CASES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported case_id: {case_id}. Allowed: {sorted(_SUPPORTED_CASES)}",
        )

    target_url = (body.target_url or DEFAULT_TARGET_URI).strip()
    payload = dict(body.payload)
    nonce = str(payload.get("nonce") or f"n_{uuid.uuid4().hex[:8]}")
    payload["nonce"] = nonce

    if case_id == "REPLAY_EXACT":
        saved = replay_store.get(body.payload.get("nonce"))
        if saved is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No previous webhook captured for REPLAY_EXACT",
            )
        wire_body, headers = saved
        key_id = "replayed"
        ts = int(headers.get("X-Webhook-Timestamp", "0"))
    elif case_id == "VALID":
        raw_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ts = int(time.time())
        key_id = ACTIVE_KEY_ID
        headers = sign_webhook_request(
            target_uri=target_url,
            raw_body=raw_body,
            nonce=nonce,
            timestamp=ts,
            key_id=key_id,
            signing_key=key_manager.get_active_key(),
        )
        wire_body = raw_body
        replay_store.save(nonce, wire_body, headers)
    elif case_id == "TAMPERED_AMOUNT":
        raw_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ts = int(time.time())
        key_id = ACTIVE_KEY_ID
        headers = sign_webhook_request(
            target_uri=target_url,
            raw_body=raw_body,
            nonce=nonce,
            timestamp=ts,
            key_id=key_id,
            signing_key=key_manager.get_active_key(),
        )
        tampered = dict(payload)
        tampered["amount"] = 1000
        wire_body = json.dumps(tampered, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    elif case_id == "INVALID_SIG":
        raw_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ts = int(time.time())
        key_id = ACTIVE_KEY_ID
        headers = sign_webhook_request(
            target_uri=target_url,
            raw_body=raw_body,
            nonce=nonce,
            timestamp=ts,
            key_id=key_id,
            signing_key=key_manager.get_forged_key(),
        )
        wire_body = raw_body
    elif case_id == "EXPIRED_TS":
        raw_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ts = int(time.time()) - 600
        key_id = ACTIVE_KEY_ID
        headers = sign_webhook_request(
            target_uri=target_url,
            raw_body=raw_body,
            nonce=nonce,
            timestamp=ts,
            key_id=key_id,
            signing_key=key_manager.get_active_key(),
        )
        wire_body = raw_body
    elif case_id == "ROTATED_KEY":
        raw_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ts = int(time.time())
        key_id = OLD_KEY_ID
        headers = sign_webhook_request(
            target_uri=target_url,
            raw_body=raw_body,
            nonce=nonce,
            timestamp=ts,
            key_id=key_id,
            signing_key=key_manager.get_old_key(),
        )
        wire_body = raw_body
    else:
        raise HTTPException(status_code=400, detail="Unhandled case_id")

    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(target_url, content=wire_body, headers=headers)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to deliver webhook to {target_url}: {exc}",
        ) from exc

    try:
        parsed_resp: Any = resp.json()
    except Exception:
        parsed_resp = resp.text

    return {
        "case_id": case_id,
        "target_url": target_url,
        "status_code": resp.status_code,
        "response": parsed_resp,
        "nonce": headers.get("X-Webhook-Nonce", nonce),
        "timestamp": ts,
        "key_id": key_id,
    }
