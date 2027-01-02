from __future__ import annotations

import json
import logging
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, Field

from .audit import write_audit
from .auth import svc_payment_token_client, verify_svc_order_token
from .config import settings
from .db import (
    get_payment_intent,
    insert_payment_intent,
    update_payment_intent_status,
)
from .replay import mark_nonce_done, release_nonce, reserve_nonce
from .rfc9421 import verify_rfc9421

logger = logging.getLogger("payment-adapter")
router = APIRouter()


class InitPaymentRequest(BaseModel):
    order_id: str = Field(..., min_length=1, max_length=64)
    amount: int = Field(..., gt=0)
    currency: str = Field(..., min_length=3, max_length=8)


def _trace_id(request: Request) -> str:
    return getattr(request.state, "trace_id", "trc_unknown")


def _safe_audit(**kwargs: Any) -> None:
    try:
        write_audit(**kwargs)
    except Exception:
        logger.exception("Failed to write audit log entry")


def _call_order_state_update(
    *,
    order_id: str,
    target_state: str,
    payment_intent_id: str | None,
    trace_id: str,
) -> dict[str, Any]:
    token = svc_payment_token_client.get_token()
    try:
        with httpx.Client(timeout=settings.http_timeout_s) as client:
            resp = client.post(
                f"{settings.order_service_url}/internal/orders/{order_id}/state",
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-Trace-Id": trace_id,
                },
                json={
                    "state": target_state,
                    "payment_intent_id": payment_intent_id,
                },
            )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Order service unavailable",
        ) from exc

    if resp.status_code != 200:
        try:
            detail = resp.json().get("detail", resp.text)
        except Exception:
            detail = resp.text
        raise HTTPException(status_code=resp.status_code, detail=detail)

    return resp.json()


@router.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "payment-adapter",
        "security_mode": settings.security_mode,
    }


@router.post("/payments/init", status_code=status.HTTP_201_CREATED)
def init_payment(
    body: InitPaymentRequest,
    request: Request,
    principal: dict[str, Any] = Depends(verify_svc_order_token),
) -> dict[str, Any]:
    trace_id = _trace_id(request)
    try:
        with httpx.Client(timeout=settings.http_timeout_s) as client:
            resp = client.post(
                f"{settings.psp_url}/intents",
                json={
                    "order_id": body.order_id,
                    "amount": body.amount,
                    "currency": body.currency,
                },
            )
            if resp.status_code not in (200, 201):
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="PSP mock failed to create payment intent",
                )
            psp_data = resp.json()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="PSP mock unavailable",
        ) from exc

    intent_id = str(psp_data["payment_intent_id"])
    psp_token = str(psp_data["psp_token"])
    idem_key = f"idem_{intent_id}"

    try:
        saved = insert_payment_intent(
            payment_intent_id=intent_id,
            order_id=body.order_id,
            psp_token=psp_token,
            amount=body.amount,
            currency=body.currency,
            idempotency_key=idem_key,
            status_val="PENDING",
        )
    except UniqueViolation as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Payment intent {intent_id} already exists",
        ) from exc

    _safe_audit(
        trace_id=trace_id,
        actor=principal["azp"] or "svc_order",
        action="payment:init",
        resource=intent_id,
        authn_status="OK",
        authz_decision="ALLOW",
        policy_version=settings.policy_version if settings.security_mode == "mitigated" else "bypass",
        state_transition="NONE->PENDING",
    )

    created_at = saved.get("created_at")
    return {
        "payment_intent_id": saved["payment_intent_id"],
        "order_id": saved["order_id"],
        "psp_token": saved["psp_token"],
        "amount": int(saved["amount"]),
        "currency": saved["currency"],
        "idempotency_key": saved["idempotency_key"],
        "status": saved["status"],
        "created_at": created_at.isoformat() if hasattr(created_at, "isoformat") else created_at,
    }


@router.post("/webhooks/psp")
async def receive_psp_webhook(request: Request) -> dict[str, Any]:
    trace_id = _trace_id(request)
    raw_body = await request.body()

    # Baseline mode: intentionally skips RFC 9421, replay cache, and intent match
    if settings.security_mode == "baseline":
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid JSON webhook payload",
            ) from exc

        order_id = str(payload.get("order_id", "")).strip()
        event_state = str(payload.get("event_state", "")).strip().upper()
        payment_intent_id = payload.get("payment_intent_id")
        if not order_id or not event_state:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Missing order_id or event_state",
            )

        order_res = _call_order_state_update(
            order_id=order_id,
            target_state=event_state,
            payment_intent_id=str(payment_intent_id) if payment_intent_id else None,
            trace_id=trace_id,
        )
        _safe_audit(
            trace_id=trace_id,
            actor="ext_psp_mock",
            action="webhook:payment_event",
            resource=order_id,
            authn_status="SKIPPED",
            authz_decision="ALLOW_BYPASS",
            policy_version="bypass",
            state_transition=f"{order_res.get('previous_state')}->{event_state}",
        )
        return {
            "status": "accepted",
            "mode": "baseline",
            "order": order_res,
        }

    # Mitigated mode: strict RFC 9421 + RFC 9530 -> intent verification -> atomic nonce -> order-service
    try:
        verified = verify_rfc9421(request, raw_body)
    except HTTPException as exc:
        _safe_audit(
            trace_id=trace_id,
            actor="ext_psp_mock",
            action="webhook:payment_event",
            resource="unknown",
            authn_status="FAIL",
            authz_decision="DENY",
            policy_version=settings.policy_version,
        )
        raise exc

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload",
        ) from exc

    order_id = str(payload.get("order_id", "")).strip()
    payment_intent_id = str(payload.get("payment_intent_id", "")).strip()
    currency = str(payload.get("currency", "")).strip()
    event_state = str(payload.get("event_state", "")).strip().upper()
    amount = payload.get("amount")

    if (
        not order_id
        or not payment_intent_id
        or not currency
        or not event_state
        or not isinstance(amount, int)
        or isinstance(amount, bool)
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Webhook payload missing or invalid required fields",
        )

    # Verify webhook fields match recorded payment_intents row
    intent = get_payment_intent(payment_intent_id)
    if (
        intent is None
        or intent["order_id"] != order_id
        or int(intent["amount"]) != amount
        or intent["currency"] != currency
    ):
        _safe_audit(
            trace_id=trace_id,
            actor="ext_psp_mock",
            action="webhook:payment_event",
            resource=order_id,
            authn_status="OK",
            authz_decision="DENY",
            policy_version=settings.policy_version,
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Webhook payload does not match recorded payment_intent",
        )

    nonce = verified["nonce"]
    key_id = verified["key_id"]
    try:
        reserve_nonce(nonce, key_id)
    except HTTPException:
        _safe_audit(
            trace_id=trace_id,
            actor="ext_psp_mock",
            action="webhook:payment_event",
            resource=order_id,
            authn_status="OK",
            authz_decision="DENY_REPLAY",
            policy_version=settings.policy_version,
        )
        raise

    try:
        order_res = _call_order_state_update(
            order_id=order_id,
            target_state=event_state,
            payment_intent_id=payment_intent_id,
            trace_id=trace_id,
        )
    except HTTPException:
        release_nonce(nonce)
        _safe_audit(
            trace_id=trace_id,
            actor="ext_psp_mock",
            action="webhook:payment_event",
            resource=order_id,
            authn_status="OK",
            authz_decision="DENY_STATE",
            policy_version=settings.policy_version,
        )
        raise
    except Exception:
        release_nonce(nonce)
        raise

    mark_nonce_done(nonce)
    update_payment_intent_status(payment_intent_id, event_state)

    _safe_audit(
        trace_id=trace_id,
        actor="ext_psp_mock",
        action="webhook:payment_event",
        resource=order_id,
        authn_status="OK",
        authz_decision="ALLOW",
        policy_version=settings.policy_version,
        state_transition=f"{order_res.get('previous_state')}->{event_state}",
    )
    return {
        "status": "accepted",
        "mode": "mitigated",
        "key_id": key_id,
        "order": order_res,
    }
