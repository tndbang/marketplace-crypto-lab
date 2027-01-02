from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app import audit, auth, config, crypto_envelope, db, policy_client, state_machine

router = APIRouter()


class PIIPayload(BaseModel):
    email: str
    phone: str
    address: str


class CreateOrderRequest(BaseModel):
    listing_id: str
    pii: PIIPayload


class PatchListingRequest(BaseModel):
    title: str | None = None
    price: int | None = Field(default=None, gt=0)
    status: str | None = None


class InternalStateUpdateRequest(BaseModel):
    target_state: str | None = None
    state: str | None = None
    payment_intent_id: str | None = None

    def resolved_target_state(self) -> str:
        val = self.target_state or self.state
        if not val:
            raise HTTPException(status_code=422, detail="Missing target_state or state")
        return val


@router.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "order-service",
        "security_mode": config.SECURITY_MODE,
        "opa_enabled": config.OPA_ENABLED,
        "encryption_enabled": config.ENCRYPTION_ENABLED,
        "dek_cache_ttl": config.DEK_CACHE_TTL,
    }


@router.get("/metrics/internal")
def metrics_internal() -> dict[str, Any]:
    return {
        "kms_calls_total": crypto_envelope.get_kms_calls_total(),
    }


@router.patch("/listings/{listing_id}")
def patch_listing(listing_id: str, body: PatchListingRequest, request: Request) -> dict[str, Any]:
    trace_id = request.state.trace_id
    user = auth.get_current_user(request)
    listing = db.get_listing(listing_id)
    if listing is None:
        raise HTTPException(status_code=404, detail="Listing not found")

    allowed = policy_client.check_authz(
        user=user,
        action="listing:write",
        resource={
            "type": "listing",
            "owner_id": listing["seller_id"],
            "tenant_id": listing["tenant_id"],
            "state": listing["status"],
        },
    )
    audit.write_audit(
        trace_id=trace_id,
        actor=user["sub"],
        action="listing:write",
        resource=listing_id,
        authn_status="OK",
        authz_decision="ALLOW" if allowed else "DENY",
    )
    if not allowed:
        raise HTTPException(status_code=403, detail="Forbidden by policy")

    updated = db.update_listing(listing_id, body.model_dump(exclude_none=True))
    return updated


@router.post("/orders", status_code=201)
def create_order(body: CreateOrderRequest, request: Request) -> dict[str, Any]:
    trace_id = request.state.trace_id
    user = auth.get_current_user(request)

    listing = db.get_listing(body.listing_id)
    if listing is None:
        raise HTTPException(status_code=404, detail="Listing not found")

    allowed = policy_client.check_authz(
        user=user,
        action="order:create",
        resource={
            "type": "order",
            "owner_id": user["sub"],
            "tenant_id": listing["tenant_id"],
            "state": "CREATED",
        },
    )
    if not allowed:
        audit.write_audit(
            trace_id=trace_id,
            actor=user["sub"],
            action="order:create",
            resource=body.listing_id,
            authn_status="OK",
            authz_decision="DENY",
        )
        raise HTTPException(status_code=403, detail="Forbidden by policy")

    order_id = db.allocate_order_id()
    pii_cols = crypto_envelope.encrypt_pii(
        tenant_id=listing["tenant_id"],
        order_id=order_id,
        pii=body.pii.model_dump(),
    )

    order_row = db.insert_order(
        {
            "order_id": order_id,
            "buyer_id": user["sub"],
            "seller_id": listing["seller_id"],
            "tenant_id": listing["tenant_id"],
            "listing_id": listing["listing_id"],
            "amount": listing["price"],
            "currency": listing["currency"],
            "state": "CREATED",
            **pii_cols,
        }
    )

    audit.write_audit(
        trace_id=trace_id,
        actor=user["sub"],
        action="order:create",
        resource=order_id,
        authn_status="OK",
        authz_decision="ALLOW",
        kms_key_id=config.VAULT_KEK_NAME if config.ENCRYPTION_ENABLED else None,
        kms_key_version=order_row.get("key_version"),
        state_transition="NONE->CREATED",
    )

    return {
        "order_id": order_row["order_id"],
        "buyer_id": order_row["buyer_id"],
        "seller_id": order_row["seller_id"],
        "tenant_id": order_row["tenant_id"],
        "listing_id": order_row["listing_id"],
        "amount": order_row["amount"],
        "currency": order_row["currency"],
        "state": order_row["state"],
        "key_version": order_row["key_version"],
        "created_at": order_row["created_at"].isoformat(),
    }


@router.get("/orders/{order_id}")
def get_order(order_id: str, request: Request) -> dict[str, Any]:
    trace_id = request.state.trace_id
    user = auth.get_current_user(request)

    order_row = db.get_order(order_id)
    if order_row is None:
        raise HTTPException(status_code=404, detail="Order not found")

    allowed = policy_client.check_authz(
        user=user,
        action="order:read",
        resource={
            "type": "order",
            "owner_id": order_row["buyer_id"],
            "tenant_id": order_row["tenant_id"],
            "state": order_row["state"],
        },
    )
    if not allowed:
        audit.write_audit(
            trace_id=trace_id,
            actor=user["sub"],
            action="order:read",
            resource=order_id,
            authn_status="OK",
            authz_decision="DENY",
        )
        raise HTTPException(status_code=403, detail="Forbidden by policy")

    pii = crypto_envelope.decrypt_pii(order_row)
    audit.write_audit(
        trace_id=trace_id,
        actor=user["sub"],
        action="order:read",
        resource=order_id,
        authn_status="OK",
        authz_decision="ALLOW",
        kms_key_id=config.VAULT_KEK_NAME if order_row.get("key_version") is not None else None,
        kms_key_version=order_row.get("key_version"),
    )

    return {
        "order_id": order_row["order_id"],
        "buyer_id": order_row["buyer_id"],
        "seller_id": order_row["seller_id"],
        "tenant_id": order_row["tenant_id"],
        "listing_id": order_row["listing_id"],
        "amount": order_row["amount"],
        "currency": order_row["currency"],
        "state": order_row["state"],
        "key_version": order_row["key_version"],
        "pii": pii,
        "created_at": order_row["created_at"].isoformat(),
    }


@router.post("/orders/{order_id}/pay")
def pay_order(order_id: str, request: Request) -> dict[str, Any]:
    trace_id = request.state.trace_id
    user = auth.get_current_user(request)

    order_row = db.get_order(order_id)
    if order_row is None:
        raise HTTPException(status_code=404, detail="Order not found")

    allowed = policy_client.check_authz(
        user=user,
        action="order:pay",
        resource={
            "type": "order",
            "owner_id": order_row["buyer_id"],
            "tenant_id": order_row["tenant_id"],
            "state": order_row["state"],
        },
    )
    if not allowed:
        audit.write_audit(
            trace_id=trace_id,
            actor=user["sub"],
            action="order:pay",
            resource=order_id,
            authn_status="OK",
            authz_decision="DENY",
        )
        raise HTTPException(status_code=403, detail="Forbidden by policy")

    state_machine.validate_transition(order_row["state"], "PAYMENT_PENDING")

    svc_token = auth.fetch_service_access_token("svc-order", config.KC_SVC_ORDER_SECRET)
    try:
        resp = httpx.post(
            f"{config.PAYMENT_ADAPTER_URL}/payments/init",
            json={
                "order_id": order_row["order_id"],
                "amount": order_row["amount"],
                "currency": order_row["currency"],
            },
            headers={"Authorization": f"Bearer {svc_token}"},
            timeout=config.HTTP_TIMEOUT_S,
        )
        resp.raise_for_status()
        payment_info = resp.json()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Payment adapter error: {exc}") from exc

    updated = db.update_order_state(order_id, "PAYMENT_PENDING")
    audit.write_audit(
        trace_id=trace_id,
        actor=user["sub"],
        action="order:pay",
        resource=order_id,
        authn_status="OK",
        authz_decision="ALLOW",
        state_transition=f"{order_row['state']}->PAYMENT_PENDING",
    )
    return {
        "order_id": updated["order_id"],
        "state": updated["state"],
        "payment": payment_info,
        "payment_intent": payment_info,
    }


@router.post("/orders/{order_id}/refund")
def refund_order(order_id: str, request: Request) -> dict[str, Any]:
    trace_id = request.state.trace_id
    user = auth.get_current_user(request)

    order_row = db.get_order(order_id)
    if order_row is None:
        raise HTTPException(status_code=404, detail="Order not found")

    allowed = policy_client.check_authz(
        user=user,
        action="order:refund",
        resource={
            "type": "order",
            "owner_id": order_row["buyer_id"],
            "tenant_id": order_row["tenant_id"],
            "state": order_row["state"],
        },
    )
    if not allowed:
        audit.write_audit(
            trace_id=trace_id,
            actor=user["sub"],
            action="order:refund",
            resource=order_id,
            authn_status="OK",
            authz_decision="DENY",
        )
        raise HTTPException(status_code=403, detail="Forbidden by policy")

    state_machine.validate_transition(order_row["state"], "REFUNDED")
    updated = db.update_order_state(order_id, "REFUNDED")
    audit.write_audit(
        trace_id=trace_id,
        actor=user["sub"],
        action="order:refund",
        resource=order_id,
        authn_status="OK",
        authz_decision="ALLOW",
        state_transition=f"{order_row['state']}->REFUNDED",
    )
    return {
        "order_id": updated["order_id"],
        "state": updated["state"],
    }


@router.post("/internal/orders/{order_id}/state")
def internal_update_order_state(
    order_id: str,
    body: InternalStateUpdateRequest,
    request: Request,
) -> dict[str, Any]:
    trace_id = request.state.trace_id
    user = auth.require_service_token(
        request,
        expected_azp="svc-payment",
        required_scope="order:state_update",
    )

    order_row = db.get_order(order_id)
    if order_row is None:
        raise HTTPException(status_code=404, detail="Order not found")

    current_state = order_row["state"]
    target_state = body.resolved_target_state()

    # Idempotent retry: same target state and matching payment_intent_id
    if (
        current_state == target_state
        and body.payment_intent_id
        and db.payment_intent_matches(body.payment_intent_id, order_id)
    ):
        return {
            "order_id": order_row["order_id"],
            "state": current_state,
            "idempotent": True,
        }

    # In baseline mode, intentionally skip state machine check on webhook flow
    if config.IS_MITIGATED:
        state_machine.validate_transition(current_state, target_state)

    updated = db.update_order_state(order_id, target_state)
    audit.write_audit(
        trace_id=trace_id,
        actor=user.get("azp") or user["sub"],
        action="order:state_update",
        resource=order_id,
        authn_status="OK",
        authz_decision="ALLOW",
        state_transition=f"{current_state}->{target_state}",
    )
    return {
        "order_id": updated["order_id"],
        "state": updated["state"],
    }

