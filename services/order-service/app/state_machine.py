from fastapi import HTTPException

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "CREATED": {"PAYMENT_PENDING", "CANCELLED"},
    "PAYMENT_PENDING": {"AUTHORIZED", "CAPTURED", "CANCELLED"},
    "AUTHORIZED": {"CAPTURED", "CANCELLED"},
    "CAPTURED": {"FULFILLING", "REFUNDED"},
    "FULFILLING": {"COMPLETED", "REFUNDED"},
    "COMPLETED": {"REFUNDED"},
    "CANCELLED": set(),
    "REFUNDED": set(),
}


def validate_transition(current_state: str, target_state: str) -> None:
    allowed = ALLOWED_TRANSITIONS.get(current_state, set())
    if target_state not in allowed:
        raise HTTPException(
            status_code=409,
            detail=f"Invalid state transition: {current_state} -> {target_state}",
        )

