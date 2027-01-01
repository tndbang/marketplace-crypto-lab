package authz_test

import rego.v1

import data.authz

test_policy_version if {
	authz.policy_version == "v1.0.0"
}

# A1: usr_buyer_a order:read ord_0001 (owner usr_buyer_a) -> ALLOW
test_a1_buyer_read_own_order if {
	authz.allow with input as {
		"user": {"sub": "usr_buyer_a", "role": "buyer", "tenant_id": null},
		"action": "order:read",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CREATED"},
	}
}

# A2: usr_buyer_b order:read ord_0001 (owner usr_buyer_a) -> DENY (BOLA)
test_a2_buyer_read_other_order_denied if {
	not authz.allow with input as {
		"user": {"sub": "usr_buyer_b", "role": "buyer", "tenant_id": null},
		"action": "order:read",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CREATED"},
	}
}

# A3: usr_seller_x listing:write lst_x_001 (ten_shop_x) -> ALLOW
test_a3_seller_write_own_listing if {
	authz.allow with input as {
		"user": {"sub": "usr_seller_x", "role": "seller", "tenant_id": "ten_shop_x"},
		"action": "listing:write",
		"resource": {"type": "listing", "owner_id": "usr_seller_x", "tenant_id": "ten_shop_x", "state": "ACTIVE"},
	}
}

# A4: usr_seller_y listing:write lst_x_001 (ten_shop_x) -> DENY (CROSS_TENANT)
test_a4_seller_write_other_tenant_listing_denied if {
	not authz.allow with input as {
		"user": {"sub": "usr_seller_y", "role": "seller", "tenant_id": "ten_shop_y"},
		"action": "listing:write",
		"resource": {"type": "listing", "owner_id": "usr_seller_x", "tenant_id": "ten_shop_x", "state": "ACTIVE"},
	}
}

# A5: usr_seller_x order:read ord_0001 (ten_shop_x, CAPTURED) -> ALLOW
test_a5_seller_read_own_tenant_order if {
	authz.allow with input as {
		"user": {"sub": "usr_seller_x", "role": "seller", "tenant_id": "ten_shop_x"},
		"action": "order:read",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CAPTURED"},
	}
}

# A6: usr_seller_y order:read ord_0001 (ten_shop_x, CAPTURED) -> DENY (CROSS_TENANT)
test_a6_seller_read_other_tenant_order_denied if {
	not authz.allow with input as {
		"user": {"sub": "usr_seller_y", "role": "seller", "tenant_id": "ten_shop_y"},
		"action": "order:read",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CAPTURED"},
	}
}

# A7: usr_buyer_a order:refund ord_0001 (CAPTURED) -> DENY (BFLA)
test_a7_buyer_refund_denied if {
	not authz.allow with input as {
		"user": {"sub": "usr_buyer_a", "role": "buyer", "tenant_id": null},
		"action": "order:refund",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CAPTURED"},
	}
}

# A8: usr_op_admin order:refund ord_0001 (CAPTURED) -> ALLOW
test_a8_operator_refund_captured_allowed if {
	authz.allow with input as {
		"user": {"sub": "usr_op_admin", "role": "operator", "tenant_id": "ten_platform"},
		"action": "order:refund",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CAPTURED"},
	}
}

# A9: usr_op_admin order:refund ord_0002 (CREATED) -> DENY (INVALID_STATE)
test_a9_operator_refund_created_denied if {
	not authz.allow with input as {
		"user": {"sub": "usr_op_admin", "role": "operator", "tenant_id": "ten_platform"},
		"action": "order:refund",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CREATED"},
	}
}

# Additional rule tests: order:create & order:pay
test_buyer_create_order_allowed if {
	authz.allow with input as {
		"user": {"sub": "usr_buyer_a", "role": "buyer", "tenant_id": null},
		"action": "order:create",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CREATED"},
	}
}

test_buyer_pay_own_order_allowed if {
	authz.allow with input as {
		"user": {"sub": "usr_buyer_a", "role": "buyer", "tenant_id": null},
		"action": "order:pay",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CREATED"},
	}
}

test_buyer_pay_other_order_denied if {
	not authz.allow with input as {
		"user": {"sub": "usr_buyer_b", "role": "buyer", "tenant_id": null},
		"action": "order:pay",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "ten_shop_x", "state": "CREATED"},
	}
}

test_seller_empty_tenant_denied if {
	not authz.allow with input as {
		"user": {"sub": "usr_seller_x", "role": "seller", "tenant_id": ""},
		"action": "order:read",
		"resource": {"type": "order", "owner_id": "usr_buyer_a", "tenant_id": "", "state": "CREATED"},
	}
}
