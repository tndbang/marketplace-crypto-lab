package authz

import rego.v1

policy_version := "v1.0.0"

default allow := false

# 1. Buyer can read their own order
allow if {
	input.action == "order:read"
	input.user.role == "buyer"
	input.resource.owner_id == input.user.sub
	input.user.sub != ""
}

# 2. Buyer can create an order
allow if {
	input.action == "order:create"
	input.user.role == "buyer"
}

# 3. Seller can write listings within their own tenant
allow if {
	input.action == "listing:write"
	input.user.role == "seller"
	input.user.tenant_id != null
	input.user.tenant_id != ""
	input.resource.tenant_id == input.user.tenant_id
}

# 4. Seller can read orders within their own tenant
allow if {
	input.action == "order:read"
	input.user.role == "seller"
	input.user.tenant_id != null
	input.user.tenant_id != ""
	input.resource.tenant_id == input.user.tenant_id
}

# 5. Operator can refund orders in refundable states
allow if {
	input.action == "order:refund"
	input.user.role == "operator"
	input.resource.state in {"CAPTURED", "FULFILLING", "COMPLETED"}
}

# 6. Buyer can pay their own order
allow if {
	input.action == "order:pay"
	input.user.role == "buyer"
	input.resource.owner_id == input.user.sub
	input.user.sub != ""
}
