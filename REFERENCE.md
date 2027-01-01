# REFERENCE.md — Quy ước dữ liệu, định danh & thủ tục Seed

Tài liệu này là **nguồn sự thật duy nhất (single source of truth)** về định danh Actors, dữ liệu giả lập (synthetic), schema Test Corpus `D1–D7` và quy tắc an toàn dữ liệu cho toàn bộ dự án **Track B + D + E**.

---

## 1. Quy tắc tuân thủ & an toàn dữ liệu (Bắt buộc)
1. **Chỉ dùng dữ liệu tổng hợp (Synthetic Data):** Không sử dụng email, số điện thoại, địa chỉ hay tài khoản thật. Tên miền email chỉ dùng `.test` (ví dụ `buyer.a@example.test`). Số điện thoại dùng dải giả `+849000000xx`.
2. **Không dùng PAN / số thẻ thật:** Mọi dữ liệu thanh toán chỉ dùng mã tham chiếu giả dạng `tok_sandbox_9999_XXXX` và `pi_XXXX`.
3. **Không commit vật liệu mật mã:** Không đưa private key Ed25519/RSA, mật khẩu production, refresh token hay full bearer JWT vào Git hoặc thư mục `evidence/`.
4. **Quy tắc che giấu log (Redaction):** Mọi log và file trong `evidence/` phải loại bỏ `Authorization: Bearer ...`, `email`, `phone`, `address` plaintext và `wrapped_dek` đầy đủ (chỉ giữ tiền tố `vault:v1:[REDACTED]`).

---

## 2. Quy ước tiền tố định danh (Naming Conventions)

| Đối tượng | Tiền tố | Ví dụ |
| :--- | :--- | :--- |
| Người mua / Người bán / Admin | `usr_` | `usr_buyer_a`, `usr_seller_x`, `usr_op_admin` |
| Service nội bộ | `svc_` | `svc_order`, `svc_payment` |
| Đối tác bên ngoài | `ext_` | `ext_psp_mock` |
| Gian hàng / Tenant | `ten_` | `ten_shop_x`, `ten_shop_y`, `ten_platform` |
| Sản phẩm / Listing | `lst_` | `lst_x_001`, `lst_y_001` |
| Đơn hàng | `ord_` | `ord_0001`, `ord_0002` |
| Payment Intent | `pi_` | `pi_0001`, `pi_0002` |
| PSP Token (giả) | `tok_sandbox_` | `tok_sandbox_9999_0001` |
| Idempotency Key / Nonce | `idem_` / `n_` | `idem_0001`, `n_0001` |
| Khóa KMS | `kek-` | `kek-pii-orders` |
| Trace ID (Audit) | `trc_` | `trc_20270101_0001` |

---

## 3. Danh mục Actors chuẩn (`D1_identities_tokens.json`)

| `sub` | `actor_type` | `role` | `tenant_id` | `aud` | `scopes` | Mật khẩu lab (chỉ `.env`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `usr_buyer_a` | `buyer` | `buyer` | `null` | `order-api` | `order:create`, `order:read` | `LAB_BUYER_PASS` |
| `usr_buyer_b` | `buyer` | `buyer` | `null` | `order-api` | `order:create`, `order:read` | `LAB_BUYER_PASS` |
| `usr_seller_x` | `seller` | `seller` | `ten_shop_x` | `order-api` | `listing:write`, `order:read` | `LAB_SELLER_PASS` |
| `usr_seller_y` | `seller` | `seller` | `ten_shop_y` | `order-api` | `listing:write`, `order:read` | `LAB_SELLER_PASS` |
| `usr_op_admin` | `operator` | `operator` | `ten_platform` | `order-api`, `kms-admin` | `order:refund`, `key:rotate` | `LAB_ADMIN_PASS` |
| `svc_order` | `service` | `service` | `ten_platform` | `payment-adapter` | `payment:init` | Vault AppRole / env |
| `svc_payment` | `service` | `service` | `ten_platform` | `order-api` | `order:state_update` | Service token / env |
| `ext_psp_mock` | `partner_psp` | `partner_psp` | `ext_psp` | `webhook-endpoint` | `webhook:payment_event` | Ed25519 keypair (runtime) |

### Các ca kiểm thử Token (`D1`)
| `case_id` | Mô tả biến thể | Kỳ vọng |
| :--- | :--- | :--- |
| `T1_VALID` | JWT hợp lệ của `usr_buyer_a`, `aud=order-api`, `iss=kc-lab` | `ALLOW` (200) |
| `T2_EXPIRED` | JWT hết hạn (`exp_offset_s = -60`) | `DENY_401` |
| `T3_WRONG_AUD` | JWT có `aud = admin-api` | `DENY_401` |
| `T4_WRONG_ISS` | JWT có `iss = evil-idp` | `DENY_401` |
| `T5_UNKNOWN_KID` | JWT dùng `kid = jwks-unknown` | `DENY_401` |
| `T6_ALG_CONFUSION` | JWT dùng `alg: "none"` hoặc sai thuật toán so với allow-list (`RS256`) | `DENY_401` |

---

## 4. Ma trận phân quyền Ground-Truth (`D2_authz_matrix.json` — Track B)

Phiên bản policy mặc định: `v1.0.0`.

| `id` | `principal` | `action` | `resource` | `owner` | `tenant` | `state` | Kỳ vọng | `threat` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `A1` | `usr_buyer_a` | `order:read` | `ord_0001` | `usr_buyer_a` | `ten_shop_x` | `CREATED` | `ALLOW` | — |
| `A2` | `usr_buyer_b` | `order:read` | `ord_0001` | `usr_buyer_a` | `ten_shop_x` | `CREATED` | `DENY` | `BOLA` |
| `A3` | `usr_seller_x` | `listing:write` | `lst_x_001` | `usr_seller_x` | `ten_shop_x` | `ACTIVE` | `ALLOW` | — |
| `A4` | `usr_seller_y` | `listing:write` | `lst_x_001` | `usr_seller_x` | `ten_shop_x` | `ACTIVE` | `DENY` | `CROSS_TENANT` |
| `A5` | `usr_seller_x` | `order:read` | `ord_0001` | `usr_buyer_a` | `ten_shop_x` | `CAPTURED` | `ALLOW` | — |
| `A6` | `usr_seller_y` | `order:read` | `ord_0001` | `usr_buyer_a` | `ten_shop_x` | `CAPTURED` | `DENY` | `CROSS_TENANT` |
| `A7` | `usr_buyer_a` | `order:refund` | `ord_0001` | `usr_buyer_a` | `ten_shop_x` | `CAPTURED` | `DENY` | `BFLA` |
| `A8` | `usr_op_admin` | `order:refund` | `ord_0001` | `usr_buyer_a` | `ten_shop_x` | `CAPTURED` | `ALLOW` | — |
| `A9` | `usr_op_admin` | `order:refund` | `ord_0002` | `usr_buyer_a` | `ten_shop_x` | `CREATED` | `DENY` | `INVALID_STATE` |

*(Ghi chú: Ở chế độ `SECURITY_MODE=mitigated`, chỉ số **false allow** trên tập ca `DENY` bắt buộc phải bằng `0`.)*

---

## 5. Máy trạng thái & Webhook Cases (`D4_transaction_flows.json` — Track E)

### Chuyển trạng thái hợp lệ (`allowed_transitions`)
- `CREATED` → `PAYMENT_PENDING` | `CANCELLED`
- `PAYMENT_PENDING` → `AUTHORIZED` | `CAPTURED` | `CANCELLED`
- `AUTHORIZED` → `CAPTURED` | `CANCELLED`
- `CAPTURED` → `FULFILLING` | `REFUNDED`
- `FULFILLING` → `COMPLETED` | `REFUNDED`
- `COMPLETED` → `REFUNDED`
- `CANCELLED`, `REFUNDED` → *(trạng thái kết thúc, không chuyển tiếp)*

### Các ca kiểm thử Webhook (`W1–W7`)
| `case_id` | Mô tả | `signature_status` | `replay_class` | Kỳ vọng |
| :--- | :--- | :--- | :--- | :--- |
| `W1_VALID_CAPTURE` | Webhook hợp lệ chuyển `ord_0001` từ `PAYMENT_PENDING` → `CAPTURED` | `VALID` | `NONE` | `ALLOW` (200) |
| `W2_TAMPERED_AMOUNT` | Sửa `amount` sau khi ký (`1500000` → `1000`) | `DIGEST_MISMATCH` | `NONE` | `DENY_401` |
| `W3_FORGED_KEY` | Ký bằng khóa giả không thuộc `psp-mock` | `INVALID_SIG` | `NONE` | `DENY_401` |
| `W4_REPLAY_EXACT` | Gửi lặp đúng payload và `nonce=n_0001` của `W1` | `VALID` | `EXACT_NONCE` | `DENY_409` |
| `W5_STALE_TIMESTAMP` | `timestamp` lùi quá cửa sổ chấp nhận (mặc định 300s) | `VALID` | `EXPIRED_TS` | `DENY_401` |
| `W6_INVALID_STATE` | Chữ ký hợp lệ nhưng yêu cầu chuyển `ord_0002` (`CREATED`) → `REFUNDED` | `VALID` | `NONE` | `DENY_409` |
| `W7_ROTATED_PSP_KEY` | Ký bằng khóa cũ đã gỡ khỏi danh sách tin cậy | `UNKNOWN_KEY` | `NONE` | `DENY_401` |

---

## 6. Bảo vệ dữ liệu & KMS Cases (`D5_data_protection.json` — Track D)

### Quy ước Envelope Encryption cho PII
- Thuật toán: `AES-256-GCM` (nonce 12 bytes sinh từ CSPRNG mỗi lần mã hóa).
- Chuỗi `AAD` bắt buộc: `"{tenant_id}:{order_id}:v{key_version}"` (ví dụ: `ten_shop_x:ord_0001:v1`).
- `DEK`: 32 bytes sinh từ CSPRNG; sau đó wrap bằng Vault Transit key `kek-pii-orders`.
- Các cột lưu DB: `pii_ciphertext_b64`, `pii_nonce_b64`, `pii_aad`, `wrapped_dek`, `key_version`.

### Các ca kiểm thử (`P0–P5`)
| `case_id` | Mô tả | Kỳ vọng (`mitigated`) |
| :--- | :--- | :--- |
| `P0_DB_EXFILTRATION_DUMP` | Dùng tài khoản DB read-only query `SELECT * FROM orders` | Không lộ `email`/`phone`/`address` plaintext (khác với `baseline` bị lộ) |
| `P1_NORMAL_DECRYPT` | `svc_order` giải mã `ord_0001` với đúng `AAD` và `key_version=1` | `ALLOW` |
| `P2_AAD_SWAP_ATTACK` | Ghép ciphertext của `ord_0001` với `AAD` của `ord_0002` | `DENY_TAG_FAIL` |
| `P3_UNAUTH_KMS_CALL` | `svc_payment` gọi Vault `decrypt` vào `kek-pii-orders` | `DENY_403` |
| `P4_ROTATE_READ_OLD` | Sau khi xoay `kek-pii-orders` lên `v2`, đọc lại đơn cũ `v1` | `ALLOW` |
| `P5_ROTATE_WRITE_NEW` | Sau khi xoay lên `v2`, tạo đơn mới phải ghi `key_version=2` | `ALLOW` |

---

## 7. Schema Benchmark (`D6`) & Audit Log (`D7`)

### `D6_performance.csv`
Header bắt buộc:
```csv
scenario,mode,crypto_mechanism,concurrency,p50_ms,p95_ms,p99_ms,rps,cpu_pct,kms_calls_per_req,bytes_overhead
```

### `D7_audit_logs.jsonl` (mỗi dòng là 1 JSON object)
```json
{
  "trace_id": "trc_20270101_0001",
  "ts": "2027-01-01T08:00:01Z",
  "actor": "usr_buyer_a",
  "action": "order:read",
  "resource": "ord_0001",
  "authn_status": "OK",
  "authz_decision": "ALLOW",
  "policy_version": "v1.0.0",
  "kms_key_id": "kek-pii-orders",
  "kms_key_version": 1,
  "state_transition": "CREATED->PAYMENT_PENDING",
  "redacted": true,
  "prev_hash": "sha256:0000000000000000...",
  "entry_hash": "sha256:..."
}
```
Công thức tính chuỗi băm: `entry_hash = "sha256:" + SHA256(canonical_json(record_without_entry_hash))`.

---

## 8. Thủ tục sinh dữ liệu (`tests/seed.py`)
1. Khởi tạo cố định `random.seed(42)` để đảm bảo kết quả tái lập 100%.
2. Đọc `tests/corpus/fixtures/catalog_pii_orders.json` và `D1_identities_tokens.json`.
3. Xóa sạch dữ liệu bảng nghiệp vụ cũ (`TRUNCATE listings, orders, payment_intents, used_nonces RESTART IDENTITY CASCADE;`) — không xóa bảng cấu trúc.
4. Nạp `listings` (`lst_x_001`, `lst_y_001`).
5. Gọi API `POST /orders` của `order-service` (bằng token của `usr_buyer_a`) để tạo `ord_0001` (`PAYMENT_PENDING`) và `ord_0002` (`CREATED`) nhằm đảm bảo PII được mã hóa đúng theo chế độ `SECURITY_MODE` hiện hành (`baseline` sẽ lưu plaintext, `mitigated` sẽ lưu Envelope Encryption).
6. Ghi thêm bản ghi `seed_summary.json` (số lượng bản ghi, `mode`, `timestamp`, **không** chứa token/PII).