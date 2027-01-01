# PLAN.md — Kế hoạch triển khai chi tiết (6 giai đoạn)

Dự án: **Cryptographic Trust Architecture for Online Marketplace (Track B + D + E)**  
Môn: **NT219 / NT2205 — Capstone Project 17**  
Tài liệu tham chiếu bắt buộc: `STRUCT.md` (cây thư mục) & `REFERENCE.md` (định danh, corpus D1–D7, quy tắc redaction).

> **Nguyên tắc giao việc cho Coding Agent:**
> 1. **KHÔNG** thực hiện tất cả các giai đoạn trong một lần. Hoàn thành xong **Giai đoạn N**, chạy lệnh nghiệm thu và xác nhận đạt **100% Acceptance Criteria** mới chuyển sang **Giai đoạn N+1**.
> 2. Mọi thông tin bí mật (mật khẩu lab, Vault token, Ed25519 private key) chỉ nạp qua `.env` hoặc sinh tạm lúc chạy container, **tuyệt đối không commit vào Git**.
> 3. Chế độ bảo mật chỉ chuyển bằng biến môi trường **`SECURITY_MODE=baseline|mitigated`** khi khởi động service, **không** dùng HTTP header để bật/tắt bảo mật.
> 4. **Fail-closed:** ở `mitigated`, OPA hoặc Vault lỗi/timeout thì từ chối request (`503`), không ghi plaintext.
> 5. Định nghĩa **baseline**: tắt OPA, mã hóa PII, RFC 9421, nonce cache và kiểm tra state ở luồng webhook. Xác thực JWT và service token vẫn bật.

---

## Tổng quan 6 Giai đoạn

| Giai đoạn | Tên giai đoạn | Thành phần chính | Bằng chứng hoàn thành |
| :--- | :--- | :--- | :--- |
| **Giai đoạn 1** | Nền tảng dự án, Corpus D1–D5 & Hạ tầng Docker | `.env.example`, `docker-compose.yml`, `keycloak`, `envoy`, `vault`, `postgres`, `tests/corpus/*` | 5 container hạ tầng `healthy`, lấy được JWT hợp lệ từ Keycloak, Vault tạo xong `kek-pii-orders` |
| **Giai đoạn 2** | Chính sách phân quyền OPA (Track B Policy Plane) | `policies/authz.rego`, `policies/authz_test.rego`, container `opa` | `opa test` pass toàn bộ `A1–A9` từ `D2_authz_matrix.json` |
| **Giai đoạn 3** | Service `order-service` (Track B + Track D + State Machine) | `services/order-service/*` (`Dockerfile`, `auth`, `policy_client`, `crypto_envelope`, `state_machine`, `audit`, `routes`) | Tạo/đọc đơn ở cả `baseline` (plaintext, không OPA) và `mitigated` (AEAD + Envelope + OPA) |
| **Giai đoạn 4** | Services `payment-adapter` & `psp-mock` (Track E) | `services/psp-mock/*`, `services/payment-adapter/*`, volume khóa Ed25519 | Webhook hợp lệ `200 OK`; giả mạo/sửa tiền/replay/sai state bị chặn ở `mitigated` |
| **Giai đoạn 5** | Bộ dữ liệu Seed, Kiểm thử bảo mật (`D1, D2, D4, D5, D7`) | `tests/seed.py`, `tests/helpers.py`, `tests/security_tests/*` | Lưu được bằng chứng `evidence/baseline/` (thấy lỗ hổng) và `evidence/mitigated/` (`false allow = 0`) |
| **Giai đoạn 6** | Benchmark (`D6`), Audit Verification & Đóng gói | `tests/benchmarks/bench_runner.py`, `Makefile`, `README.md`, `evidence/` | Đủ `D6_performance.csv` (đủ cột), `D7_audit_logs.jsonl` (đã redact, hash-chain hợp lệ) |

---

## GIAI ĐOẠN 1: Nền tảng dự án, Test Corpus & Hạ tầng Docker

### 1.1. Mục tiêu
Khởi tạo khung thư mục theo `STRUCT.md`, các file cấu hình nền tảng và 4 container hạ tầng (`postgres`, `vault`, `keycloak`, `envoy`) cùng bộ file JSON corpus (`D1`, `D2`, `D4`, `D5`, `fixtures`).

### 1.2. Các file cần tạo

| File | Chi tiết nội dung / Input / Output / Logic |
| :--- | :--- |
| `.gitignore` | Chặn `.env`, `*.pem`, `*.key`, `runtime/`, `__pycache__/`, `.pytest_cache/`. |
| `.env.example` | Khai báo: `SECURITY_MODE=mitigated`, `DEK_CACHE_TTL=60`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB=marketplace`, `DATABASE_URL`, `VAULT_ADDR=http://vault:8200`, `VAULT_ROOT_TOKEN`, `VAULT_SVC_ORDER_TOKEN`, `VAULT_SVC_PAYMENT_TOKEN`, `KC_HOSTNAME=http://localhost:8080`, `KC_ISSUER=http://localhost:8080/realms/marketplace`, `LAB_BUYER_PASS`, `LAB_SELLER_PASS`, `LAB_ADMIN_PASS`.<br/>Bổ sung: `OPA_URL=http://opa:8181`, `KC_JWKS_URL=http://keycloak:8080/realms/marketplace/protocol/openid-connect/certs`, `RO_DUMP_PASSWORD`, `VAULT_DEV_ROOT_TOKEN_ID=${VAULT_ROOT_TOKEN}`.<br/>Bổ sung: `KC_SVC_ORDER_SECRET`, `KC_SVC_PAYMENT_SECRET`, `PAYMENT_ADAPTER_URL=http://payment-adapter:8002`. |
| `tests/corpus/D1_identities_tokens.json` | Copy đúng danh mục 8 `principals` và `token_test_cases` (`T1–T6`) từ `REFERENCE.md`. |
| `tests/corpus/D2_authz_matrix.json` | Copy đúng `policy_version: "v1.0.0"` và 9 ca `A1–A9` từ `REFERENCE.md`. |
| `tests/corpus/D4_transaction_flows.json` | Khai báo `allowed_transitions` và 7 ca `W1–W7` từ `REFERENCE.md`. |
| `tests/corpus/D5_data_protection.json` | Khai báo `keys_metadata` và 6 ca `P0–P5` từ `REFERENCE.md`. |
| `tests/corpus/fixtures/catalog_pii_orders.json` | Dữ liệu mẫu synthetic: `lst_x_001`, `lst_y_001`, PII của `usr_buyer_a`/`usr_buyer_b` (`.test`, `+849000000xx`), đơn mẫu `ord_0001`, `ord_0002`. |
| `infra/postgres/init.sql` | Tạo 5 bảng:<br/>1. `listings(listing_id PK, seller_id, tenant_id, title, price, currency, status)`<br/>2. `orders(order_id PK, buyer_id, seller_id, tenant_id, listing_id, amount, currency, state, pii_plaintext_json NULL, pii_ciphertext_b64 NULL, pii_nonce_b64 NULL, pii_aad NULL, wrapped_dek NULL, key_version INT NULL, created_at)`<br/>3. `payment_intents(payment_intent_id PK, order_id FK, psp_token, amount, currency, idempotency_key UNIQUE, status, created_at)`<br/>4. `used_nonces(nonce PK, key_id, status, received_at, expires_at)` với `status` là `processing` hoặc `done`<br/>5. `audit_logs(id BIGSERIAL PK, trace_id, ts, actor, action, resource, authn_status, authz_decision, policy_version, kms_key_id, kms_key_version, state_transition, redacted BOOL, prev_hash, entry_hash)`<br/>• Tạo thêm user DB read-only `ro_dump` chỉ có quyền `SELECT` trên `orders` để chạy test `P0_DB_EXFILTRATION_DUMP`.<br/>• `order_id` sinh dạng `ord_%04d` từ sequence thuộc cột của bảng `orders` để `RESTART IDENTITY` đặt lại được.<br/>• Trigger chặn `UPDATE`/`DELETE` trên `audit_logs` (append-only). |
| `infra/vault/init-vault.sh` | Chạy sau khi Vault healthy: bật `transit` engine, tạo key `kek-pii-orders` (`type=aes256-gcm96`, `exportable=false`). Tạo 2 policy riêng:<br/>• `svc-order-policy`: chỉ được `update` trên `transit/encrypt/kek-pii-orders` và `transit/decrypt/kek-pii-orders`.<br/>• `svc-payment-policy`: **không** có quyền trên `kek-pii-orders` (chỉ có quyền đọc path rỗng/khác) để test `P3_UNAUTH_KMS_CALL` trả `403`.<br/>• Vault chạy **dev mode**. Sau khi healthy, chạy bằng `docker compose exec vault sh /vault/init-vault.sh` (không thêm container). Script tạo 2 token với ID đúng bằng `VAULT_SVC_ORDER_TOKEN`, `VAULT_SVC_PAYMENT_TOKEN`.<br/>• Dev mode restart là mất KEK: phải chạy lại script và seed lại. |
| `infra/keycloak/realm-marketplace.json` | Realm `marketplace`. Tạo 5 user (`usr_buyer_a`, `usr_buyer_b`, `usr_seller_x`, `usr_seller_y`, `usr_op_admin`), các client: `cli-tester` (public, direct access/auth code cho lab), `svc-order` & `svc-payment` (confidential, `client_credentials` để `svc_payment` gọi `order-service`). Thêm **Protocol Mapper** đưa `tenant_id`, `role`, `aud` (`order-api`) vào JWT access token.<br/>`svc-payment` có client scope `order:state_update` và mapper `aud=order-api`.<br/>`svc-order` có scope `payment:init` và mapper `aud=payment-adapter`. |
| `infra/envoy/envoy.yaml` | Lắng nghe cổng `8000`. Dùng HTTP filter `jwt_authn` lấy JWKS từ `http://keycloak:8080/realms/marketplace/protocol/openid-connect/certs` nhưng giữ `issuer` khớp `KC_ISSUER` (`http://localhost:8080/realms/marketplace`). Định tuyến:<br/>• `/orders*`, `/listings*` → `order-service:8001` (bắt buộc JWT)<br/>• `/payments*` không mở ra ngoài, chỉ `order-service` gọi nội bộ<br/>• `/webhooks/psp` → `payment-adapter:8002` (cho qua JWT filter để `payment-adapter` tự xác thực RFC 9421). |
| `docker-compose.yml` | Khai báo mạng nội bộ `marketplace-net`, volumes `pgdata`, `psp-keys`, và 8 container (`postgres`, `vault`, `keycloak`, `opa`, `envoy`, `order-service`, `payment-adapter`, `psp-mock`) kèm `healthcheck` và `depends_on: condition: service_healthy`. Trong Giai đoạn 1 chỉ cần dựng chạy trước 4 service hạ tầng. |

### 1.3. Lưu ý kỹ thuật bắt buộc
* **Tránh lỗi lệch `iss` của Keycloak:** Ghim một tag Keycloak 26.x, đặt cố định `KC_HOSTNAME` (không dùng `KC_HOSTNAME_URL` đã bị bỏ) / `KC_ISSUER` thống nhất giữa `keycloak`, `envoy` và `order-service`. `pytest` ngoài host và `envoy` trong Docker đều kiểm tra cùng một chuỗi `iss`.
* **Vault Token tách biệt:** Tuyệt đối không truyền `VAULT_ROOT_TOKEN` vào `order-service` hoặc `payment-adapter`.

### 1.4. Tiêu chí & Bằng chứng nghiệm thu Giai đoạn 1
- [ ] `docker compose up -d postgres vault keycloak envoy` → tất cả container ở trạng thái `Up (healthy)` (hoặc `Up` không restart).
- [ ] `psql` kết nối được `marketplace`, thấy đủ 5 bảng và user `ro_dump`.
- [ ] `vault status` báo OK; gọi API `transit/decrypt/kek-pii-orders` bằng `VAULT_SVC_PAYMENT_TOKEN` trả về **`403 Forbidden`**.
- [ ] Dùng `curl` lấy token của `usr_buyer_a` từ Keycloak, decode JWT thấy đủ `sub`, `role`, `tenant_id`, `aud: "order-api"`, `iss` khớp `envoy.yaml`.

---

## GIAI ĐOẠN 2: Policy Engine — OPA (Track B Policy Plane)

### 2.1. Mục tiêu
Viết và kiểm thử đơn vị toàn bộ luật phân quyền RBAC/ABAC/Tenant/Object/State bằng Rego trên `opa` trước khi ghép vào microservice.

### 2.2. Các file cần tạo

| File | Chi tiết nội dung / Input / Output / Logic |
| :--- | :--- |
| `policies/authz.rego` | Package `authz`. Mặc định `default allow = false`. Đầu vào `input` gồm `{user: {sub, role, tenant_id}, action, resource: {type, owner_id, tenant_id, state}}`.<br/>Các luật `allow`:<br/>1. `action == "order:read"` và `user.role == "buyer"` và `resource.owner_id == user.sub`.<br/>2. `action == "order:create"` và `user.role == "buyer"`.<br/>3. `action == "listing:write"` và `user.role == "seller"` và `resource.tenant_id == user.tenant_id`.<br/>4. `action == "order:read"` và `user.role == "seller"` và `resource.tenant_id == user.tenant_id`.<br/>5. `action == "order:refund"` và `user.role == "operator"` và `resource.state in {"CAPTURED", "FULFILLING", "COMPLETED"}`.<br/>Xuất thêm `policy_version := "v1.0.0"`.<br/>6. `action == "order:pay"` và `user.role == "buyer"` và `resource.owner_id == user.sub` (thêm unit test riêng). |
| `policies/authz_test.rego` | Viết unit test đối chiếu toàn bộ 9 ca `A1–A9` trong `D2_authz_matrix.json`. |

### 2.3. Tiêu chí & Bằng chứng nghiệm thu Giai đoạn 2
- [ ] Chạy `opa test ./policies -v` → **PASS 9/9** (không có ca lỗi).
- [ ] `docker compose up -d opa` → gọi `POST http://localhost:8181/v1/data/authz/allow` với payload giả lập `A2` (`usr_buyer_b` đọc đơn `usr_buyer_a`) trả về `{"result": false}`.

---

## GIAI ĐOẠN 3: Microservice `order-service` (Track B + Track D + State Machine)

### 3.1. Mục tiêu
Xây dựng service nghiệp vụ trung tâm quản lý listing, đơn hàng, mã hóa PII bằng Envelope Encryption (Vault Transit), máy trạng thái và ghi audit log chống chỉnh sửa.

### 3.2. Các file cần tạo (`services/order-service/`)

| File | Chi tiết nội dung / Input / Output / Logic |
| :--- | :--- |
| `Dockerfile` | Base `python:3.11-slim`, cài `requirements.txt`, chạy `uvicorn app.main:app --host 0.0.0.0 --port 8001`. |
| `requirements.txt` | `fastapi`, `uvicorn[standard]`, `httpx`, `psycopg[binary]`, `cryptography`, `pydantic`, `pyjwt[crypto]`. |
| `app/config.py` | Đọc `SECURITY_MODE`, `DEK_CACHE_TTL` (giây; `0` = tắt cache gọi Vault mỗi request), `OPA_URL`, `VAULT_ADDR`, `VAULT_SVC_ORDER_TOKEN`, `DATABASE_URL`, `KC_JWKS_URL`, `KC_ISSUER`. |
| `app/auth.py` | Fetch & cache JWKS từ Keycloak. Verify JWT với **allow-list thuật toán (`["RS256"]`)**, bắt buộc kiểm tra `iss`, `aud="order-api"`, `exp`, `kid`. Từ chối `alg: "none"` hoặc chữ ký sai (`401`). |
| `app/policy_client.py` | Hàm `check_authz(user, action, resource) -> bool`. Nếu `SECURITY_MODE == "baseline"`: trả về `True` (mô phỏng lỗ hổng chỉ tin Gateway). Nếu `mitigated`: gọi `OPA_URL/v1/data/authz/allow`. |
| `app/crypto_envelope.py` | • Nếu `baseline`: không mã hóa, trả JSON plaintext.<br/>• Nếu `mitigated`:<br/>  1. Sinh `DEK` 32 bytes từ `os.urandom(32)` và `nonce` 12 bytes.<br/>  2. Wrap `DEK` qua Vault `POST /v1/transit/encrypt/kek-pii-orders` (tăng biến đếm `kms_calls_counter`), lấy `key_version` từ tiền tố `vault:vN:`.<br/>  3. Gắn `AAD = f"{tenant_id}:{order_id}:v{key_version}"`.<br/>  4. Mã hóa PII bằng `AESGCM(dek).encrypt(nonce, plaintext, aad)`.<br/>  5. Khi giải mã: kiểm tra cache DEK theo `(wrapped_dek, key_version)` trong bộ nhớ nếu `DEK_CACHE_TTL > 0`; miss thì gọi Vault `decrypt`.<br/>  6. Expose counter `kms_calls_counter` qua `/metrics/internal` để benchmark `D6`. |
| `app/state_machine.py` | Kiểm tra chuyển trạng thái theo đúng bảng `allowed_transitions` trong `REFERENCE.md`. Ném lỗi `409 Conflict` nếu sai. |
| `app/audit.py` | Hàm `write_audit(...)`: che `email`, `phone`, `address`, `Bearer ...`, `wrapped_dek`. Đọc `entry_hash` dòng cuối trong `audit_logs`, tính `entry_hash = "sha256:" + SHA256(canonical_json(row_without_entry_hash))` với `sort_keys=True, separators=(",", ":")`, rồi `INSERT` vào `audit_logs`.<br/>`payment-adapter/app/audit.py` là bản riêng nhưng cùng canonical JSON và cùng khóa advisory lock. Đọc hash cuối và `INSERT` trong cùng transaction có `pg_advisory_xact_lock` để chuỗi không rẽ nhánh. |
| `app/db.py` | Pool kết nối Postgres, các hàm CRUD cho `listings`, `orders`. |
| `app/routes.py` | • `GET /health` → `200 OK`<br/>• `PATCH /listings/{id}` → kiểm tra OPA (`listing:write`)<br/>• `POST /orders` → tạo đơn, mã hóa PII theo `SECURITY_MODE`, trạng thái `CREATED`<br/>• `GET /orders/{id}` → kiểm tra OPA (`order:read`), giải mã PII và trả về<br/>• `POST /orders/{id}/refund` → kiểm tra OPA (`order:refund`) + state machine<br/>• `POST /internal/orders/{id}/state` → chỉ chấp nhận service token của `svc_payment` (`scope=order:state_update`), kiểm tra `state_machine` và cập nhật trạng thái<br/>• `GET /metrics/internal` → trả `kms_calls_total` cho benchmark.<br/>• `POST /orders`: `buyer_id` lấy từ JWT `sub`; `amount`, `currency`, `seller_id`, `tenant_id` lấy từ `listings`, không nhận từ client.<br/>• Input `resource` gửi OPA luôn nạp từ DB.<br/>• `POST /orders/{id}/pay` (JWT người mua): OPA `order:pay`, state phải là `CREATED`, gọi `payment-adapter /payments/init` bằng token `svc_order` (`client_credentials`) với `amount`, `currency` từ DB; thành công thì chuyển `PAYMENT_PENDING`.<br/>• `/internal/*`: kiểm tra `azp=svc-payment` và `scope=order:state_update`. Cập nhật lại đúng state hiện tại với cùng `payment_intent_id` trả `200` (chỉ dùng khi retry).<br/>• `baseline`: endpoint `/internal/orders/{id}/state` bỏ qua `state_machine`.<br/>• Không publish cổng `8001` ra host. |
| `app/main.py` | Khởi tạo FastAPI, middleware sinh `trace_id` (`trc_...`), đăng ký router. |

### 3.3. Tiêu chí & Bằng chứng nghiệm thu Giai đoạn 3
- [ ] `docker compose up -d --build order-service` → `/health` trả `200`.
- [ ] Ở `SECURITY_MODE=mitigated`: tạo đơn `ord_0001` xong, query thẳng `orders` trong Postgres thấy `pii_plaintext_json IS NULL`, có `pii_ciphertext_b64`, `pii_nonce_b64`, `wrapped_dek`, `key_version=1`.
- [ ] `usr_buyer_b` gọi `GET /orders/ord_0001` qua `envoy` trả về **`403 Forbidden`**.
- [ ] Gọi Vault xoay vòng `kek-pii-orders` sang `v2`, đọc lại `ord_0001` (`v1`) vẫn giải mã thành công; tạo đơn mới ghi `key_version=2`.

---

## GIAI ĐOẠN 4: Microservices `psp-mock` & `payment-adapter` (Track E)

### 4.1. Mục tiêu
Xây dựng luồng thanh toán giả lập và webhook ký số chuẩn **RFC 9421 (HTTP Message Signatures) + RFC 9530 (Content-Digest)** sử dụng khóa **Ed25519**, chống replay và kiểm tra máy trạng thái đơn hàng.

### 4.2. Quản lý khóa dùng chung (Volume `psp-keys`)
* Khi `psp-mock` khởi động lần đầu: sinh 2 cặp khóa Ed25519 (`psp-webhook-key-01` hợp lệ, `psp-old-key-00` giả lập khóa cũ đã gỡ). Lưu private key trong thư mục nội bộ của `psp-mock`; xuất **chỉ public key** (`psp-webhook-key-01.pub`) vào volume dùng chung để `payment-adapter` đọc dạng read-only (`:ro`).

### 4.3. Các file cần tạo

| Service / File | Chi tiết nội dung / Input / Output / Logic |
| :--- | :--- |
| `services/psp-mock/Dockerfile` & `requirements.txt` | Python 3.11-slim, cài `fastapi`, `uvicorn`, `httpx`, `cryptography`, `pydantic`. Cổng `8003`. |
| `services/psp-mock/app/signer.py` | Tính `Content-Digest: sha-256=:<base64>:` từ raw body bytes (RFC 9530). Tạo chuỗi signature base chuẩn RFC 9421 gồm `("@method", "@target-uri", "content-digest", "x-webhook-timestamp", "x-webhook-nonce")` và ký bằng **Ed25519**. Xuất headers `Content-Digest`, `Signature-Input`, `Signature`, `X-Webhook-Timestamp`, `X-Webhook-Nonce`. |
| `services/psp-mock/app/routes.py` | • `GET /health`<br/>• `POST /intents`: nhận `{order_id, amount, currency}`, trả `{payment_intent_id, psp_token: "tok_sandbox_9999_..."}`.<br/>• `POST /simulate/webhook`: nhận `{case_id, target_url, payload}` hỗ trợ đúng 6 biến thể: `VALID`, `TAMPERED_AMOUNT` (ký xong mới đổi `amount=1000`), `INVALID_SIG` (ký bằng khóa lạ), `REPLAY_EXACT` (gửi lặp nguyên headers/body cũ), `EXPIRED_TS` (`timestamp` lùi 600s), `ROTATED_KEY` (ký bằng `psp-old-key-00`). |
| `services/payment-adapter/Dockerfile` & `requirements.txt` | Python 3.11-slim, cài `fastapi`, `uvicorn`, `httpx`, `psycopg[binary]`, `cryptography`, `pydantic`. Cổng `8002`.<br/>Thêm `pyjwt[crypto]` để xác minh service token. |
| `services/payment-adapter/app/rfc9421.py` | Xác minh `Content-Digest` khớp SHA-256 raw body; kiểm tra `X-Webhook-Timestamp` nằm trong cửa sổ `±300s`; xác minh chữ ký Ed25519 trên signature base RFC 9421 bằng public key tương ứng `keyid`. Trả `401` nếu bất kỳ bước nào sai.<br/>`keyid` phải thuộc allow-list. `@target-uri` dựng từ biến cố định `WEBHOOK_TARGET_URI` giống hệt bên ký, không lấy từ header `Host`. |
| `services/payment-adapter/app/replay.py` | Kiểm tra & chèn `nonce` vào bảng `used_nonces` (transaction atomic). Nếu `nonce` đã tồn tại (UniqueViolation) → trả `409 Conflict`.<br/>Chèn nonce với `status=processing`, đổi `done` sau khi cập nhật đơn thành công. Nếu xử lý lỗi thì xóa nonce để PSP gửi lại được. `processing` quá 60s được phép xử lý lại. |
| `services/payment-adapter/app/routes.py` | • `GET /health`<br/>• `POST /payments/init`: gọi `psp-mock /intents`, lưu `payment_intents`.<br/>• `POST /webhooks/psp`:<br/>  - Nếu `SECURITY_MODE=baseline`: bỏ qua RFC 9421 và replay cache, gọi thẳng `order-service` cập nhật trạng thái.<br/>  - Nếu `SECURITY_MODE=mitigated`: chạy tuần tự `verify_rfc9421()` → `check_and_store_nonce()` → lấy service JWT (`client_credentials` của `svc_payment`) gọi `order-service /internal/orders/{id}/state` → ghi `audit_logs`.<br/>• `/payments/init`: chỉ nhận token `svc_order` (`aud=payment-adapter`, scope `payment:init`), body `{order_id, amount, currency}`.<br/>• Webhook ở `mitigated`: sau khi xác minh chữ ký, đối chiếu `payment_intent_id`, `order_id`, `amount`, `currency` với `payment_intents`; lệch → `422`. |

### 4.4. Tiêu chí & Bằng chứng nghiệm thu Giai đoạn 4
- [ ] `docker compose up -d --build psp-mock payment-adapter` → cả hai `/health` trả `200`.
- [ ] Tạo đơn thử bằng `POST /orders` rồi `POST /orders/{id}/pay` → đơn ở `PAYMENT_PENDING`; `usr_buyer_b` pay đơn của `usr_buyer_a` → `403`.
- [ ] Ở `mitigated`: gọi `psp-mock /simulate/webhook` với `VALID` → `200 OK`, đơn hàng chuyển `PAYMENT_PENDING → CAPTURED`.
- [ ] Gọi `TAMPERED_AMOUNT`, `INVALID_SIG`, `EXPIRED_TS`, `ROTATED_KEY` → `401 Unauthorized`.
- [ ] Gọi `REPLAY_EXACT` và `W6_INVALID_STATE` → `409 Conflict`.

---

## GIAI ĐOẠN 5: Seed dữ liệu & Bộ kiểm thử bảo mật tự động (`D1, D2, D4, D5, D7`)

### 5.1. Mục tiêu
Tự động hóa việc nạp dữ liệu tái lập được và chạy toàn bộ bộ kiểm thử `pytest` ở **cả hai chế độ** `baseline` và `mitigated` để xuất bằng chứng đối chứng.

### 5.2. Các file cần tạo

| File | Chi tiết nội dung / Input / Output / Logic |
| :--- | :--- |
| `tests/helpers.py` | Hàm lấy JWT từ Keycloak (`get_token(sub)`), hàm tạo JWT lỗi (`make_forged_jwt(case_id)` cho `T2–T6` gồm cả `alg: "none"`), hàm in bảng kết quả có màu bằng thư viện `rich`.<br/>`T2`–`T4` phải được ký hợp lệ để chỉ sai đúng một thuộc tính: dùng token thật sống ngắn (`T2`), client test có `aud=admin-api` (`T3`), realm test thứ hai (`T4`). `kc-lab`, `jwks-v1` trong corpus là bí danh, helper ánh xạ sang issuer và `kid` thật. |
| `tests/seed.py` | Đặt `random.seed(42)`. Đọc `fixtures/catalog_pii_orders.json`, truncate bảng nghiệp vụ, insert `listings`, gọi `POST /orders` qua `envoy` tạo `ord_0001` (rồi gọi `POST /orders/ord_0001/pay` để chuyển sang `PAYMENT_PENDING`) và `ord_0002` (`CREATED`). Xuất `evidence/seed_summary.json` (không chứa PII/token).<br/>Sau `/orders/ord_0001/pay`, chèn trực tiếp intent `pi_0002` cho `ord_0002` (giữ `CREATED`) để `W6` đi tới bước kiểm tra state và trả `409`. Test dùng `payment_intent_id` đọc từ DB. |
| `tests/security_tests/test_d1_tokens.py` | Chạy `T1–T6` qua `envoy` → kỳ vọng `T1=200`, `T2–T6=401`. |
| `tests/security_tests/test_d2_authz.py` | Đọc `D2_authz_matrix.json`, chạy `A1–A9` → tính **false allow** và **false deny**. (Bắt buộc ở `mitigated`: `false allow == 0`).<br/>Trước mỗi ca, fixture đặt `state` của đơn trong DB đúng theo cột `state` (chỉ dùng trong test), vì `A8` làm đổi trạng thái. |
| `tests/security_tests/test_d4_webhooks.py` | Đọc `D4_transaction_flows.json`, gọi `psp-mock /simulate/webhook` cho `W1–W7` → khẳng định đúng HTTP status kỳ vọng. |
| `tests/security_tests/test_d5_data_kms.py` | Chạy `P0` (dump `orders` bằng user `ro_dump`), `P1` (decrypt đúng), `P2` (tráo AAD báo tag fail), `P3` (dùng `VAULT_SVC_PAYMENT_TOKEN` gọi Vault trả `403`), `P4–P5` (xoay vòng Vault lên `v2`, đọc lại đơn cũ `v1` & ghi đơn mới `v2`). |
| `tests/security_tests/test_d7_audit.py` | Quét toàn bộ `audit_logs` khẳng định không chứa `"Bearer "`, `"buyer.a@example.test"`, `"+84900000001"`. Chạy hàm kiểm chứng chuỗi băm `prev_hash -> entry_hash`; sau đó mô phỏng sửa 1 dòng trên bản sao in-memory để chứng minh bộ kiểm tra phát hiện tamper. |

Mỗi test đọc `SECURITY_MODE` để chọn kỳ vọng: `baseline` khẳng định lỗ hổng xảy ra, `mitigated` khẳng định bị chặn. Thêm ca dừng `opa`/`vault` để kiểm tra fail-closed.

### 5.3. Tiêu chí & Bằng chứng nghiệm thu Giai đoạn 5
- [ ] Chạy `SECURITY_MODE=baseline`: lưu output vào `evidence/baseline/pytest_report.txt` — chứng minh **các lỗ hổng thực sự xảy ra** (`A2/A4/A6` lộ `200`, `P0` lộ email plaintext, `W2/W4` được chấp nhận `200`).
- [ ] Chạy `SECURITY_MODE=mitigated`: lưu output vào `evidence/mitigated/pytest_report.txt` — **PASS 100%**, **`false allow = 0`**, không lọt bí mật trong `audit_logs`.

---

## GIAI ĐOẠN 6: Benchmark (`D6`), Audit Export & Đóng gói Repo

### 6.1. Mục tiêu
Đo đạc định lượng chi phí hiệu năng của từng cơ chế bảo mật, xuất file `D6_performance.csv` và `D7_audit_logs.jsonl` đã redact, và hoàn thiện tài liệu chạy nhanh.

### 6.2. Các file cần tạo

| File | Chi tiết nội dung / Input / Output / Logic |
| :--- | :--- |
| `tests/benchmarks/bench_runner.py` | Dùng `asyncio` + `httpx.AsyncClient` chạy tải ở mức `concurrency=20` và `50` (ví dụ 500 request/kịch bản) cho 6 kịch bản:<br/>1. `track_b_order_read` (`baseline`: gateway_only vs `mitigated`: gateway_plus_opa)<br/>2. `track_d_pii_read` (`mitigated`: `DEK_CACHE_TTL=0` vault_per_request vs `DEK_CACHE_TTL=60` cached_dek_ttl60s)<br/>3. `track_e_webhook` (`baseline`: unsigned vs `mitigated`: rfc9421_plus_replay)<br/>Thu thập: `p50_ms`, `p95_ms`, `p99_ms`, `rps`, `bytes_overhead`, `kms_calls_per_req` (tính từ delta `/metrics/internal`), `cpu_pct` (lấy từ `docker stats --no-stream`). Xuất ra `evidence/benchmarks/D6_performance.csv`.<br/>Để tách chi phí: thêm biến môi trường chỉ dùng cho benchmark `OPA_ENABLED`, `ENCRYPTION_ENABLED` (mặc định theo `SECURITY_MODE`). So sánh OPA thì giữ nguyên mã hóa.<br/>Có warm-up, chạy mỗi kịch bản 3 lần lấy trung vị, lấy mẫu `docker stats` trong lúc đang tải. Mỗi request webhook dùng đơn và nonce mới. |
| `Makefile` | Các target ngắn gọn: `up`, `down`, `seed`, `test-baseline`, `test-mitigated`, `bench`, `export-audit`, `clean`.<br/>`test-baseline`/`test-mitigated` tự recreate service, chạy `init-vault.sh` nếu cần và seed lại.<br/>Trước mỗi lượt test, restart `vault` rồi chạy `init-vault.sh` để KEK về `v1` (cần cho `P1`, `P4`, `P5`). |
| `README.md` | Hướng dẫn 5 bước chạy lại toàn bộ thí nghiệm trên máy mới và tóm tắt mapping kết quả với các mục của đồ án. |

### 6.3. Tiêu chí & Bằng chứng nghiệm thu Giai đoạn 6
- [ ] `evidence/benchmarks/D6_performance.csv` tồn tại, đủ 11 cột chuẩn theo `REFERENCE.md` và có đủ dữ liệu so sánh `baseline` vs `mitigated` (bao gồm cả so sánh Vault per-request vs cached DEK).
- [ ] `evidence/audit/D7_audit_logs.jsonl` tồn tại, pass bài kiểm tra redaction và hash-chain integrity.
- [ ] Kiểm tra `git status` đảm bảo không commit `.env`, private key, full JWT hay dữ liệu PII thô.