# SELF_EVALUATION.md — Tự đánh giá mức độ hoàn thiện đồ án

**Đề tài:** NT219 / NT2205 — Topic 17: *Cryptographic Trust Architecture for Online Marketplace & E-Commerce Systems*  
**Phạm vi triển khai:** Track B (Object/Tenant Access) + Track D (Data Protection & KMS) + Track E (Signed Transaction/Webhook) + D7 (Audit Evidence)  
**Tài liệu đối chiếu:** `PLAN.md`, `REFERENCE.md`, `STRUCT.md` và *Topic_17_Cryptographic_Trust_Architecture_Online_Marketplace_Revised.pdf*.

---

## 1. Tổng kết mức độ hoàn thiện theo `PLAN.md` (6/6 Giai đoạn)

| Giai đoạn | Hạng mục chính | Trạng thái | Bằng chứng nghiệm thu thực tế |
| :--- | :--- | :--- | :--- |
| **Giai đoạn 1** | Nền tảng, Corpus `D1–D5`, Hạ tầng (`postgres`, `vault`, `keycloak`, `envoy`) | **100% Hoàn thành** | 4 container `healthy`; đủ 5 bảng + role `ro_dump`; Vault bật `transit`, tạo `kek-pii-orders` (`v1`), `VAULT_SVC_PAYMENT_TOKEN` bị **`403`**; Keycloak cấp JWT đủ `sub`, `role`, `tenant_id`, `aud="order-api"`, `iss` khớp `envoy.yaml`. |
| **Giai đoạn 2** | Policy Engine OPA (`policies/authz.rego`, `authz_test.rego`) | **100% Hoàn thành** | `opa test /policies -v` → **`PASS 14/14`** (đủ `A1–A9` + 4 test bổ sung); `POST /v1/data/authz/allow` ca `A2` trả `{"result":false}`. |
| **Giai đoạn 3** | Microservice `order-service` (Track B + D + State Machine + Audit) | **100% Hoàn thành** | Container `healthy` (chỉ nội bộ `8001/tcp`, không nhận `VAULT_ROOT_TOKEN`); `ord_0001` lưu ciphertext + nonce + AAD + `wrapped_dek` (`vault:v1:`); `usr_buyer_b` bị **`403`**; rotate Vault `v1→v2` vẫn đọc được `ord_0001` và ghi mới `ord_0002` với `v2`. |
| **Giai đoạn 4** | Microservices `psp-mock` & `payment-adapter` (Track E) | **100% Hoàn thành** | Cả 2 container `healthy`; `usr_buyer_b` pay đơn người khác → **`403`**; `VALID` → `200` (`CAPTURED`); `TAMPERED_AMOUNT`, `INVALID_SIG`, `EXPIRED_TS`, `ROTATED_KEY` → **`401`**; `REPLAY_EXACT` và `W6_INVALID_STATE` → **`409`**. |
| **Giai đoạn 5** | Seed dữ liệu & kiểm thử tự động (`D1, D2, D4, D5, D7`) | **100% Hoàn thành** | `baseline`: `8 passed, 4 skipped` ([pytest_report.txt](file:///d:/NT219/Projects/marketplace-crypto-lab/evidence/baseline/pytest_report.txt)) — chứng minh lỗ hổng (`false_allow=4`, `W2–W7=200`, `P0` lộ plaintext). `mitigated`: **`12 passed`** ([pytest_report.txt](file:///d:/NT219/Projects/marketplace-crypto-lab/evidence/mitigated/pytest_report.txt)) — **`false_allow=0, false_deny=0`**, fail-closed PASS. |
| **Giai đoạn 6** | Benchmark (`D6`), Audit Export (`D7`), `Makefile`, `README.md` | **100% Hoàn thành** | [D6_performance.csv](file:///d:/NT219/Projects/marketplace-crypto-lab/evidence/benchmarks/D6_performance.csv) (đủ 11 cột, 12 dòng); [D7_audit_logs.jsonl](file:///d:/NT219/Projects/marketplace-crypto-lab/evidence/audit/D7_audit_logs.jsonl) (2984 dòng sạch, hash-chain hợp lệ); `git status` không lộ bí mật. |

---

## 2. Đánh giá theo 3 tiêu chuẩn triển khai bắt buộc

### 2.1. Lưu trữ an toàn (Data at Rest) — **Đạt tốt**
- **Phân loại dữ liệu rõ ràng:** Catalog (`listings`) không mã hóa trường; PII (`email`, `phone`, `address`) trong `orders` mã hóa cấp trường bằng **AES-256-GCM** (nonce 12 byte từ `os.urandom`).
- **Envelope Encryption & KMS Isolation:** `DEK` 32 byte sinh ngẫu nhiên cho từng bản ghi, wrap qua HashiCorp Vault Transit (`kek-pii-orders`, `aes256-gcm96`, `exportable=false`). `order-service` chỉ giữ token least-privilege (`svc-order-policy`), không giữ `VAULT_ROOT_TOKEN`; `payment-adapter` bị chặn **`403 Forbidden`** khi gọi Vault decrypt (`P3`).
- **Ràng buộc ngữ cảnh (AAD):** `AAD = "{tenant_id}:{order_id}:v{key_version}"` chống tấn công tráo ciphertext giữa 2 đơn/tenant (`P2` raise `InvalidTag`).
- **Vòng đời khóa (Key Rotation):** Hỗ trợ xoay `v1 → v2` không downtime, đọc lại được dữ liệu cũ `v1` (`P4`) và ghi đơn mới bằng `v2` (`P5`).
- **Tamper-evident Audit:** Bảng `audit_logs` có trigger PostgreSQL chặn `UPDATE`/`DELETE` (append-only) + hash-chain `prev_hash → entry_hash` dùng `pg_advisory_xact_lock` và redacted toàn bộ PII/Bearer/`wrapped_dek`.
- **Điểm hạn chế nhỏ:** Chưa bật TDE ở tầng disk/tablespace (chủ đích để minh họa so sánh `baseline` plaintext vs `mitigated` field-level AEAD); Vault chạy `dev mode` trong lab nên restart container sẽ mất KEK.

### 2.2. Xử lý an toàn (Secure Processing) — **Đạt tốt**
- **Tách bạch AuthN / AuthZ / Access Control / State Machine:**
  - `envoy` xác thực JWT thô tại biên (`TB1/TB2`).
  - `order-service` xác minh lại JWT với allow-list `["RS256"]`, kiểm tra `iss`, `aud="order-api"`, `exp`, `kid` (`T1–T6`).
  - `OPA` đánh giá RBAC + ABAC + Tenant + Object ownership + Order state (`A1–A9`, **`false_allow=0`** ở `mitigated`).
  - `state_machine.py` chặn chuyển trạng thái bất hợp lệ (`409 Conflict`).
- **Nguyên tắc Fail-Closed:** Khi `opa` hoặc `vault` dừng/lỗi, `order-service` từ chối request bằng **`503 Service Unavailable`**, không rơi về allow hay ghi plaintext (đã kiểm chứng trong `test_d2_fail_closed_opa_down` và `test_d5_fail_closed_vault_down`).
- **Chống sửa giá từ client:** `POST /orders` lấy `buyer_id` từ JWT `sub`; `amount`, `currency`, `seller_id`, `tenant_id` đọc từ DB `listings`, không tin payload client.
- **Chống replay atomic:** `used_nonces` dùng trạng thái `processing`/`done` và xử lý nguyên tử trong DB (`409 Conflict` khi replay).

### 2.3. Giao tiếp an toàn (Data in Transit & Message Integrity) — **Đạt mức PoC**
- **Toàn vẹn Webhook chuẩn RFC:** `psp-mock` ký bằng **Ed25519** theo **RFC 9421 (HTTP Message Signatures)** kèm **RFC 9530 (`Content-Digest: sha-256=...`)**, `X-Webhook-Timestamp` (cửa sổ `±300s`) và `X-Webhook-Nonce`.
- **Cô lập khóa ký:** `psp-mock` giữ private key nội bộ và chỉ xuất public key (`psp-webhook-key-01.pub`) qua volume read-only `:ro` sang `payment-adapter`. Khóa cũ `psp-old-key-00` bị từ chối `401`.
- **Service-to-Service AuthZ:** `/payments/init` chỉ nhận token `svc-order` (`aud=payment-adapter`, `scope=payment:init`); `/internal/orders/{id}/state` chỉ nhận token `svc-payment` (`azp=svc-payment`, `scope=order:state_update`).
- **Điểm hạn chế (so với production):** Trong mạng nội bộ Docker Compose hiện dùng **HTTP** thay vì **TLS 1.3 / mTLS** giữa các service và tại `envoy` edge. Đây là giới hạn có chủ đích trong phạm vi lab PoC cần ghi rõ trong báo cáo.

---

## 3. Đối chiếu với Hướng dẫn đồ án gốc (`Topic_17_..._Revised.pdf`)

### 3.1. Phân loại trạng thái thành phần (theo yêu cầu Mục 20)

| Hạng mục trong đề gốc | Trạng thái | Ghi chú chi tiết |
| :--- | :--- | :--- |
| **Track B** (Object/Tenant Access) | **Implemented** | Hoàn chỉnh `envoy` + `opa` + `order-service` + `D2` (`A1–A9`). |
| **Track D** (Data Protection & KMS) | **Implemented** | Hoàn chỉnh AES-256-GCM + AAD + Vault Transit + `D5` (`P0–P5`). |
| **Track E** (Signed Transaction/Webhook) | **Implemented** | Hoàn chỉnh RFC 9421 + RFC 9530 + Ed25519 + replay + state machine + `D4` (`W1–W7`). |
| **Track G** (Audit Evidence / `D7`) | **Implemented** | Append-only trigger + redaction + hash-chain + export JSONL. |
| **D1** (Identity & Token validation) | **Implemented** | Kiểm thử đủ `T1–T6` qua cả `envoy` và `order-service`. |
| **D6** (Performance benchmark) | **Implemented** | Có số liệu đo thật `p50/p95/p99`, `rps`, `cpu_pct`, `kms_calls_per_req`, `bytes_overhead`. |
| **PSP / Payment Gateway** | **Simulated** | `psp-mock` giả lập cổng thanh toán sandbox, mã `tok_sandbox_9999_*`. |
| **Vault KMS/HSM** | **Simulated** | Chạy `dev mode` trong Docker (không phải HSM phần cứng). |
| **TLS 1.3 / mTLS nội bộ** | **Architectural-only** | Mô hình hóa trong `README.md`; chưa cấu hình cert TLS/mTLS giữa các container. |
| **Track A** (PKCE / WebAuthn step-up) | **Architectural-only** | Keycloak dùng Direct Access Grant cho lab CLI; chưa demo PKCE/WebAuthn UI. |
| **Track C** (RFC 8693 Token Exchange) | **Architectural-only** | Dùng `client_credentials` hẹp scope cho `svc-order` / `svc-payment`, chưa dựng STS RFC 8693. |
| **Track F** (DPoP / mTLS-bound token) | **Architectural-only** | Đã phân tích trong đề tài nhưng nằm ngoài phạm vi Track B+D+E được chọn. |

### 3.2. Kiểm tra phạm vi Cử nhân (Mục 15) & Final Checklist (Mục 20)
- **Số Track PoC:** Đạt **4 tracks** (`B`, `D`, `E`, `G`) — vượt yêu cầu tối thiểu 3 tracks bậc Cử nhân.
- **Số thí nghiệm:** Có đủ 6 nhóm đối chứng (`D1`, `D2`, `D4`, `D5`, `D6`, `D7`), rõ `baseline → mitigated → re-test → evidence`.
- **An toàn dữ liệu corpus:** Chỉ dùng email `.test`, SĐT `+849000000xx`, mã thẻ giả `tok_sandbox_9999_*`; không commit `.env` hay private key.
- **Tuyên bố phạm vi:** Dự án là **PoC học thuật** chứng minh kiến trúc tin cậy mật mã, **không** tuyên bố đạt chuẩn production hay PCI DSS v4.0.1 compliant.

---

## 4. Kết quả định lượng nổi bật (`evidence/`)

- **Track B (`D2`):** `baseline` có **`false_allow = 4`** (`A2`, `A4`, `A6`, `A7` trả `200`) → `mitigated` giảm về **`false_allow = 0`**, **`false_deny = 0`**.
- **Track D (`D6`):** Ở `concurrency=20`, `vault_per_request` (`DEK_CACHE_TTL=0`) tốn **`1.0` KMS call/req**, `p50=480.23ms`, `rps=37.53`; khi bật `cached_dek_ttl60s` (`DEK_CACHE_TTL=60`), KMS call giảm xuống **`0.0`**, `p50=383.58ms`, `rps=46.23` (+23% throughput).
- **Track E (`D4`):** `baseline` chấp nhận toàn bộ `W2–W7` (`200 OK`) → `mitigated` chặn đúng 100% (`W2/W3/W5/W7 = 401`, `W4/W6 = 409`).
- **Audit (`D7`):** `2984` bản ghi trong [D7_audit_logs.jsonl](file:///d:/NT219/Projects/marketplace-crypto-lab/evidence/audit/D7_audit_logs.jsonl), 0 rò rỉ bí mật/PII, hash-chain toàn vẹn 100%.

---

## 5. Rủi ro còn tồn đọng (Residual Risks) & Hướng cải tiến
1. **HTTP nội bộ chưa có TLS 1.3/mTLS:** Kẻ tấn công trong mạng Docker (`marketplace-net`) có thể nghe lén payload. *Khắc phục:* thêm Envoy sidecar hoặc mTLS nội bộ (SPIFFE/SPIRE hoặc cert-manager).
2. **Vault dev mode mất khóa khi restart:** Không dùng được cho production. *Khắc phục:* triển khai Vault HA với backend lưu trữ bền vững + auto-unseal bằng HSM/Cloud KMS.
3. **DEK cache trong bộ nhớ chưa có cơ chế thu hồi chủ động:** Khi xoay khóa hoặc thu hồi quyền khẩn cấp vẫn có cửa sổ `DEK_CACHE_TTL=60s`. *Khắc phục:* giảm TTL hoặc phát sự kiện invalidate cache khi rotate.
4. **Dọn dẹp bảng `used_nonces`:** Khi tải cao bảng nonce sẽ phình to. *Khắc phục:* thêm job định kỳ xóa các bản ghi `expires_at < NOW()`.

