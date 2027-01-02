# DEMO_GUIDE.md — Hướng dẫn Demo Step-by-Step (Baseline vs Mitigated)

Tài liệu này hướng dẫn trình bày trực tiếp toàn bộ **Flows (`F0–F9`)**, **Trust Boundaries (`TB1–TB6`)**, các kịch bản tấn công/đối chứng giữa **`baseline`** và **`mitigated`**, và mối liên hệ **Lỗ hổng → Yêu cầu bảo mật bắt buộc → Giải pháp mật mã/kiến trúc → Bằng chứng**.

> **Môi trường:** PowerShell trên Windows tại `d:\NT219\Projects\marketplace-crypto-lab`, đã bật Docker Desktop và có `.env` + `.venv`.

---

## Bước 0: Khởi động hạ tầng & kiểm tra Trust Boundaries

```powershell
# Khởi động đủ 8 container lõi (TB1-TB6)
docker compose --profile full up -d --build
docker compose --profile full ps

# Khởi tạo Vault Transit (F0 / TB6)
docker compose exec -T vault sh /vault/init-vault.sh
```

**Sơ đồ Trust Boundaries được chứng minh khi demo:**
- **TB1 (Client ↔ Edge):** Host/pytest → `envoy:8000` (chỉ mở các route công khai `/orders*`, `/listings*`, `/webhooks/psp`).
- **TB2 (Edge ↔ Identity/Policy):** `envoy` / `order-service` ↔ `keycloak:8080` (JWKS) & `opa:8181` (PDP).
- **TB3 (Service ↔ Service):** `order-service:8001` (không publish ra host) ↔ `payment-adapter:8002` (JWT `client_credentials` + `azp`/`scope`).
- **TB4 (Marketplace ↔ External Partner):** `psp-mock:8003` → `envoy:8000/webhooks/psp` → `payment-adapter` (RFC 9421 + Ed25519).
- **TB5 (App ↔ Data/KMS):** `order-service` ↔ `postgres:5432` (ciphertext) & `vault:8200` (wrap/unwrap DEK); `payment-adapter` bị chặn **`403`** ở Vault.
- **TB6 (Operator ↔ KMS/Production):** Operator chạy `init-vault.sh`, xoay vòng khóa `kek-pii-orders` từ `v1` → `v2`.

---

## Bước 1: Demo chế độ `baseline` (Chứng minh lỗ hổng thực tế)

Chuyển hệ thống sang `SECURITY_MODE=baseline` (tắt OPA, tắt mã hóa PII, tắt RFC 9421, tắt replay cache và state machine webhook), reset Vault & seed dữ liệu:

```powershell
docker compose restart vault
Start-Sleep -Seconds 3
docker compose exec -T vault sh /vault/init-vault.sh
$env:SECURITY_MODE = "baseline"
docker compose --profile full up -d --no-deps --force-recreate order-service payment-adapter
.\.venv\Scripts\python.exe -m tests.seed --reset-audit
.\.venv\Scripts\python.exe -m pytest tests\security_tests -v -s --color=no
```

**Điểm nhấn khi trình bày `baseline`:**
- **Track B (`D2`):** `false_allow = 4` — `usr_buyer_b` đọc được đơn của `usr_buyer_a` (`A2 = 200`), `usr_seller_y` sửa/đọc dữ liệu của `ten_shop_x` (`A4/A6 = 200`), buyer tự gọi hoàn tiền (`A7 = 200`).
- **Track D (`P0`):** Dùng user read-only `ro_dump` query `orders` thấy lộ nguyên `email`, `phone`, `address` dạng plaintext.
- **Track E (`D4`):** Toàn bộ webhook sửa tiền (`W2`), ký giả (`W3`), phát lại (`W4`), timestamp quá hạn (`W5`), sai state (`W6`), khóa cũ (`W7`) đều bị chấp nhận **`200 OK`**.

---

## Bước 2: Demo chế độ `mitigated` (Chứng minh cơ chế bảo vệ)

Chuyển hệ thống sang `SECURITY_MODE=mitigated`, reset Vault về `v1`, seed lại và chạy cùng một bộ test:

```powershell
docker compose restart vault
Start-Sleep -Seconds 3
docker compose exec -T vault sh /vault/init-vault.sh
$env:SECURITY_MODE = "mitigated"
docker compose --profile full up -d --no-deps --force-recreate order-service payment-adapter
.\.venv\Scripts\python.exe -m tests.seed --reset-audit
.\.venv\Scripts\python.exe -m pytest tests\security_tests -v -s --color=no
```

**Kỳ vọng:** **`12 passed`**, **`false_allow = 0`**, **`false_deny = 0`**.

---

## Bước 3: Demo kiểm chứng trực quan từng Flow (`F0–F9`) & Phân tích bảo mật

| Flow / Attack | Lệnh demo nhanh | Rủi ro / Hậu quả | Yêu cầu bắt buộc | Giải pháp mật mã / kiến trúc | Bằng chứng (`baseline` → `mitigated`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **F1 / F2 — Token lỗi (`D1`: `T1–T6`)** | `.\.venv\Scripts\python.exe -m pytest tests\security_tests\test_d1_tokens.py -v -s` | Giả mạo danh tính, dùng token hết hạn, sai `aud`/`iss`, tấn công `alg: "none"` | Xác thực chặt JWT tại cả Gateway và Service theo RFC 8725 | Chữ ký bất đối xứng `RS256` từ Keycloak JWKS, allow-list thuật toán, kiểm tra `iss`, `aud`, `exp`, `kid` | `T1=200`, `T2–T6=401` (Gateway trả `403` riêng cho `T3`, service trả `401`) |
| **F3 / F8 — BOLA, Cross-tenant, BFLA (`D2`: `A1–A9`)** | `.\.venv\Scripts\python.exe -m pytest tests\security_tests\test_d2_authz.py -v -s` | Lộ/sửa đơn người khác, vượt biên gian hàng (cross-tenant), buyer tự hoàn tiền | Gateway không được là điểm kiểm soát duy nhất; kiểm tra RBAC+ABAC+Object+State | PDP **OPA** (`policies/authz.rego` v1.0.0) đọc thuộc tính resource trực tiếp từ DB; **fail-closed `503`** khi OPA down | `baseline`: `false_allow=4` → `mitigated`: **`false_allow=0`**, OPA down → `503` |
| **F7 — Dump DB lộ PII (`D5`: `P0`, `P2`)** | `docker compose exec -T postgres psql -U marketplace -d marketplace -c "SELECT order_id, pii_plaintext_json IS NULL AS null_plain, pii_aad, left(wrapped_dek,9), key_version FROM orders;"` | Exfiltration DB / backup làm lộ toàn bộ email, SĐT, địa chỉ khách hàng | Mã hóa cấp trường kèm ràng buộc ngữ cảnh chống tráo ciphertext | **AES-256-GCM** + `DEK` 32B CSPRNG + nonce 12B + **`AAD = tenant:order:vN`** + wrap DEK bằng Vault Transit | `baseline`: lộ plaintext → `mitigated`: `plaintext_is_null=t`, tráo AAD raise `InvalidTag` |
| **F0 — Least-privilege KMS & Rotation (`D5`: `P3–P5`)** | `.\.venv\Scripts\python.exe -m pytest tests\security_tests\test_d5_data_kms.py -v -s` | Service không liên quan chiếm quyền giải mã PII; lộ KEK hoặc downtime khi đổi khóa | Không xuất KEK ra khỏi KMS; phân quyền IAM theo service; hỗ trợ key versioning | **Vault Transit** (`kek-pii-orders`, `exportable=false`); tách `svc-order-policy` vs `svc-payment-policy`; `vault:vN:` | `svc-payment` gọi decrypt → **`403`**; xoay `v1→v2` vẫn đọc `ord_0001` (`v1`) & ghi `ord_0003` (`v2`) |
| **F4 / F5 — Giả mạo, sửa tiền, replay webhook (`D4`: `W1–W7`)** | `.\.venv\Scripts\python.exe -m pytest tests\security_tests\test_d4_webhooks.py -v -s` | Kẻ tấn công giả mạo callback PSP, sửa `amount=1000`, replay webhook cũ để double-capture | Xác thực nguồn gốc PSP, toàn vẹn body, chống phát lại và kiểm tra state machine | **RFC 9421 + RFC 9530 (`Content-Digest`) + Ed25519** (chỉ share `.pub`), timestamp `±300s`, atomic `used_nonces`, `state_machine.py` | `baseline`: `W2–W7=200` → `mitigated`: `W1=200`, `W2/W3/W5/W7=401`, `W4/W6=409` |
| **F9 — Sửa/xóa log & rò rỉ bí mật (`D7`)** | `.\.venv\Scripts\python.exe -m pytest tests\security_tests\test_d7_audit.py -v -s` | Lộ Bearer token/PII trong log; quản trị viên xóa/sửa dấu vết tấn công | Log không chứa bí mật thô và phải phát hiện được chỉnh sửa (tamper-evident) | Redact tự động + trigger Postgres **append-only** + **hash-chain SHA-256** (`prev_hash → entry_hash`, advisory lock) | `2984` dòng sạch, tamper simulation bị phát hiện ngay tại index 0, `UPDATE`/`DELETE` bị chặn |

---

## Bước 4: Demo Benchmark hiệu năng (`D6`)

Xem kết quả đo đạc thực tế đã lưu trong [D6_performance.csv](file:///d:/NT219/Projects/marketplace-crypto-lab/evidence/benchmarks/D6_performance.csv) (hoặc chạy lại bằng `make bench`):

```powershell
Import-Csv .\evidence\benchmarks\D6_performance.csv | Format-Table -AutoSize
```

**Điểm nhấn phân tích chi phí:**
- **Chi phí OPA (Track B):** `gateway_only` (`rps=52.04`) → `gateway_plus_opa` (`rps=47.14`) ở `concurrency=20` (chênh lệch nhỏ ~9% để đổi lấy chặn hoàn toàn BOLA/Cross-tenant/BFLA).
- **Lợi ích Cache DEK (Track D):** `vault_per_request` (`DEK_CACHE_TTL=0`) tốn **`1.0` KMS call/req**, `p50=480.23ms`; bật `cached_dek_ttl60s` giảm về **`0.0` KMS call/req**, `p50=383.58ms` (nhanh hơn ~20% và tiết kiệm chi phí KMS khi lên cloud).
- **Chi phí RFC 9421 + Replay (Track E):** `unsigned` (`p50=1159.03ms`) → `rfc9421_plus_replay` (`p50=1190.84ms`, chỉ tăng ~32ms cho xác minh chữ ký Ed25519 + Digest + atomic nonce).

---

## Bước 5: Xuất & kiểm chứng Audit Log (`D7`) & Kết thúc

```powershell
.\.venv\Scripts\python.exe -m tests.export_audit
Get-Content .\evidence\audit\D7_audit_logs.jsonl -TotalCount 3
```

Sau khi trình bày xong, có thể dừng toàn bộ container bằng:
```powershell
docker compose --profile full down
```

