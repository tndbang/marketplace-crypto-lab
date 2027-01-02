# Cryptographic Trust Architecture for Online Marketplace (Track B + D + E)

> **Môn:** NT219 / NT2205 — Capstone Project 17  
> **Tài liệu liên quan:** `PLAN.md` | `STRUCT.md` | `REFERENCE.md`

## Hướng dẫn chạy lại toàn bộ thí nghiệm (5 bước)

1. **Chuẩn bị biến môi trường & Python venv**
   ```bash
   cp .env.example .env   # điền mật khẩu/token lab cục bộ
   python -m venv .venv
   .venv/Scripts/python -m pip install -r tests/requirements.txt   # Linux/macOS: .venv/bin/python
   ```
2. **Khởi động 8 container lõi & khởi tạo Vault**
   ```bash
   docker compose --profile full up -d --build
   docker compose exec -T vault sh /vault/init-vault.sh
   ```
3. **Seed dữ liệu & chạy kiểm thử bảo mật (`mitigated` & `baseline`)**
   ```bash
   make test-mitigated   # -> evidence/mitigated/pytest_report.txt (12 passed, false_allow=0)
   make test-baseline    # -> evidence/baseline/pytest_report.txt (8 passed, 4 skipped)
   ```
4. **Chạy Benchmark `D6`**
   ```bash
   make bench            # -> evidence/benchmarks/D6_performance.csv
   ```
5. **Xuất & kiểm chứng Audit Log `D7`**
   ```bash
   make export-audit     # -> evidence/audit/D7_audit_logs.jsonl (đã redact, hash-chain hợp lệ)
   ```

## Mapping bằng chứng với các mục đồ án

| Track | Artifact / Evidence | Ý nghĩa kiểm chứng |
| :--- | :--- | :--- |
| **D1 (Token AuthN)** | `tests/security_tests/test_d1_tokens.py` | `T1–T6`: chặn hết hạn, sai `aud`, sai `iss`, `kid` lạ, `alg: "none"` |
| **Track B (D2 AuthZ)** | `policies/authz.rego`, `evidence/*/pytest_report.txt` | `A1–A9`: `baseline` `false_allow=4` vs `mitigated` `false_allow=0` |
| **Track D (D5 PII/KMS)** | `services/order-service/app/crypto_envelope.py` | `P0–P5`: AES-256-GCM + AAD + Vault Envelope + rotation `v1 → v2` |
| **Track E (D4 Webhook)** | `services/payment-adapter/`, `services/psp-mock/` | `W1–W7`: RFC 9421 + RFC 9530 + Ed25519 + replay + state machine |
| **D6 (Performance)** | `evidence/benchmarks/D6_performance.csv` | `p50/p95/p99`, `rps`, `cpu_pct`, `kms_calls_per_req`, `bytes_overhead` |
| **D7 (Audit Log)** | `evidence/audit/D7_audit_logs.jsonl` | Redaction sạch & hash-chain `prev_hash → entry_hash` hợp lệ |

---

# Phần 1. Kiến trúc hệ thống
## 5.1 Actors / Security Principals

```mermaid
flowchart TB
    Buyer["Buyer / Customer"]
    Seller["Seller / Merchant"]
    Operator["Marketplace Operator"]
    App3P["Third-Party App"]
    Workload["Service Workload<br/>(Order / Inventory /<br/>Payment Adapter / Shipping)"]
    PSP["PSP / Payment Gateway"]
    Logistics["Logistics / Fulfillment"]
    KMS["KMS / HSM / Secrets"]

    %% Buyer, Seller, Operator -> Workload
    Buyer -- "1. OIDC/PKCE + Access Token<br/>[Chỉ resource của chính mình; chống BOLA/replay]" --> Workload
    Seller -- "2. Strong MFA + Tenant Context<br/>[Chỉ listing/order thuộc tenant; chống cross-tenant]" --> Workload
    Operator -- "3. Short-lived Admin + Step-up<br/>[Separation of duties + Audit bắt buộc]" --> Workload

    %% Third-party delegation
    Buyer -. "4a. OAuth Consent" .-> App3P
    Seller -. "4b. OAuth Consent" .-> App3P
    App3P -- "4c. Delegated Token<br/>[Giới hạn scope/audience/resource; revocable]" --> Workload

    %% Internal service-to-service
    Workload <-- "5. mTLS + Scoped Service Token<br/>[Chống confused deputy & lateral movement]" --> Workload

    %% External partners
    Workload -- "6a. Payment Intent + API Cred/mTLS<br/>[Idempotency; không gửi PAN thô]" --> PSP
    PSP -- "6b. Signed Callback / Webhook<br/>[Chữ ký + timestamp/nonce + state check]" --> Workload
    Workload -- "7. Scoped Delegated Token<br/>[Data minimization; chống over-sharing PII]" --> Logistics

    %% Crypto plane
    Workload -- "8. Machine Identity + IAM Policy<br/>[Chỉ unwrap/sign theo purpose; không xuất KEK]" --> KMS
```


Dưới đây là giải thích chi tiết về **8 actors (security principals)** trong bảng 5.1 và sơ đồ quan hệ kèm các ràng buộc bảo mật/mật mã giữa chúng.

### Giải thích từng Actor trong hệ thống

Trong bảo mật, thuật ngữ **principal** chỉ bất kỳ thực thể nào (con người, dịch vụ phần mềm, hay đối tác) có thể được xác thực và cấp quyền.

* **Buyer / customer (Người mua):** Là khách hàng sử dụng sàn để xem sản phẩm (*catalog*), quản lý giỏ hàng (*cart*) và đơn hàng của chính mình (*order*). Họ đăng nhập bằng OIDC session, passkey/WebAuthn hoặc MFA và dùng access token ngắn hạn. Rủi ro lớn nhất là **ATO** (*Account Takeover* — bị chiếm đoạt tài khoản), **replay** (bị kẻ gian đánh cắp token để dùng lại) và **BOLA** (*Broken Object Level Authorization* — sửa ID để xem/sửa đơn hàng của người mua khác).
* **Seller / merchant (Người bán / chủ shop):** Là người đăng bán sản phẩm (*listing*) và xử lý đơn hàng thuộc gian hàng của mình. Ngoài danh tính người dùng thông thường, họ phải gắn với quan hệ **seller/tenant** (thuộc shop nào) và bắt buộc **MFA mạnh hơn**. Rủi ro chính là **cross-tenant access** (Shop A xem/sửa dữ liệu Shop B) và **role escalation** (tự nâng quyền lên cao hơn).
* **Marketplace operator (Nhân viên vận hành / quản trị sàn):** Là đội ngũ nội bộ làm kiểm duyệt (*moderation*), hoàn tiền (*refund*), hỗ trợ khách hàng (*support*). Họ dùng tài khoản đặc quyền (*privileged workforce identity*) với phiên đăng nhập ngắn hạn. Vì quyền lực rất lớn, nhóm này bắt buộc phải có **separation of duties** (tách bạch nhiệm vụ, ví dụ người tạo lệnh hoàn tiền không được tự duyệt), ghi **audit log** đầy đủ và **step-up auth** (xác thực bổ sung khi làm thao tác rủi ro cao).
* **Service workload (Các dịch vụ / microservice nội bộ):** Không phải con người, mà là các thành phần phần mềm bên trong sàn như `Order`, `Inventory`, `Payment Adapter`, `Shipping`. Chúng định danh bằng **workload identity / chứng chỉ mTLS** kèm **service token**. Hai rủi ro đặc trưng là **confused deputy** (dịch vụ A bị lừa dùng quyền rộng của mình để gọi sang dịch vụ B thay cho kẻ tấn công) và **lateral movement** (một dịch vụ bị chiếm rồi kẻ gian lợi dụng nó để di chuyển sâu sang các dịch vụ khác).
* **PSP / payment gateway (Cổng thanh toán bên thứ ba, ví dụ VNPay/MoMo/Stripe):** Là đối tác tài chính bên ngoài xử lý việc thu/hoàn tiền. Họ dùng **chứng chỉ đối tác / API credential** và gửi kết quả lại qua **signed callback/webhook**. Ràng buộc cốt lõi là không được đồng nhất danh tính PSP với danh tính người dùng, đồng thời phải coi việc giả mạo (**spoof**) hoặc gửi lặp lại (**replay**) webhook là một mối đe dọa riêng biệt.
* **Logistics / fulfillment (Đơn vị vận chuyển / kho vận):** Là đối tác giao hàng (như GHN, SPX). Họ dùng **partner/workload identity** kèm **scoped delegated token** (token ủy quyền phạm vi hẹp). Rủi ro chính là **over-sharing PII** — nhận quá nhiều thông tin cá nhân không cần thiết của khách hàng (chỉ nên nhận tên, số điện thoại liên lạc, địa chỉ giao hàng và mã đơn; không được thấy giá trị thẻ hay lịch sử mua sắm).
* **Third-party application (Ứng dụng bên thứ ba):** Là các phần mềm ngoài sàn (ví dụ công cụ quản lý kho, đồng bộ đơn hàng của seller). Chúng hoạt động thông qua **OAuth client** và sự cho phép (**consent/delegation grant**) từ người dùng/seller. Bắt buộc phải giới hạn chặt **scope/audience/resource**, áp dụng **least privilege** (quyền tối thiểu) và có thể thu hồi (**revoke**) bất cứ lúc nào.
* **KMS/HSM / secrets service (Hệ thống quản lý khóa & bí mật):** Là hạ tầng cốt lõi lưu trữ khóa mã hóa chính (**KEK** — Key Encryption Key) và khóa ký (**signing key**). Mọi dịch vụ truy cập vào đây phải dùng **machine identity** và kiểm soát bằng **IAM policy** chặt chẽ. Nếu thành phần này bị xâm phạm, **blast radius** (phạm vi thiệt hại) là cực lớn vì có thể lộ toàn bộ dữ liệu đã mã hóa hoặc giả mạo chữ ký của cả hệ thống.

### Bảng tổng hợp các ràng buộc quan hệ chính

Nếu cần đưa vào báo cáo hoặc slide thuyết trình, bạn có thể tóm gọn các mũi tên trên thành bảng ràng buộc sau:

| Quan hệ (Từ → Đến) | Mục đích tương tác | Ràng buộc bắt buộc trên quan hệ |
| --- | --- | --- |
| **Buyer → Service Workload** | Xem catalog, thao tác cart/order của mình | Xác thực OIDC/passkey/MFA; kiểm tra quyền sở hữu đối tượng (*object-level*) để chặn BOLA và token replay. |
| **Seller → Service Workload** | Quản lý listing, xử lý đơn của shop | Bắt buộc MFA mạnh hơn; mọi thao tác phải gắn chặt với `tenant/seller_id` để chặn truy cập chéo shop. |
| **Operator → Service Workload** | Kiểm duyệt, hoàn tiền, hỗ trợ | Phiên ngắn hạn, step-up auth cho tác vụ rủi ro, tách bạch nhiệm vụ (*separation of duties*) và ghi audit không thể chối bỏ. |
| **Third-party App → Service Workload** | Thao tác thay mặt Buyer/Seller | Phải có consent/delegation grant rõ ràng; giới hạn đúng scope, audience, resource; hỗ trợ thu hồi (*revoke*). |
| **Service Workload ↔ Service Workload** | Order gọi Inventory, Payment Adapter, Shipping | Không tin tưởng chỉ vì cùng mạng nội bộ; bắt buộc mTLS + service token đúng audience để chống *confused deputy* và *lateral movement*. |
| **Service Workload ↔ PSP** | Gửi yêu cầu thanh toán & nhận kết quả | Danh tính PSP tách biệt với danh tính user; webhook/callback bắt buộc có chữ ký số và cơ chế chống spoof/replay. |
| **Service Workload → Logistics** | Chuyển thông tin giao vận | Chỉ truyền qua delegated token phạm vi hẹp và dữ liệu tối thiểu cần thiết để giao hàng, tránh rò rỉ PII. |
| **Service Workload → KMS/HSM** | Mã hóa/giải mã PII, ký số giao dịch | Kiểm soát bằng machine identity + IAM policy nghiêm ngặt; giữ KEK/signing key bên trong KMS/HSM để giới hạn *blast radius*. |


## 5.2 Vị trí Data/Assets trên sơ đồ Actors

```mermaid
flowchart LR
    subgraph Actors["Actors bên ngoài & nội bộ"]
        Buyer["Buyer / Customer"]
        Seller["Seller / Merchant"]
        Operator["Marketplace Operator"]
        App3P["Third-Party App"]
        Logistics["Logistics / Fulfillment"]
        PSP["PSP / Payment Gateway"]
    end

    subgraph CorePlane["Service Workload & Control Plane"]
        CatalogSvc["Catalog / Storefront<br/>📦 Public"]
        IdP["IdP / Auth Server<br/>🔑 Identity / Session"]
        OrderSvc["Cart / Order / Admin<br/>🧾 Commerce state<br/>👤 PII (giải mã tạm)"]
        PayAd["Payment Adapter<br/>💳 Payment (tokenized)"]
        Audit["Audit / SIEM<br/>📜 Audit / Evidence"]
    end

    subgraph CryptoPlane["KMS / HSM"]
        KMS["KMS / HSM<br/>🔐 Secrets / Keys"]
    end

    Seller -->|"Tạo listing"| CatalogSvc
    Buyer -->|"Xem"| CatalogSvc
    Buyer & Seller & Operator -->|"Đăng nhập"| IdP
    Buyer & Seller -->|"Thao tác đơn"| OrderSvc
    Operator -->|"Refund / Moderation"| OrderSvc
    App3P -.->|"Delegated read/write"| OrderSvc
    OrderSvc -->|"Chỉ trích xuất địa chỉ/SĐT"| Logistics
    OrderSvc -->|"Payment intent"| PayAd
    PayAd <-->|"Token / Callback"| PSP
    KMS -.->|"Cấp/unwrap DEK, ký"| OrderSvc
    KMS -.->|"Ký/xác thực"| PayAd
    OrderSvc & IdP & KMS & Operator -.->|"Ghi sự kiện"| Audit
```

![alt text](gemini-mermaid.png)


## 5.3 Trust boundaries

### Hiểu đúng "Trust Boundary" (Ranh giới tin cậy) là gì?
Trong kiến trúc hệ thống, mô hình hóa mối đe dọa (threat modeling) và mật mã học, Trust Boundary (Ranh giới tin cậy) là đường phân cách nơi mức độ tin cậy, danh tính, quyền hạn hoặc quyền kiểm soát bị thay đổi.

Hiểu đơn giản bằng quy tắc cốt lõi: Mọi dữ liệu, yêu cầu, token hay khóa đi xuyên qua một Trust Boundary đều KHÔNG được mặc định là an toàn, mà bắt buộc phải được xác thực, kiểm tra quyền hạn hoặc bảo vệ bằng cơ chế mật mã tại đúng ranh giới đó.

Trong đề tài này, có một lưu ý học thuật rất quan trọng: Ranh giới tin cậy không đồng nhất với ranh giới mạng (network boundary). Ví dụ: dù dịch vụ Order và Payment Adapter nằm chung trong một mạng nội bộ Docker/Kubernetes (cùng network boundary), giữa chúng vẫn tồn tại một trust boundary vì nếu một dịch vụ bị chiếm quyền, nó không được phép mặc định tin tưởng và toàn quyền gọi dịch vụ kia.




### Đầy đủ

```mermaid
flowchart LR
    subgraph External["Bên ngoài"]
        Client["Buyer / Seller /<br/>3rd-Party App"]
        Partner["PSP / Logistics /<br/>Partner"]
    end

    subgraph Edge["Edge"]
        GW["CDN / WAF /<br/>API Gateway"]
    end

    subgraph Identity["Identity & Policy Plane"]
        IdP["IdP / STS / JWKS"]
        PDP["PDP / OPA"]
    end

    subgraph Internal["Business Services"]
        SvcA["Order / Cart / Catalog"]
        SvcB["Payment Adapter / Shipping"]
    end

    subgraph DataCrypto["Data, Crypto & Audit"]
        DB["Database / Object Store"]
        KMS["KMS / HSM"]
        Audit["Audit / SIEM"]
    end

    Operator["Operator / CI-CD"]

    Client -- "TB1 (F2, F3)" --- GW
    Client -- "TB1 (F1: Login)" --- IdP
    Partner -- "TB4 (F4, F5, F6)" --- GW

    GW -- "TB2" --- IdP
    GW -- "TB2" --- PDP
    GW -- "TB2/TB3" --> SvcA
    GW -- "TB2/TB4" --> SvcB

    SvcA -- "TB3 (F4, F6)" --- SvcB
    SvcA -- "TB5 (F7)" --- DB
    SvcA -- "TB5 (F0, F7)" --- KMS
    SvcB -- "TB5 (Keys/Secrets)" --- KMS

    Operator -- "TB6 (F8)" --- SvcA
    Operator -- "TB6 (F0: Rotation)" --- KMS
    Operator -- "TB6 (Config/Policy)" --- GW
    Operator -- "TB6 (Policy/Rules)" --- PDP

    GW -. "F9" .-> Audit
    IdP -. "F9" .-> Audit
    SvcA -. "F9" .-> Audit
    KMS -. "F9" .-> Audit
```

# Phần 2. Triển khai

## 1. Các hạ tầng, nền tảng sử dụng

**1. Docker Compose**


# Phần 3. Triển khai kiến trúc đề xuất (Track B + D + E)

Phần này chọn Track B, D, E để triển khai trên cùng một hệ thống. Nói đúng ra hệ thống sẽ được triển khai 3 thành phần B, D, E

Khi gộp **Track B (Object/Tenant Access)**, **Track D (Data Protection)** và **Track E (Signed Transaction/Webhook)** vào chung một hệ thống lab duy nhất, bạn sẽ có một kiến trúc khép kín: vừa kiểm soát *ai được đụng vào đơn hàng nào* (B), vừa bảo vệ *dữ liệu nhạy cảm nằm trong DB* (D), vừa bảo đảm *giao dịch thanh toán không bị giả mạo hay phát lại* (E).

---

### 1. Phân tích chi tiết từng Track (Actors, Data/Assets, TB và Flows)

Bảng dưới đây tách bạch rõ thành phần của từng track khi đặt trong cùng một sàn thương mại điện tử thu nhỏ:

| Hạng mục | Track B: Object / Tenant Access | Track D: Data Protection (PII & Envelope) | Track E: Signed Transaction / Webhook |
| --- | --- | --- | --- |
| **Mục tiêu PoC** | So sánh *chỉ check ở Gateway* vs *check quyền ở endpoint + OPA* theo `subject`/`tenant`/`order_id` (chặn BOLA, BFLA, cross-tenant). | So sánh *plaintext/TDE-only* vs *field-level AEAD + KMS envelope encryption*; so sánh *gọi KMS mỗi request* vs *cache DEK*; thử xoay vòng khóa. | So sánh *webhook không ký / secret tĩnh* vs *HTTP Message Signatures (RFC 9421) + Content-Digest (RFC 9530) + chống replay + state machine*. |
| **Actors tham gia** | • **Buyer / customer** (đọc/tạo đơn của mình)<br> <br>• **Seller / merchant** (quản lý listing/đơn của shop)<br> <br>• **Marketplace operator** (tùy chọn: duyệt/refund)<br> <br>• **Service workload** (`order-service`) | • **Service workload** (`order-service`)<br> <br>• **KMS/HSM / secrets service** (giữ KEK, unwrap/rotate DEK)<br> <br>• **Marketplace operator** (thực hiện xoay vòng khóa)<br> <br>• *(Gián tiếp)* **Buyer/Seller** cung cấp PII | • **PSP / payment gateway** (`psp-mock`)<br> <br>• **Service workload** (`payment-adapter`, `order-service`)<br> <br>• *(Tùy chọn)* **KMS/HSM** (lưu khóa/bí mật xác thực webhook) |
| **Data / Assets** | • **Identity/session:** JWT claims (`sub`, `role`, `tenant_id`, `aud`)<br> <br>• **Commerce state:** `order`, `listing`, `owner_id`, `seller_id`, `state`<br> <br>• **Public:** Catalog (không cần mã hóa trường)<br> <br>• **Audit/evidence:** Quyết định Allow/Deny & policy version | • **PII:** `email`, `phone`, `address`<br> <br>• **Secrets/keys:** `DEK` (theo bản ghi/domain), `KEK` (trong KMS), `key_version`<br> <br>• **Audit/evidence:** Log thao tác KMS/decrypt | • **Payment:** `payment_intent`, `psp_token`, `reference`<br> <br>• **Commerce state:** `order_id`, `amount`, `currency`, `state`<br> <br>• **Secrets/keys:** Khóa ký/public key của PSP<br> <br>• **Audit/evidence:** Trạng thái chữ ký, nonce, chuyển trạng thái |
| **Trust Boundaries (TB)** | • **TB1** (Client ↔ Edge)<br> <br>• **TB2** (Edge/Gateway ↔ Identity/Policy plane)<br> <br>• **TB3** (Service ↔ OPA / Service nội bộ) | • **TB5** (Application ↔ Data/KMS)<br> <br>• **TB6** (Operator ↔ KMS khi xoay vòng khóa) | • **TB4** (Marketplace ↔ PSP bên ngoài)<br> <br>• **TB3** (`payment-adapter` ↔ `order-service`)<br> <br>• **TB5** (Lưu `nonce`/`idempotency`/state xuống DB) |
| **Flows (F0–F9)** | • **F1:** Login lấy JWT<br> <br>• **F2, F3:** Đọc catalog, tạo/đọc đơn hàng<br> <br>• **F8:** Seller/Admin thao tác API quản lý<br> <br>• **F9:** Ghi log quyết định phân quyền | • **F0:** Cấp phát / xoay vòng khóa trên KMS<br> <br>• **F7:** Đọc/ghi PII mã hóa giữa service ↔ DB ↔ KMS<br> <br>• **F9:** Ghi log sử dụng khóa | • **F4:** `order-service` → `payment-adapter` → `psp-mock`<br> <br>• **F5:** `psp-mock` → signed webhook → `payment-adapter` → `order-service`<br> <br>• **F9:** Ghi log giao dịch & xác minh chữ ký |

---

### 2. Kiến trúc Docker Compose & Mapping với Actors

Để chạy đủ cả 3 track trên một máy tính cá nhân, bạn chỉ cần **8 container** trong `docker-compose.yml` (cộng thêm script chạy test/benchmark từ máy host hoặc 1 container `test-runner`):

```mermaid
flowchart TB
    Host["test-runner / pytest / k6<br/>(Đóng vai Buyer, Seller, Operator)"]
    PSP["psp-mock<br/>(Actor: PSP / Payment Gateway)"]

    subgraph Compose["Mạng nội bộ Docker Compose"]
        GW["envoy<br/>(Edge / API Gateway)"]
        IdP["keycloak<br/>(IdP / Auth Server)"]
        PDP["opa<br/>(Policy Engine / PDP)"]
        Order["order-service<br/>(Service Workload)"]
        Pay["payment-adapter<br/>(Service Workload)"]
        DB["postgres<br/>(Data Store)"]
        KMS["vault<br/>(Actor: KMS / HSM)"]
    end

    Host -- "TB1: HTTPS/JWT (F1, F2, F3, F8)" --> GW
    Host -- "TB1: Login OIDC/PKCE (F1)" --> IdP
    PSP -- "TB4: Signed Webhook (F5)" --> GW

    GW -- "TB2: JWKS / Validate" --> IdP
    GW --> Order
    GW --> Pay

    Order -- "TB2/TB3: Check Allow/Deny" --> PDP
    Order -- "TB3: Payment Intent (F4)" --> Pay
    Pay -- "TB4: Gọi thanh toán (F4)" --> PSP
    Pay -- "TB3: Update State (F5)" --> Order

    Order -- "TB5: Ciphertext, AAD, State (F7)" --> DB
    Pay -- "TB5: Nonce, Idempotency (F5)" --> DB
    Order -- "TB5: Wrap/Unwrap DEK (F0, F7)" --> KMS
    Host -. "TB6: Key Rotation (F0)" .-> KMS

```

#### Bảng ánh xạ Container ↔ Actor / Thành phần kiến trúc

| Container (Service Name) | Công nghệ đề xuất | Ánh xạ Actor / Thành phần | Dùng ở Track | Nhiệm vụ cụ thể trong lab |
| --- | --- | --- | --- | --- |
| **`envoy`** | Envoy Proxy | **Edge / API Gateway** (không phải actor người dùng, là ranh giới TB1/TB2) | B, E | TLS termination, verify JWT thô (iss/aud/exp) từ Keycloak, định tuyến `/orders` → `order-service`, `/webhooks/psp` → `payment-adapter`. |
| **`keycloak`** | Keycloak | **Identity Provider (IdP / Auth Server)** | B (hỗ trợ E) | Quản lý user giả lập (`buyer_a`, `buyer_b`, `seller_x`, `seller_y`, `admin`), phát hành JWT có claim `sub`, `role`, `tenant_id` và cung cấp JWKS. |
| **`opa`** | Open Policy Agent | **Policy Decision Point (PDP)** | B | Chứa file luật `policy.rego` kiểm tra ABAC/object/tenant/state (ví dụ: `input.user.sub == input.order.buyer_id` hoặc `input.user.tenant_id == input.listing.seller_id`). |
| **`order-service`** | Python (FastAPI) | **Service Workload** | B, D, E | • **B:** Hỏi `opa` trước khi trả/sửa dữ liệu đơn hàng & listing.<br> <br>• **D:** Tạo DEK ngẫu nhiên, mã hóa AEAD (AES-256-GCM) PII kèm `AAD = tenant_id:record_id:key_ver`, cache DEK ngắn hạn.<br> <br>• **E:** Giữ máy trạng thái đơn hàng (`CREATED → PAYMENT_PENDING → AUTHORIZED → CAPTURED`). |
| **`payment-adapter`** | Python (FastAPI) | **Service Workload** | E | Nhận yêu cầu thanh toán từ `order-service` (F4); nhận webhook từ `psp-mock` (F5), xác minh **RFC 9421 + RFC 9530**, kiểm tra `timestamp/nonce` chống replay, rồi gọi cập nhật trạng thái đơn. |
| **`psp-mock`** | Python (FastAPI) | **Actor: PSP / Payment Gateway** | E | Giả lập cổng thanh toán bên ngoài; có endpoint để test-runner kích hoạt gửi webhook: (1) hợp lệ, (2) sai chữ ký/sửa `amount`, (3) gửi lặp lại webhook cũ (replay). |
| **`postgres`** | PostgreSQL | **Data Store** | B, D, E | Lưu bảng `listings`, `orders` (có `ciphertext`, `nonce`, `wrapped_dek`, `key_version`, `aad`), `payment_intents`, `used_nonces`, `audit_logs` (append-only, không lưu raw token/PII). |
| **`vault`** | HashiCorp Vault (Transit Engine) | **Actor: KMS / HSM / Secrets Service** | D (hỗ trợ E) | Lưu khóa gốc **KEK** không cho xuất ra ngoài; cung cấp API `encrypt/decrypt` để wrap/unwrap DEK và hỗ trợ xoay vòng khóa (`rotate`) để làm thí nghiệm F0. |
| **`test-runner`** *(chạy ngoài hoặc container)* | Python (`pytest`) + `k6` | **Actors: Buyer, Seller, Operator** | B, D, E | Thực thi kịch bản bình thường, kịch bản tấn công (BOLA, cross-tenant, dump DB, giả/phát lại webhook), xoay vòng khóa và đo hiệu năng p50/p95/p99. |

*(Lưu ý: Nếu muốn gọn hơn nữa cho bước đầu, bạn có thể gộp `audit_logs` thành 1 bảng append-only trong `postgres` hoặc ghi file JSONL đã che secret/PII, chưa cần dựng riêng cụm ELK/SIEM.)*

---

### 3. Một luồng End-to-End kết nối cả 3 Track (B + D + E)

Để dễ hình dung cách 3 track "ăn khớp" với nhau khi demo bảo vệ, đây là luồng 1 đơn hàng hoàn chỉnh chạy xuyên suốt hệ thống trên:

1. **Đăng nhập & Tạo đơn (Track B + D):** `buyer_a` lấy JWT từ `keycloak` (F1) → gọi qua `envoy` tạo đơn hàng mới (F3). `order-service` hỏi `opa` xác nhận quyền tạo đơn (Track B), sau đó lấy DEK mã hóa `email/phone/address` của `buyer_a` bằng AES-GCM + gắn AAD, nhờ `vault` wrap DEK rồi lưu xuống `postgres` (Track D). Trạng thái đơn là `CREATED`.
2. **Kiểm tra xem trộm (Track B negative test):** `buyer_b` dùng JWT hợp lệ của mình gọi `GET /orders/{order_của_buyer_a}` → `envoy` cho qua vì token còn hạn, nhưng `order-service` hỏi `opa` và bị **từ chối 403** (còn ở chế độ `baseline` không hỏi `opa`, dữ liệu sẽ bị lộ).
3. **Khởi tạo thanh toán & Nhận Webhook (Track E):** `order-service` chuyển đơn sang `PAYMENT_PENDING` và gọi `payment-adapter` → `psp-mock` (F4). Sau đó `psp-mock` bắn webhook ký bằng RFC 9421 + Content-Digest về `envoy` → `payment-adapter` (F5). `payment-adapter` kiểm tra chữ ký, kiểm tra `nonce` chưa tồn tại trong `postgres`, rồi báo `order-service` chuyển đơn sang `CAPTURED`. Nếu `psp-mock` bắn lại đúng webhook đó lần 2 hoặc sửa số tiền, hệ thống **từ chối**.
4. **Kiểm tra rò rỉ DB & Xoay vòng khóa (Track D negative test):** Dump thẳng bảng `orders` trong `postgres` chỉ thấy `ciphertext` + `wrapped_dek`, không đọc được PII. Sau đó gọi `vault` xoay vòng KEK sang version mới và chứng minh đơn cũ vẫn giải mã được còn đơn mới dùng version mới.



Với bố cục này, toàn bộ code nghiệp vụ bạn phải viết chỉ nằm trong **3 service Python rất nhỏ** (`order-service`, `payment-adapter`, `psp-mock`) cộng 1 file luật `policy.rego`, còn các phần nặng về bảo mật hạ tầng đã do `keycloak`, `envoy`, `opa`, `vault` và `postgres` đảm nhiệm.


# Phần 4. Tóm tắt đồ án

### 1. Tóm tắt dự án

Đề tài **Capstone Project 17 (NT219/NT2205)** xây dựng một **kiến trúc tin cậy dựa trên mật mã** cho sàn thương mại điện tử đa bên thu nhỏ, tập trung vào việc chứng minh các luồng bảo mật thay vì lập trình đầy đủ giao diện/tính năng mua bán. Hệ thống tích hợp **3 track PoC cốt lõi** trong cùng một lab Docker Compose:

* **Track B (Object / Tenant Access):** Kiểm soát truy cập ở cả Gateway (`envoy`) lẫn tầng nghiệp vụ (`order-service` + `opa`) nhằm chặn lỗi BOLA, BFLA và truy cập chéo gian hàng (cross-tenant).
* **Track D (Data Protection):** Bảo vệ dữ liệu nhạy cảm (PII) trong database bằng mã hóa AEAD (AES-256-GCM) kết hợp **Envelope Encryption** và xoay vòng khóa thông qua `vault` (Transit Engine).
* **Track E (Signed Transaction / Webhook):** Xác thực callback thanh toán từ cổng thanh toán giả lập (`psp-mock`) bằng **HTTP Message Signatures (RFC 9421) + Content-Digest (RFC 9530)**, chống phát lại (`timestamp/nonce`) và kiểm tra máy trạng thái đơn hàng.

Mỗi kịch bản đều được chạy ở 2 chế độ **baseline (yếu)** và **mitigated (đã bảo vệ)** để chứng minh khả năng chặn tấn công (`false allow = 0`) và đo lường chi phí hiệu năng (`p50/p95/p99`, throughput, số lần gọi KMS).

---

### 2. Tổng cộng bao nhiêu container?

Hệ thống gồm **8 container lõi** chạy trong Docker Compose (hoặc **9 container** nếu đóng gói cả `test-runner` chạy `pytest`/`k6` vào Docker thay vì chạy trực tiếp trên máy host):

1. `envoy` (Edge / API Gateway)
2. `keycloak` (Identity Provider / Auth Server)
3. `opa` (Policy Decision Point / PDP)
4. `order-service` (Service Workload — Python FastAPI)
5. `payment-adapter` (Service Workload — Python FastAPI)
6. `psp-mock` (Cổng thanh toán giả lập — Python FastAPI)
7. `postgres` (Database lưu đơn hàng, PII mã hóa, nonce, audit log)
8. `vault` (KMS/HSM giả lập — HashiCorp Vault Transit Engine)

*(Tùy chọn thứ 9)*: `test-runner` để tự động hóa kiểm thử bảo mật và bắn tải benchmark.

---

### 3. Ước tính tài nguyên và chi phí phần cứng

Đây là mô hình lab nhẹ, hoàn toàn có thể chạy mượt trên **máy tính cá nhân** (0 đồng chi phí cloud):

| Thành phần | RAM ước tính (chạy ổn định) | CPU ước tính | Ghi chú tài nguyên |
| --- | --- | --- | --- |
| `keycloak` | 512 MB – 1 GB | 0.5 – 1.0 vCPU | Nặng nhất do chạy trên JVM |
| `postgres` | 256 – 512 MB | 0.25 – 0.5 vCPU | Lưu trữ dữ liệu & bảng nonce/audit |
| `vault` | 128 – 256 MB | 0.25 vCPU | Chạy Transit Engine nhẹ |
| `envoy` + `opa` | 128 – 256 MB | 0.25 – 0.5 vCPU | Xử lý proxy & đánh giá policy nhanh |
| 3 service FastAPI (`order`, `payment`, `psp`) | 200 – 384 MB | 0.25 – 0.5 vCPU | Tổng cộng ~64–128 MB mỗi service |
| **Tổng cộng cho Docker** | **~1.3 – 2.5 GB RAM** | **2 – 4 vCPU** | **Ổ cứng: ~5 – 10 GB** (images + volumes) |

* **Chạy Local (khuyến nghị cho đồ án):** Máy host nên có tối thiểu **8 GB RAM** (thoải mái nhất là **16 GB RAM**) để cấp 4 GB cho Docker/WSL2 và phần còn lại cho OS, IDE và trình duyệt. **Chi phí: 0 VNĐ.**
* **Nếu triển khai lên Cloud (VPS/VM để demo từ xa):** Cần 1 máy ảo cấu hình **2–4 vCPU, 4–8 GB RAM, 20–30 GB SSD**, chi phí tham khảo khoảng **$20 – $48 / tháng** (~500.000 – 1.200.000 VNĐ/tháng). Nếu dùng dịch vụ KMS quản lý thật (AWS KMS / GCP KMS) thì sẽ phát sinh thêm phí theo số lần gọi API mã hóa/giải mã (do đó mới cần cache DEK trong Track D).

---

### 4. Các cân nhắc quan trọng khi vận hành

* **Thứ tự khởi động và kiểm tra sức khỏe (Healthcheck):** `keycloak`, `postgres` và `vault` khởi động chậm hơn các service Python. Cần cấu hình `healthcheck` và `depends_on` rõ ràng trong `docker-compose.yml`, nếu không `order-service` hoặc `envoy` sẽ lỗi kết nối JWKS/DB/KMS lúc mới `docker compose up`.
* **Quản lý khóa và xoay vòng khóa (`vault`):** Khi xoay vòng KEK sang version mới (`key_version`), hệ thống phải **đọc giải mã được bản ghi cũ** bằng version cũ và **mã hóa bản ghi mới** bằng version mới mà không gây gián đoạn. Ngoài ra, tránh dùng hardcoded root token hoặc chế độ dev của Vault khi đưa ra ngoài môi trường thử nghiệm.
* **Chi phí độ trễ (Latency overhead) & Caching:** Gọi `vault` để unwrap DEK trên từng request sẽ làm tăng mạnh độ trễ p95/p99 và tốn phí nếu lên cloud. Do đó cần thiết kế **cache DEK ngắn hạn trong bộ nhớ** (kèm TTL và xóa khi cần thu hồi/xoay vòng) và đo đạc so sánh trực tiếp giữa hai cách.


* **Đồng bộ thời gian (Clock skew) & Dọn dẹp bảng Nonce:** Các cơ chế chống replay (JWT `exp`, RFC 9421 `timestamp`) yêu cầu đồng hồ các container đồng bộ. Bảng `used_nonces` trong PostgreSQL sẽ phình to liên tục khi chịu tải cao, cần đặt TTL hoặc job dọn dẹp định kỳ cho các nonce đã hết hạn cửa sổ thời gian.
* **Che giấu thông tin nhạy cảm trong log (Redaction):** Khi bật log ở `envoy`, `order-service`, `payment-adapter` hay ghi `audit_logs`, tuyệt đối không ghi raw JWT, `wrapped_dek`, khóa bí mật hoặc PII dạng plaintext ra log.


* **Tái lập và phạm vi bảo mật:** Nên tách cấu hình bằng biến môi trường (`SECURITY_MODE=baseline|mitigated`) để giữ môi trường benchmark công bằng. Đồng thời, trong báo cáo cần nêu rõ phần nào là giả lập (`psp-mock`, Vault dev/lab), chỉ sử dụng dữ liệu tổng hợp (synthetic PII) và không tuyên bố hệ thống đã đạt chuẩn production hay PCI-compliant chỉ từ PoC.


# Phần 5. Dữ liệu mẫu và tạo sinh dữ liệu cho đồ án

Bộ dữ liệu ở lượt trước mới phủ được **phần danh tính hợp lệ và dữ liệu mẫu cơ bản**, nên **chưa đủ** để chạy hết các kịch bản kiểm thử phủ định (*negative tests*) và xuất bằng chứng theo chuẩn Test Corpus **D1, D2, D4, D5, D6, D7** của đề tài.

---

### 1. Những phần còn thiếu cần bổ sung cho Track B + D + E

* **D1 (Token test metadata):** Chưa có các trường phục vụ kiểm thử token lỗi (`iss`, `kid`, `exp`, `token_state` như hết hạn, sai `aud`, sai `iss`, `kid` cũ sau xoay vòng).
* **D2 (Authorization Matrix — Track B):** Thiếu hẳn bảng ground-truth `Allow/Deny` kết hợp `principal + role/tenant + action + object owner + state + policy_version` để tự động hóa kiểm thử BOLA, BFLA và cross-tenant.
* **D4 (State machine & biến thể Webhook — Track E):** Thiếu danh sách các bước chuyển trạng thái hợp lệ/không hợp lệ và các ca kiểm thử cụ thể (sai chữ ký, sửa `amount`, phát lại đúng gói cũ, `timestamp` quá hạn, callback đến sau khi đơn đã `CAPTURED`).
* **D5 (Test case mã hóa & KMS — Track D):** Thiếu các ca kiểm thử âm tính cho Envelope Encryption như tráo đổi `AAD` giữa hai bản ghi, giải mã trái phép, và kiểm tra trước/sau khi xoay vòng khóa (`key_version` 1 → 2).
* **D6 (Kịch bản Benchmark):** Thiếu schema lưu kết quả đo hiệu năng (`p50/p95/p99`, `req/s`, `KMS calls`, `bytes/token/signature`).
* **D7 (Audit / Evidence Schema):** Thiếu cấu trúc bản ghi log hợp nhất có `trace_id`, mã quyết định phân quyền, `policy_version`, `key_version`, chuyển trạng thái và trường chống chỉnh sửa (`prev_hash` / `entry_hash`).



---

### 2. Bộ thiết kế dữ liệu thống nhất (Full Corpus cho Track B + D + E)

Tất cả file đặt trong `tests/corpus/`, dùng chung quy ước tiền tố (`usr_*`, `ten_*`, `lst_*`, `ord_*`, `pi_*`, `kek-*`, `trc_*`) và **chỉ chứa dữ liệu tổng hợp (synthetic)**, tuyệt đối không có PAN thật, private key hay full token.

#### A. Danh tính & Token Cases (`D1_identities_tokens.json`)

Dùng chung cho `keycloak` seed và kiểm thử xác thực biên (`envoy`):

```json
{
  "principals": [
    {
      "sub": "usr_buyer_a",
      "actor_type": "buyer",
      "role": "buyer",
      "tenant_id": null,
      "aud": "order-api",
      "scopes": ["order:create", "order:read"]
    },
    {
      "sub": "usr_buyer_b",
      "actor_type": "buyer",
      "role": "buyer",
      "tenant_id": null,
      "aud": "order-api",
      "scopes": ["order:create", "order:read"]
    },
    {
      "sub": "usr_seller_x",
      "actor_type": "seller",
      "role": "seller",
      "tenant_id": "ten_shop_x",
      "aud": "order-api",
      "scopes": ["listing:write", "order:read"]
    },
    {
      "sub": "usr_seller_y",
      "actor_type": "seller",
      "role": "seller",
      "tenant_id": "ten_shop_y",
      "aud": "order-api",
      "scopes": ["listing:write", "order:read"]
    },
    {
      "sub": "usr_op_admin",
      "actor_type": "operator",
      "role": "operator",
      "tenant_id": "ten_platform",
      "aud": ["order-api", "kms-admin"],
      "scopes": ["order:refund", "key:rotate"]
    },
    {
      "sub": "svc_order",
      "actor_type": "service",
      "role": "service",
      "tenant_id": "ten_platform",
      "aud": "payment-adapter",
      "scopes": ["payment:init"]
    },
    {
      "sub": "svc_payment",
      "actor_type": "service",
      "role": "service",
      "tenant_id": "ten_platform",
      "aud": "order-api",
      "scopes": ["order:state_update"]
    },
    {
      "sub": "ext_psp_mock",
      "actor_type": "partner_psp",
      "role": "partner_psp",
      "tenant_id": "ext_psp",
      "aud": "webhook-endpoint",
      "scopes": ["webhook:payment_event"]
    }
  ],
  "token_test_cases": [
    { "case_id": "T1_VALID", "sub": "usr_buyer_a", "iss": "kc-lab", "aud": "order-api", "kid": "jwks-v1", "exp_offset_s": 300, "expected": "ALLOW" },
    { "case_id": "T2_EXPIRED", "sub": "usr_buyer_a", "iss": "kc-lab", "aud": "order-api", "kid": "jwks-v1", "exp_offset_s": -60, "expected": "DENY_401" },
    { "case_id": "T3_WRONG_AUD", "sub": "usr_buyer_a", "iss": "kc-lab", "aud": "admin-api", "kid": "jwks-v1", "exp_offset_s": 300, "expected": "DENY_401" },
    { "case_id": "T4_WRONG_ISS", "sub": "usr_buyer_a", "iss": "evil-idp", "aud": "order-api", "kid": "jwks-v1", "exp_offset_s": 300, "expected": "DENY_401" },
    { "case_id": "T5_UNKNOWN_KID", "sub": "usr_buyer_a", "iss": "kc-lab", "aud": "order-api", "kid": "jwks-unknown", "exp_offset_s": 300, "expected": "DENY_401" }
  ]
}

```

#### B. Ma trận phân quyền Ground-Truth (`D2_authz_matrix.json` — Track B)

```json
{
  "policy_version": "v1.0.0",
  "cases": [
    { "id": "A1", "principal": "usr_buyer_a", "action": "order:read", "resource": "ord_0001", "owner": "usr_buyer_a", "tenant": "ten_shop_x", "state": "CREATED", "expected": "ALLOW" },
    { "id": "A2", "principal": "usr_buyer_b", "action": "order:read", "resource": "ord_0001", "owner": "usr_buyer_a", "tenant": "ten_shop_x", "state": "CREATED", "expected": "DENY", "threat": "BOLA" },
    { "id": "A3", "principal": "usr_seller_x", "action": "listing:write", "resource": "lst_x_001", "owner": "usr_seller_x", "tenant": "ten_shop_x", "state": "ACTIVE", "expected": "ALLOW" },
    { "id": "A4", "principal": "usr_seller_y", "action": "listing:write", "resource": "lst_x_001", "owner": "usr_seller_x", "tenant": "ten_shop_x", "state": "ACTIVE", "expected": "DENY", "threat": "CROSS_TENANT" },
    { "id": "A5", "principal": "usr_seller_x", "action": "order:read", "resource": "ord_0001", "owner": "usr_buyer_a", "tenant": "ten_shop_x", "state": "CAPTURED", "expected": "ALLOW" },
    { "id": "A6", "principal": "usr_seller_y", "action": "order:read", "resource": "ord_0001", "owner": "usr_buyer_a", "tenant": "ten_shop_x", "state": "CAPTURED", "expected": "DENY", "threat": "CROSS_TENANT" },
    { "id": "A7", "principal": "usr_buyer_a", "action": "order:refund", "resource": "ord_0001", "owner": "usr_buyer_a", "tenant": "ten_shop_x", "state": "CAPTURED", "expected": "DENY", "threat": "BFLA" },
    { "id": "A8", "principal": "usr_op_admin", "action": "order:refund", "resource": "ord_0001", "owner": "usr_buyer_a", "tenant": "ten_shop_x", "state": "CAPTURED", "expected": "ALLOW" },
    { "id": "A9", "principal": "usr_op_admin", "action": "order:refund", "resource": "ord_0002", "owner": "usr_buyer_a", "tenant": "ten_shop_x", "state": "CREATED", "expected": "DENY", "threat": "INVALID_STATE" }
  ]
}

```

#### C. Dữ liệu nghiệp vụ nền (`fixtures/catalog_pii_orders.json`)

```json
{
  "listings": [
    { "listing_id": "lst_x_001", "seller_id": "usr_seller_x", "tenant_id": "ten_shop_x", "title": "Sample Keyboard", "price": 1500000, "currency": "VND", "status": "ACTIVE" },
    { "listing_id": "lst_y_001", "seller_id": "usr_seller_y", "tenant_id": "ten_shop_y", "title": "Sample Mouse", "price": 750000, "currency": "VND", "status": "ACTIVE" }
  ],
  "pii_samples": {
    "usr_buyer_a": { "email": "buyer.a@example.test", "phone": "+84900000001", "address": "So 1 Duong Mau, Phuong Test, TP Gia Lap" },
    "usr_buyer_b": { "email": "buyer.b@example.test", "phone": "+84900000002", "address": "So 2 Duong Mau, Phuong Test, TP Gia Lap" }
  },
  "orders": [
    { "order_id": "ord_0001", "buyer_id": "usr_buyer_a", "seller_id": "usr_seller_x", "tenant_id": "ten_shop_x", "listing_id": "lst_x_001", "amount": 1500000, "currency": "VND", "state": "PAYMENT_PENDING" },
    { "order_id": "ord_0002", "buyer_id": "usr_buyer_a", "seller_id": "usr_seller_x", "tenant_id": "ten_shop_x", "listing_id": "lst_x_001", "amount": 1500000, "currency": "VND", "state": "CREATED" }
  ]
}

```

#### D. Luồng giao dịch, State Machine & Webhook Cases (`D4_transaction_flows.json` — Track E)

```json
{
  "allowed_transitions": {
    "CREATED": ["PAYMENT_PENDING", "CANCELLED"],
    "PAYMENT_PENDING": ["AUTHORIZED", "CAPTURED", "CANCELLED"],
    "AUTHORIZED": ["CAPTURED", "CANCELLED"],
    "CAPTURED": ["FULFILLING", "REFUNDED"],
    "FULFILLING": ["COMPLETED", "REFUNDED"],
    "COMPLETED": ["REFUNDED"],
    "CANCELLED": [],
    "REFUNDED": []
  },
  "webhook_cases": [
    { "case_id": "W1_VALID_CAPTURE", "order_id": "ord_0001", "payment_intent_id": "pi_0001", "psp_token": "tok_sandbox_9999_0001", "amount": 1500000, "currency": "VND", "idempotency_key": "idem_0001", "event_state": "CAPTURED", "nonce": "n_0001", "signature_status": "VALID", "replay_class": "NONE", "expected": "ALLOW" },
    { "case_id": "W2_TAMPERED_AMOUNT", "order_id": "ord_0001", "payment_intent_id": "pi_0001", "psp_token": "tok_sandbox_9999_0001", "amount": 1000, "currency": "VND", "idempotency_key": "idem_0002", "event_state": "CAPTURED", "nonce": "n_0002", "signature_status": "DIGEST_MISMATCH", "replay_class": "NONE", "expected": "DENY_401" },
    { "case_id": "W3_FORGED_KEY", "order_id": "ord_0001", "payment_intent_id": "pi_0001", "psp_token": "tok_sandbox_9999_0001", "amount": 1500000, "currency": "VND", "idempotency_key": "idem_0003", "event_state": "CAPTURED", "nonce": "n_0003", "signature_status": "INVALID_SIG", "replay_class": "NONE", "expected": "DENY_401" },
    { "case_id": "W4_REPLAY_EXACT", "order_id": "ord_0001", "payment_intent_id": "pi_0001", "psp_token": "tok_sandbox_9999_0001", "amount": 1500000, "currency": "VND", "idempotency_key": "idem_0001", "event_state": "CAPTURED", "nonce": "n_0001", "signature_status": "VALID", "replay_class": "EXACT_NONCE", "expected": "DENY_409" },
    { "case_id": "W5_STALE_TIMESTAMP", "order_id": "ord_0001", "payment_intent_id": "pi_0001", "psp_token": "tok_sandbox_9999_0001", "amount": 1500000, "currency": "VND", "idempotency_key": "idem_0004", "event_state": "CAPTURED", "nonce": "n_0004", "signature_status": "VALID", "replay_class": "EXPIRED_TS", "expected": "DENY_401" },
    { "case_id": "W6_INVALID_STATE", "order_id": "ord_0002", "payment_intent_id": "pi_0002", "psp_token": "tok_sandbox_9999_0002", "amount": 1500000, "currency": "VND", "idempotency_key": "idem_0005", "event_state": "REFUNDED", "nonce": "n_0005", "signature_status": "VALID", "replay_class": "NONE", "expected": "DENY_409" }
  ]
}

```

#### E. Bảo vệ dữ liệu & KMS Cases (`D5_data_protection.json` — Track D)

```json
{
  "keys_metadata": [
    { "key_id": "kek-pii-orders", "purpose": "envelope_wrap_dek", "algorithm": "aes256-gcm96", "current_version": 1, "exportable": false },
    { "key_id": "psp-webhook-ed25519", "purpose": "verify_rfc9421", "algorithm": "ed25519", "current_version": 1, "exportable": "public_only" }
  ],
  "cases": [
    { "case_id": "P1_NORMAL_DECRYPT", "field_class": "PII", "encryption_mode": "AES-256-GCM+ENVELOPE", "key_version": 1, "aad": "ten_shop_x:ord_0001:v1", "kms_action": "unwrap_dek", "caller": "svc_order", "expected": "ALLOW" },
    { "case_id": "P2_AAD_SWAP_ATTACK", "field_class": "PII", "encryption_mode": "AES-256-GCM+ENVELOPE", "key_version": 1, "aad": "ten_shop_y:ord_0002:v1", "kms_action": "unwrap_dek", "caller": "svc_order", "expected": "DENY_TAG_FAIL" },
    { "case_id": "P3_UNAUTH_KMS_CALL", "field_class": "PII", "encryption_mode": "AES-256-GCM+ENVELOPE", "key_version": 1, "aad": "ten_shop_x:ord_0001:v1", "kms_action": "unwrap_dek", "caller": "svc_payment", "expected": "DENY_403" },
    { "case_id": "P4_ROTATE_READ_OLD", "field_class": "PII", "encryption_mode": "AES-256-GCM+ENVELOPE", "key_version": 1, "active_kek_version": 2, "aad": "ten_shop_x:ord_0001:v1", "kms_action": "unwrap_dek", "caller": "svc_order", "expected": "ALLOW" },
    { "case_id": "P5_ROTATE_WRITE_NEW", "field_class": "PII", "encryption_mode": "AES-256-GCM+ENVELOPE", "key_version": 2, "active_kek_version": 2, "aad": "ten_shop_x:ord_0003:v2", "kms_action": "wrap_dek", "caller": "svc_order", "expected": "ALLOW" }
  ]
}

```

#### F. Schema Benchmark (`D6_performance.csv`) & Audit Log (`D7_audit_schema.json`)

* **`D6_performance.csv` (header chuẩn):**
```csv
scenario,mode,crypto_mechanism,concurrency,p50_ms,p95_ms,p99_ms,rps,cpu_pct,kms_calls_per_req,bytes_overhead
track_b_order_read,baseline,gateway_only,50,12.4,24.1,38.0,420,31.2,0,0
track_b_order_read,mitigated,gateway_plus_opa,50,15.8,29.7,44.5,365,38.0,0,0
track_d_pii_read,mitigated,vault_per_request,50,41.2,78.3,112.0,140,44.5,1,248
track_d_pii_read,mitigated,cached_dek_ttl60s,50,16.1,30.2,46.0,355,36.8,0.02,248

```


* **`D7_audit_event.json` (mẫu 1 dòng JSONL đã ẩn secret/PII):**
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
  "prev_hash": "sha256:0000...genesis",
  "entry_hash": "sha256:a1b2...computed"
}

```



---

### 3. Thứ tự dùng trong thực tế

1. Chạy `seed.py` (cố định `random.seed(42)`) đọc `D1_identities_tokens.json` và `catalog_pii_orders.json` để nạp Keycloak, PostgreSQL và metadata khóa.
2. Chạy `pytest` đọc trực tiếp `D2`, `D4`, `D5` để kiểm thử đồng thời hai chế độ `SECURITY_MODE=baseline` và `mitigated`.
3. Chạy `k6` / `locust` xuất số liệu đúng header `D6_performance.csv` và chạy script lọc redact trước khi lưu `D7_audit_logs.jsonl` vào thư mục `evidence/`.