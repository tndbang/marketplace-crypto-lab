# STRUCT.md — Cấu trúc thư mục & ánh xạ Container

Dự án: **Cryptographic Trust Architecture for Online Marketplace (Track B + D + E)**  
Môn: **NT219 / NT2205 — Capstone Project 17**  
Mô hình triển khai: **Docker Compose (8 container lõi) + CLI Test/Benchmark (`pytest` + `rich` + `k6`/`locust`)**

---

## 1. Sơ đồ ánh xạ Container ↔ Thư mục

| Container (`docker-compose.yml`) | Công nghệ | Ánh xạ Actor / Thành phần | Track | Thư mục nguồn / cấu hình |
| :--- | :--- | :--- | :--- | :--- |
| `envoy` | Envoy Proxy | Edge / API Gateway (TB1/TB2) | B, E | `infra/envoy/` |
| `keycloak` | Keycloak | Identity Provider (IdP / Auth Server) | B, E | `infra/keycloak/` |
| `opa` | Open Policy Agent | Policy Decision Point (PDP) | B | `policies/` |
| `vault` | HashiCorp Vault (Transit) | KMS / HSM / Secrets Service | D, E | `infra/vault/` |
| `postgres` | PostgreSQL 16 | Data Store (Orders, PII mã hóa, Nonces, Audit) | B, D, E | `infra/postgres/` |
| `order-service` | Python 3.11 + FastAPI | Service Workload (Order, Listing, PII, State Machine) | B, D, E | `services/order-service/` |
| `payment-adapter` | Python 3.11 + FastAPI | Service Workload (Payment Init, RFC 9421 Verifier) | E | `services/payment-adapter/` |
| `psp-mock` | Python 3.11 + FastAPI | Actor: PSP / Payment Gateway | E | `services/psp-mock/` |
| *(Host / Optional)* `test-runner` | Python (`pytest`, `httpx`, `rich`) + `k6` | Actors: Buyer, Seller, Operator | B, D, E | `tests/` |

---

## 2. Cây thư mục chi tiết

```text
marketplace-crypto-lab/
├── docker-compose.yml              # Điều phối 8 container lõi + mạng nội bộ + healthchecks + volumes
├── .env.example                    # Mẫu biến môi trường (SECURITY_MODE, DEK_CACHE_TTL, Vault addr, DB creds)
├── .gitignore                      # Chặn commit .env, private keys, *.pem, raw JWT, dữ liệu runtime
├── Makefile                        # Lệnh tắt: up, down, seed, test-baseline, test-mitigated, bench
├── README.md                       # Hướng dẫn chạy nhanh & tái lập thí nghiệm
├── STRUCT.md                       # Tài liệu cấu trúc thư mục này
├── REFERENCE.md                    # Quy ước dữ liệu, định danh, corpus D1–D7 & thủ tục seed
├── PLAN.md                         # Lộ trình 6 giai đoạn triển khai cho coding agent
│
├── infra/
│   ├── keycloak/
│   │   └── realm-marketplace.json  # Export realm: clients, roles, users mẫu (usr_buyer_a/b, usr_seller_x/y, usr_op_admin), protocol mappers (tenant_id)
│   ├── envoy/
│   │   └── envoy.yaml              # Cấu hình TLS/HTTP edge, kiểm tra JWT thô qua JWKS, route /orders, /listings, /webhooks/psp
│   ├── vault/
│   │   └── init-vault.sh           # Script bật transit engine, tạo KEK kek-pii-orders, tạo policy least-privilege cho svc_order
│   └── postgres/
│       └── init.sql                # Schema DB: listings, orders, payment_intents, used_nonces, audit_logs (append-only)
│
├── policies/
│   ├── authz.rego                  # Luật ABAC/RBAC/Tenant/Object/State cho Track B (OPA)
│   └── authz_test.rego             # Unit test nội bộ cho file Rego (opa test)
│
├── services/
│   ├── order-service/              # [Container: order-service]
│   │   ├── Dockerfile              # Đóng gói FastAPI service
│   │   ├── requirements.txt        # fastapi, uvicorn, httpx, psycopg[binary], cryptography, pydantic, pyjwt
│   │   └── app/
│   │       ├── __init__.py
│   │       ├── main.py             # Entrypoint FastAPI, đăng ký routes, middleware gắn trace_id & redaction
│   │       ├── config.py           # Đọc ENV: SECURITY_MODE, DEK_CACHE_TTL, OPA_URL, VAULT_URL, DATABASE_URL
│   │       ├── auth.py             # Parse & verify JWT (alg allow-list, iss, aud, kid, exp)
│   │       ├── policy_client.py    # Gọi OPA POST /v1/data/authz/allow (bỏ qua khi SECURITY_MODE=baseline)
│   │       ├── crypto_envelope.py  # AES-256-GCM + CSPRNG DEK + AAD binding + Vault Transit wrap/unwrap + DEK cache
│   │       ├── state_machine.py    # Quy tắc chuyển trạng thái đơn hàng (CREATED -> PAYMENT_PENDING -> ... )
│   │       ├── audit.py            # Ghi audit_logs dạng hash-chain (prev_hash -> entry_hash) đã redact PII/token
│   │       ├── db.py               # Connection pool PostgreSQL & các hàm truy vấn
│   │       └── routes.py           # /health, /listings, /orders, /orders/{id}/pay, /internal/orders/{id}/state
│   │
│   ├── payment-adapter/            # [Container: payment-adapter]
│   │   ├── Dockerfile
│   │   ├── requirements.txt        # fastapi, uvicorn, httpx, psycopg[binary], cryptography, pydantic, pyjwt
│   │   └── app/
│   │       ├── __init__.py
│   │       ├── main.py             # Entrypoint FastAPI
│   │       ├── config.py           # Đọc ENV: SECURITY_MODE, PSP_URL, ORDER_SERVICE_URL, DATABASE_URL, PSP_PUBLIC_KEY
│   │       ├── rfc9421.py          # Verify HTTP Message Signatures (RFC 9421) + Content-Digest (RFC 9530) + timestamp skew
│   │       ├── replay.py           # Kiểm tra & lưu nonce/idempotency_key vào bảng used_nonces
│   │       ├── audit.py            # Ghi audit_logs cho sự kiện webhook/payment (đã redact)
│   │       ├── db.py               # Truy vấn payment_intents & used_nonces
│   │       └── routes.py           # /health, /payments/init, /webhooks/psp
│   │
│   └── psp-mock/                   # [Container: psp-mock]
│       ├── Dockerfile
│       ├── requirements.txt        # fastapi, uvicorn, httpx, cryptography, pydantic
│       └── app/
│           ├── __init__.py
│           ├── main.py             # Entrypoint FastAPI
│           ├── signer.py           # Ký HTTP request bằng Ed25519 theo RFC 9421 + tạo header Content-Digest (RFC 9530)
│           └── routes.py           # /health, /intents, /simulate/webhook (hỗ trợ các class: VALID, TAMPERED_AMOUNT, INVALID_SIG, REPLAY_EXACT, EXPIRED_TS, ROTATED_KEY)
│
├── tests/
│   ├── corpus/                     # Dữ liệu ground-truth chuẩn (chỉ synthetic, KHÔNG chứa secret thật)
│   │   ├── D1_identities_tokens.json
│   │   ├── D2_authz_matrix.json
│   │   ├── D4_transaction_flows.json
│   │   ├── D5_data_protection.json
│   │   └── fixtures/
│   │       └── catalog_pii_orders.json
│   ├── seed.py                     # Script nạp dữ liệu cố định (random.seed(42)) vào Postgres + tạo đơn mẫu
│   ├── helpers.py                  # Hàm tiện ích: lấy JWT từ Keycloak, tạo JWT lỗi (T2–T6), in bảng bằng rich
│   ├── security_tests/
│   │   ├── test_d1_tokens.py       # Kiểm thử token hết hạn, sai aud/iss/kid, alg confusion (T1–T6)
│   │   ├── test_d2_authz.py        # Track B: Kiểm thử BOLA, BFLA, cross-tenant, state (A1–A9)
│   │   ├── test_d4_webhooks.py     # Track E: Kiểm thử RFC 9421, digest mismatch, replay, state machine (W1–W7)
│   │   ├── test_d5_data_kms.py     # Track D: Dump DB, tráo AAD, gọi KMS trái phép, xoay vòng khóa (P0–P5)
│   │   └── test_d7_audit.py        # Kiểm tra redaction (không lọt JWT/PII) & tamper hash-chain
│   └── benchmarks/
│       ├── bench_runner.py         # Chạy đo p50/p95/p99, throughput, KMS calls cho Track B, D, E
│       └── k6_scenarios.js         # Kịch bản bắn tải (tùy chọn thay thế hoặc song song bench_runner.py)
│
└── evidence/                       # Đầu ra thực nghiệm (đã redact trước khi commit)
    ├── baseline/                   # Output pytest (CLI) ở SECURITY_MODE=baseline
    ├── mitigated/                  # Output pytest (CLI) ở SECURITY_MODE=mitigated
    ├── benchmarks/
    │   └── D6_performance.csv      # Kết quả benchmark theo schema chuẩn
    └── audit/
        └── D7_audit_logs.jsonl     # Mẫu audit log đã ẩn token/PII
```

---

## 3. Quy tắc ranh giới thư mục
1. **Không chia sẻ code trực tiếp bằng symlink**: Mỗi service trong `services/` có `Dockerfile` và `requirements.txt` độc lập để build ổn định trên mọi máy.
2. **Không lưu khóa bí mật vào `tests/corpus/` hoặc `evidence/`**: Private key ký webhook của `psp-mock`, mật khẩu lab và Vault token chỉ được nạp qua `.env` hoặc sinh tạm lúc container khởi động.
3. **Mọi dữ liệu kiểm thử đều truy vết về `tests/corpus/`**: Cả `seed.py` và toàn bộ file trong `tests/security_tests/` đều đọc từ `tests/corpus/`, không hardcode ID ngẫu nhiên rải rác.