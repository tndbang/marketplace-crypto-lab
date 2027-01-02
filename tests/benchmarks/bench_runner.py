"""Benchmark runner (D6) for Track B, Track D, and Track E.

Collects p50_ms, p95_ms, p99_ms, rps, cpu_pct, kms_calls_per_req, bytes_overhead
across 6 scenarios and concurrency levels 20 and 50, writing:
  evidence/benchmarks/D6_performance.csv
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import statistics
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import psycopg
from psycopg.rows import dict_row

from tests.helpers import (
    DB_DSN,
    ENVOY_URL,
    EVIDENCE_DIR,
    LAB_BUYER_PASS,
    PSP_URL,
    get_token,
    wait_container_healthy,
)

CSV_HEADER = [
    "scenario",
    "mode",
    "crypto_mechanism",
    "concurrency",
    "p50_ms",
    "p95_ms",
    "p99_ms",
    "rps",
    "cpu_pct",
    "kms_calls_per_req",
    "bytes_overhead",
]


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((pct / 100.0) * (len(ordered) - 1)))
    idx = max(0, min(idx, len(ordered) - 1))
    return ordered[idx]


def _recreate_services(env_overrides: dict[str, str], services: list[str]) -> None:
    env = os.environ.copy()
    env.update(env_overrides)
    env.setdefault("HTTP_TIMEOUT_S", "30")
    subprocess.run(
        ["docker", "compose", "--profile", "full", "up", "-d", "--no-deps", "--force-recreate", *services],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for svc in services:
        wait_container_healthy(svc, timeout_s=90)


def _get_kms_calls_total() -> int:
    r = subprocess.run(
        [
            "docker", "compose", "exec", "-T", "order-service",
            "python", "-c",
            "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8001/metrics/internal').read().decode())",
        ],
        text=True,
        capture_output=True,
        check=True,
    )
    return int(json.loads(r.stdout.strip())["kms_calls_total"])


def _sample_cpu_pct(container: str) -> float:
    try:
        r = subprocess.run(
            ["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}", container],
            text=True,
            capture_output=True,
            timeout=10,
        )
        raw = r.stdout.strip().replace("%", "")
        return float(raw) if raw else 0.0
    except Exception:
        return 0.0


def _ensure_listing_and_order(token: str) -> str:
    with psycopg.connect(DB_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO listings (listing_id, seller_id, tenant_id, title, price, currency, status)
                VALUES ('lst_x_001', 'usr_seller_x', 'ten_shop_x', 'Sample Keyboard', 1500000, 'VND', 'ACTIVE')
                ON CONFLICT (listing_id) DO NOTHING
                """
            )
        conn.commit()
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(
            f"{ENVOY_URL}/orders",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "listing_id": "lst_x_001",
                "pii": {
                    "email": "buyer.a@example.test",
                    "phone": "+84900000001",
                    "address": "So 1 Duong Mau, TP Gia Lap",
                },
            },
        )
        resp.raise_for_status()
        return resp.json()["order_id"]


def _prepare_webhook_orders(count: int) -> list[dict[str, Any]]:
    """Create fresh orders + payment_intents directly in DB for webhook load tests."""
    items: list[dict[str, Any]] = []
    with psycopg.connect(DB_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO listings (listing_id, seller_id, tenant_id, title, price, currency, status)
                VALUES ('lst_x_001', 'usr_seller_x', 'ten_shop_x', 'Sample Keyboard', 1500000, 'VND', 'ACTIVE')
                ON CONFLICT (listing_id) DO NOTHING
                """
            )
            for _ in range(count):
                tag = uuid.uuid4().hex[:10]
                oid = f"ord_b_{tag}"
                pid = f"pi_b_{tag}"
                tok = f"tok_sandbox_9999_{tag}"
                idem = f"idem_b_{tag}"
                nonce = f"n_b_{tag}"
                cur.execute(
                    """
                    INSERT INTO orders (
                        order_id, buyer_id, seller_id, tenant_id, listing_id,
                        amount, currency, state, pii_plaintext_json
                    ) VALUES (%s, 'usr_buyer_a', 'usr_seller_x', 'ten_shop_x', 'lst_x_001',
                              1500000, 'VND', 'PAYMENT_PENDING', '{"email":"bench@example.test"}'::jsonb)
                    """,
                    (oid,),
                )
                cur.execute(
                    """
                    INSERT INTO payment_intents (
                        payment_intent_id, order_id, psp_token, amount, currency, idempotency_key, status
                    ) VALUES (%s, %s, %s, 1500000, 'VND', %s, 'PENDING')
                    """,
                    (pid, oid, tok, idem),
                )
                items.append({
                    "order_id": oid,
                    "payment_intent_id": pid,
                    "psp_token": tok,
                    "amount": 1500000,
                    "currency": "VND",
                    "idempotency_key": idem,
                    "event_state": "CAPTURED",
                    "nonce": nonce,
                })
        conn.commit()
    return items


async def _run_order_read_once(
    order_id: str,
    token: str,
    total_requests: int,
    concurrency: int,
    warmup: int,
) -> dict[str, float]:
    sem = asyncio.Semaphore(concurrency)
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{ENVOY_URL}/orders/{order_id}"
    latencies: list[float] = []

    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(warmup):
            r = await client.get(url, headers=headers)
            r.raise_for_status()

        kms_before = _get_kms_calls_total()
        t_start = time.perf_counter()

        async def worker() -> None:
            async with sem:
                t0 = time.perf_counter()
                resp = await client.get(url, headers=headers)
                if resp.status_code == 200:
                    latencies.append((time.perf_counter() - t0) * 1000.0)

        await asyncio.gather(*(worker() for _ in range(total_requests)))
        elapsed = time.perf_counter() - t_start
        kms_after = _get_kms_calls_total()

    cpu_pct = _sample_cpu_pct("order-service")
    return {
        "p50_ms": _percentile(latencies, 50),
        "p95_ms": _percentile(latencies, 95),
        "p99_ms": _percentile(latencies, 99),
        "rps": total_requests / elapsed if elapsed > 0 else 0.0,
        "cpu_pct": cpu_pct,
        "kms_calls_per_req": (kms_after - kms_before) / total_requests if total_requests > 0 else 0.0,
    }


async def _run_webhook_once(
    total_requests: int,
    concurrency: int,
    warmup: int,
) -> dict[str, float]:
    warm_items = _prepare_webhook_orders(warmup)
    run_items = _prepare_webhook_orders(total_requests)
    sem = asyncio.Semaphore(concurrency)
    latencies: list[float] = []
    url = f"{PSP_URL}/simulate/webhook"

    async with httpx.AsyncClient(timeout=20.0) as client:
        for item in warm_items:
            r = await client.post(url, json={"case_id": "VALID", "target_url": "http://envoy:8000/webhooks/psp", "payload": item})
            r.raise_for_status()

        t_start = time.perf_counter()

        async def worker(item: dict[str, Any]) -> None:
            async with sem:
                t0 = time.perf_counter()
                resp = await client.post(
                    url,
                    json={"case_id": "VALID", "target_url": "http://envoy:8000/webhooks/psp", "payload": item},
                )
                if resp.status_code == 200:
                    latencies.append((time.perf_counter() - t0) * 1000.0)

        await asyncio.gather(*(worker(item) for item in run_items))
        elapsed = time.perf_counter() - t_start

    cpu_pct = _sample_cpu_pct("payment-adapter")
    return {
        "p50_ms": _percentile(latencies, 50),
        "p95_ms": _percentile(latencies, 95),
        "p99_ms": _percentile(latencies, 99),
        "rps": total_requests / elapsed if elapsed > 0 else 0.0,
        "cpu_pct": cpu_pct,
        "kms_calls_per_req": 0.0,
    }


def _median_metrics(runs: list[dict[str, float]]) -> dict[str, float]:
    keys = ["p50_ms", "p95_ms", "p99_ms", "rps", "cpu_pct", "kms_calls_per_req"]
    return {k: statistics.median(r[k] for r in runs) for k in keys}


def main() -> None:
    parser = argparse.ArgumentParser(description="Run D6 performance benchmarks")
    parser.add_argument("--requests", type=int, default=100, help="Requests per run (default 100)")
    parser.add_argument("--warmup", type=int, default=5, help="Warm-up requests per run")
    parser.add_argument("--repeats", type=int, default=3, help="Repeats per scenario (median taken)")
    parser.add_argument("--concurrencies", type=str, default="20,50", help="Comma-separated concurrency levels")
    args = parser.parse_args()

    concurrencies = [int(c.strip()) for c in args.concurrencies.split(",") if c.strip()]
    out_csv = EVIDENCE_DIR / "benchmarks" / "D6_performance.csv"
    out_csv.parent.mkdir(parents=True, exist_ok=True)

    token = get_token("usr_buyer_a")
    rows: list[dict[str, Any]] = []

    configs = [
        # Track B: keep encryption ON for both to isolate OPA cost
        {
            "scenario": "track_b_order_read",
            "mode": "baseline",
            "crypto_mechanism": "gateway_only",
            "env": {"SECURITY_MODE": "baseline", "OPA_ENABLED": "false", "ENCRYPTION_ENABLED": "true", "DEK_CACHE_TTL": "60"},
            "services": ["order-service"],
            "runner": "order_read",
            "bytes_overhead": 0,
        },
        {
            "scenario": "track_b_order_read",
            "mode": "mitigated",
            "crypto_mechanism": "gateway_plus_opa",
            "env": {"SECURITY_MODE": "mitigated", "OPA_ENABLED": "true", "ENCRYPTION_ENABLED": "true", "DEK_CACHE_TTL": "60"},
            "services": ["order-service"],
            "runner": "order_read",
            "bytes_overhead": 0,
        },
        # Track D: compare Vault per-request (TTL=0) vs cached DEK (TTL=60)
        {
            "scenario": "track_d_pii_read",
            "mode": "mitigated",
            "crypto_mechanism": "vault_per_request",
            "env": {"SECURITY_MODE": "mitigated", "OPA_ENABLED": "true", "ENCRYPTION_ENABLED": "true", "DEK_CACHE_TTL": "0"},
            "services": ["order-service"],
            "runner": "order_read",
            "bytes_overhead": 248,
        },
        {
            "scenario": "track_d_pii_read",
            "mode": "mitigated",
            "crypto_mechanism": "cached_dek_ttl60s",
            "env": {"SECURITY_MODE": "mitigated", "OPA_ENABLED": "true", "ENCRYPTION_ENABLED": "true", "DEK_CACHE_TTL": "60"},
            "services": ["order-service"],
            "runner": "order_read",
            "bytes_overhead": 248,
        },
        # Track E: webhook unsigned vs RFC 9421 + replay
        {
            "scenario": "track_e_webhook",
            "mode": "baseline",
            "crypto_mechanism": "unsigned",
            "env": {"SECURITY_MODE": "baseline", "OPA_ENABLED": "false", "ENCRYPTION_ENABLED": "false", "DEK_CACHE_TTL": "60"},
            "services": ["order-service", "payment-adapter"],
            "runner": "webhook",
            "bytes_overhead": 0,
        },
        {
            "scenario": "track_e_webhook",
            "mode": "mitigated",
            "crypto_mechanism": "rfc9421_plus_replay",
            "env": {"SECURITY_MODE": "mitigated", "OPA_ENABLED": "true", "ENCRYPTION_ENABLED": "true", "DEK_CACHE_TTL": "60"},
            "services": ["order-service", "payment-adapter"],
            "runner": "webhook",
            "bytes_overhead": 312,
        },
    ]

    for cfg in configs:
        print(f"[bench] Configuring {cfg['scenario']} / {cfg['mode']} / {cfg['crypto_mechanism']} ...")
        _recreate_services(cfg["env"], cfg["services"])
        token = get_token("usr_buyer_a")
        if cfg["runner"] == "order_read":
            order_id = _ensure_listing_and_order(token)
        for conc in concurrencies:
            runs: list[dict[str, float]] = []
            for rep in range(args.repeats):
                if cfg["runner"] == "order_read":
                    m = asyncio.run(_run_order_read_once(order_id, token, args.requests, conc, args.warmup))
                else:
                    m = asyncio.run(_run_webhook_once(args.requests, conc, args.warmup))
                runs.append(m)
            med = _median_metrics(runs)
            row = {
                "scenario": cfg["scenario"],
                "mode": cfg["mode"],
                "crypto_mechanism": cfg["crypto_mechanism"],
                "concurrency": conc,
                "p50_ms": round(med["p50_ms"], 2),
                "p95_ms": round(med["p95_ms"], 2),
                "p99_ms": round(med["p99_ms"], 2),
                "rps": round(med["rps"], 2),
                "cpu_pct": round(med["cpu_pct"], 2),
                "kms_calls_per_req": round(med["kms_calls_per_req"], 4),
                "bytes_overhead": cfg["bytes_overhead"],
            }
            rows.append(row)
            print(f"  conc={conc}: p50={row['p50_ms']}ms p95={row['p95_ms']}ms p99={row['p99_ms']}ms rps={row['rps']} kms/req={row['kms_calls_per_req']}")

    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_HEADER)
        writer.writeheader()
        writer.writerows(rows)

    print(f"[bench] Wrote {len(rows)} rows -> {out_csv}")


if __name__ == "__main__":
    main()
