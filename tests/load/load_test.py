#!/usr/bin/env python3
"""Async HTTP load benchmark comparing FastAPI Gateway vs Rust/Axum Gateway.

Runs with only standard library + httpx + PyJWT (and optional psycopg for
seeding disposable local Compose tenant/agent records), matching the existing
`agent_gateway_p01` test container image with zero extra dependencies.

Usage example:
    python3 tests/load/load_test.py \\
        --fastapi-url http://127.0.0.1:8000 \\
        --rust-url http://127.0.0.1:8001 \\
        --requests 300 --concurrency 20 --warmup 20
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import json
import math
import os
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from typing import Any, Callable, Awaitable

import httpx
import jwt


@dataclass
class ScenarioResult:
    target: str
    scenario: str
    requests: int
    concurrency: int
    ok_count: int
    error_count: int
    status_counts: dict[str, int]
    duration_seconds: float
    rps: float
    p50_ms: float | None
    p95_ms: float | None
    p99_ms: float | None
    min_ms: float | None
    max_ms: float | None
    error_rate: float


def percentile(sorted_values: list[float], pct: float) -> float | None:
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return round(sorted_values[0], 3)
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return round(sorted_values[low], 3)
    frac = rank - low
    val = sorted_values[low] + (sorted_values[high] - sorted_values[low]) * frac
    return round(val, 3)


def make_bearer_token(
    secret: str,
    issuer: str,
    audience: str,
    tenant_id: str,
    agent_id: str,
    subject: str = "load-test-user",
    permissions: list[str] | None = None,
    roles: list[str] | None = None,
    ttl_minutes: int = 30,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "permissions": permissions
        if permissions is not None
        else ["tools:execute", "tool:math.add", "gateway.audit.read"],
        "roles": roles if roles is not None else [],
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "exp": now + timedelta(minutes=ttl_minutes),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def seed_local_tenant(admin_dsn: str, tenant_id: str, agent_id: str) -> None:
    """Seed a disposable tenant, agent, and math.add policy for local benchmarking."""
    import psycopg  # Included in the existing tests image

    with psycopg.connect(admin_dsn) as conn:
        conn.execute(
            "INSERT INTO tenants(id, name) VALUES (%s, %s) ON CONFLICT (id) DO NOTHING",
            (tenant_id, "load-test-tenant"),
        )
        conn.execute(
            "INSERT INTO agents(id, tenant_id, name) VALUES (%s, %s, %s) ON CONFLICT (id) DO NOTHING",
            (agent_id, tenant_id, "load-test-agent"),
        )
        conn.execute(
            """INSERT INTO tenant_tool_policies(tenant_id, tool_name, policy_version, enabled)
               VALUES (%s, %s, %s, true)
               ON CONFLICT (tenant_id, tool_name) DO UPDATE SET enabled = true""",
            (tenant_id, "math.add", "load-test-v1"),
        )
        conn.commit()


async def run_scenario(
    client: httpx.AsyncClient,
    target: str,
    scenario: str,
    requests_count: int,
    concurrency: int,
    warmup: int,
    expected_statuses: set[int],
    request_fn: Callable[[httpx.AsyncClient, int], Awaitable[httpx.Response]],
) -> ScenarioResult:
    # Warmup (not counted)
    for i in range(warmup):
        try:
            await request_fn(client, -(i + 1))
        except httpx.HTTPError:
            pass

    semaphore = asyncio.Semaphore(concurrency)
    latencies_ms: list[float] = []
    status_counts: dict[str, int] = {}
    ok_count = 0
    error_count = 0
    lock = asyncio.Lock()

    async def worker(idx: int) -> None:
        nonlocal ok_count, error_count
        async with semaphore:
            started = time.perf_counter()
            status_key = "exception"
            ok = False
            try:
                resp = await request_fn(client, idx)
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                status_key = str(resp.status_code)
                ok = resp.status_code in expected_statuses
            except httpx.HTTPError as exc:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                status_key = type(exc).__name__
                ok = False
            async with lock:
                latencies_ms.append(elapsed_ms)
                status_counts[status_key] = status_counts.get(status_key, 0) + 1
                if ok:
                    ok_count += 1
                else:
                    error_count += 1

    wall_start = time.perf_counter()
    await asyncio.gather(*(worker(i) for i in range(requests_count)))
    duration_seconds = max(time.perf_counter() - wall_start, 1e-9)

    latencies_ms.sort()
    total = requests_count
    return ScenarioResult(
        target=target,
        scenario=scenario,
        requests=total,
        concurrency=concurrency,
        ok_count=ok_count,
        error_count=error_count,
        status_counts=status_counts,
        duration_seconds=round(duration_seconds, 4),
        rps=round(total / duration_seconds, 2),
        p50_ms=percentile(latencies_ms, 50.0),
        p95_ms=percentile(latencies_ms, 95.0),
        p99_ms=percentile(latencies_ms, 99.0),
        min_ms=round(latencies_ms[0], 3) if latencies_ms else None,
        max_ms=round(latencies_ms[-1], 3) if latencies_ms else None,
        error_rate=round(error_count / total, 4) if total else 0.0,
    )


async def benchmark_target(
    target_name: str,
    base_url: str,
    requests_count: int,
    concurrency: int,
    warmup: int,
    timeout: float,
    bearer_token: str | None,
    agent_id: str | None,
    include_writes: bool,
) -> list[ScenarioResult]:
    results: list[ScenarioResult] = []
    limits = httpx.Limits(
        max_connections=max(concurrency * 2, 20),
        max_keepalive_connections=max(concurrency, 10),
    )
    async with httpx.AsyncClient(
        base_url=base_url.rstrip("/"),
        timeout=httpx.Timeout(timeout),
        limits=limits,
    ) as client:
        # 1. /health/ready
        results.append(
            await run_scenario(
                client,
                target_name,
                "GET /health/ready",
                requests_count,
                concurrency,
                warmup,
                {200},
                lambda c, _i: c.get("/health/ready"),
            )
        )

        # 2. /metrics
        results.append(
            await run_scenario(
                client,
                target_name,
                "GET /metrics",
                requests_count,
                concurrency,
                warmup,
                {200},
                lambda c, _i: c.get("/metrics"),
            )
        )

        if bearer_token and agent_id:
            auth_headers = {"Authorization": f"Bearer {bearer_token}"}
            run_tag = uuid.uuid4().hex[:8]

            # Ensure a seed task exists for authenticated GET /tasks/{task_id}
            seed_resp = await client.post(
                "/tasks",
                headers=auth_headers,
                json={
                    "agent_id": agent_id,
                    "name": f"load-read-seed-{target_name}",
                    "idempotency_key": f"load-seed-{target_name}-{run_tag}",
                },
            )
            if seed_resp.status_code == 201:
                seed_task_id = seed_resp.json()["task_id"]
                results.append(
                    await run_scenario(
                        client,
                        target_name,
                        "GET /tasks/{id}",
                        requests_count,
                        concurrency,
                        warmup,
                        {200},
                        lambda c, _i, tid=seed_task_id: c.get(
                            f"/tasks/{tid}", headers=auth_headers
                        ),
                    )
                )
            else:
                print(
                    f"[warn] {target_name}: could not seed task for GET /tasks/{{id}} "
                    f"(HTTP {seed_resp.status_code}: {seed_resp.text[:160]})",
                    file=sys.stderr,
                )

            # Authenticated GET /audit
            results.append(
                await run_scenario(
                    client,
                    target_name,
                    "GET /audit",
                    requests_count,
                    concurrency,
                    warmup,
                    {200},
                    lambda c, _i: c.get("/audit", headers=auth_headers),
                )
            )

            # Authenticated POST /tasks (writes task + immutable security_audit hash-chain row)
            if include_writes:
                write_requests = max(20, requests_count // 2)
                write_conc = max(1, min(concurrency, 10))
                results.append(
                    await run_scenario(
                        client,
                        target_name,
                        "POST /tasks",
                        write_requests,
                        write_conc,
                        min(warmup, 5),
                        {201},
                        lambda c, i: c.post(
                            "/tasks",
                            headers=auth_headers,
                            json={
                                "agent_id": agent_id,
                                "name": f"load-task-{target_name}-{i}",
                                "idempotency_key": f"load-{target_name}-{run_tag}-{i}",
                            },
                        ),
                    )
                )

    return results


def print_table(results: list[ScenarioResult]) -> None:
    header = (
        f"{'Target':<10} {'Scenario':<19} {'Reqs':>5} {'Conc':>4} "
        f"{'RPS':>9} {'p50 ms':>8} {'p95 ms':>8} {'p99 ms':>8} {'Err%':>7}"
    )
    print(header)
    print("-" * len(header))
    for r in results:
        p50 = f"{r.p50_ms:.2f}" if r.p50_ms is not None else "null"
        p95 = f"{r.p95_ms:.2f}" if r.p95_ms is not None else "null"
        p99 = f"{r.p99_ms:.2f}" if r.p99_ms is not None else "null"
        print(
            f"{r.target:<10} {r.scenario:<19} {r.requests:>5} {r.concurrency:>4} "
            f"{r.rps:>9.2f} {p50:>8} {p95:>8} {p99:>8} {r.error_rate * 100:>6.2f}%"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare FastAPI vs Rust/Axum Agent Gateway latency and throughput."
    )
    parser.add_argument(
        "--fastapi-url",
        default=os.getenv("FASTAPI_URL", "http://127.0.0.1:8000"),
        help="Base URL for the FastAPI Gateway (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--rust-url",
        default=os.getenv("RUST_URL", "http://127.0.0.1:8001"),
        help="Base URL for the Rust/Axum Gateway (default: http://127.0.0.1:8001)",
    )
    parser.add_argument(
        "--targets",
        default="fastapi,rust",
        help="Comma-separated targets to run: fastapi,rust (default: fastapi,rust)",
    )
    parser.add_argument("--requests", type=int, default=300)
    parser.add_argument("--concurrency", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument(
        "--jwt-secret",
        default=os.getenv("JWT_SECRET"),
        help="HS256 secret matching the running local Compose gateways (via env JWT_SECRET)",
    )
    parser.add_argument(
        "--jwt-issuer",
        default=os.getenv("JWT_ISSUER", "agent-gateway-local"),
    )
    parser.add_argument(
        "--jwt-audience",
        default=os.getenv("JWT_AUDIENCE", "agent-gateway-api"),
    )
    parser.add_argument(
        "--bearer-token",
        default=os.getenv("LOAD_TEST_BEARER_TOKEN"),
        help="Pre-minted JWT bearer token (alternative to --jwt-secret)",
    )
    parser.add_argument(
        "--admin-dsn",
        default=os.getenv("RLS_ADMIN_DSN"),
        help="Optional local PG admin DSN to seed disposable tenant/agent for auth scenarios",
    )
    parser.add_argument("--tenant-id", default=os.getenv("LOAD_TEST_TENANT_ID"))
    parser.add_argument("--agent-id", default=os.getenv("LOAD_TEST_AGENT_ID"))
    parser.add_argument("--skip-writes", action="store_true")
    parser.add_argument("--json-out", default=None, help="Optional path to write JSON results")
    return parser.parse_args()


async def main_async(args: argparse.Namespace) -> int:
    selected = [t.strip().lower() for t in args.targets.split(",") if t.strip()]
    targets: list[tuple[str, str]] = []
    if "fastapi" in selected:
        targets.append(("fastapi", args.fastapi_url))
    if "rust" in selected:
        targets.append(("rust", args.rust_url))
    if not targets:
        print("No valid targets selected.", file=sys.stderr)
        return 2

    tenant_id = args.tenant_id
    agent_id = args.agent_id
    bearer_token = args.bearer_token

    if args.admin_dsn and (not tenant_id or not agent_id):
        tenant_id = tenant_id or str(uuid.uuid4())
        agent_id = agent_id or str(uuid.uuid4())
        seed_local_tenant(args.admin_dsn, tenant_id, agent_id)
        print(f"Seeded disposable local tenant={tenant_id} agent={agent_id}")

    if not bearer_token and args.jwt_secret and tenant_id and agent_id:
        bearer_token = make_bearer_token(
            secret=args.jwt_secret,
            issuer=args.jwt_issuer,
            audience=args.jwt_audience,
            tenant_id=tenant_id,
            agent_id=agent_id,
        )

    if not bearer_token:
        print(
            "[info] No JWT/tenant credentials supplied; running /health/ready and /metrics only.",
            file=sys.stderr,
        )

    all_results: list[ScenarioResult] = []
    for name, url in targets:
        res = await benchmark_target(
            target_name=name,
            base_url=url,
            requests_count=args.requests,
            concurrency=args.concurrency,
            warmup=args.warmup,
            timeout=args.timeout,
            bearer_token=bearer_token,
            agent_id=agent_id,
            include_writes=not args.skip_writes,
        )
        all_results.extend(res)

    print()
    print_table(all_results)

    if args.json_out:
        payload: dict[str, Any] = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "config": {
                "targets": targets,
                "requests": args.requests,
                "concurrency": args.concurrency,
                "warmup": args.warmup,
                "timeout": args.timeout,
                "auth_scenarios_enabled": bool(bearer_token and agent_id),
                "write_scenarios_enabled": bool(bearer_token and agent_id and not args.skip_writes),
            },
            "results": [asdict(r) for r in all_results],
        }
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"\nSaved JSON report to {args.json_out}")

    return 0


def main() -> int:
    return asyncio.run(main_async(parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
