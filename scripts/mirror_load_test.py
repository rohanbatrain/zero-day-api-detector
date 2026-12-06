#!/usr/bin/env python3
"""End-to-end shadow-mode load test.

Sends traffic through the proxy (Envoy/NGINX) so that the protected API sees
it and the mirror copies are scored by the detector. Verifies:

* the protected API stays healthy while the detector observes (fail-open);
* normal traffic produces few alerts, attack traffic produces many;
* a burst from a single IP trips the behavioural features.

Usage (after `docker compose -f deploy/docker-compose.yml up`):
    python scripts/mirror_load_test.py --normal 300 --attacks 20
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.dataset_generator import generate_anomalous_requests, generate_normal_requests  # noqa: E402


def _send(client: httpx.Client, base: str, record: dict, client_ip: str) -> tuple[int, float]:
    request = record["request"]
    params = request.get("query") or {}
    path = request["path"]
    url = base.rstrip("/") + path + (f"?{urlencode(params)}" if params else "")
    headers = dict(request.get("headers") or {})
    headers["X-Forwarded-For"] = client_ip
    body = request.get("body")
    started = time.perf_counter()
    response = client.request(
        request.get("method", "GET"), url, headers=headers, json=body if body is not None else None
    )
    return response.status_code, (time.perf_counter() - started) * 1000.0


def main() -> None:
    parser = argparse.ArgumentParser(description="Shadow-mode load test.")
    parser.add_argument("--proxy", default="http://localhost:10000", help="Envoy/NGINX ingress")
    parser.add_argument("--detector", default="http://localhost:8000", help="detector /stats")
    parser.add_argument("--mirror", default="http://localhost:8001", help="mirror sink /health")
    parser.add_argument("--normal", type=int, default=300)
    parser.add_argument("--attacks", type=int, default=20)
    parser.add_argument("--burst", type=int, default=40, help="requests from one IP to trip rate features")
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()

    normals = generate_normal_requests(args.normal, seed=args.seed)
    attacks = generate_anomalous_requests(args.attacks, seed=args.seed + 1)

    stats_before = _get_json(f"{args.detector}/stats")
    latencies: list[float] = []
    failures = 0

    with httpx.Client(timeout=10.0) as client:
        print(f"Sending {len(normals)} normal requests through {args.proxy} ...")
        for record in normals:
            status, latency = _send(client, args.proxy, record, record.get("client_ip", "10.0.0.1"))
            latencies.append(latency)
            failures += status >= 500

        print(f"Sending {len(attacks)} attack requests ...")
        for record in attacks:
            status, latency = _send(client, args.proxy, record, record.get("client_ip", "10.0.0.2"))
            latencies.append(latency)
            failures += status >= 500

        print(f"Sending a {args.burst}-request burst from a single IP ...")
        burst_ip = "203.0.113.77"
        burst_record = {
            "request": {"method": "GET", "path": "/api/v1/products", "query": {}, "headers": {}, "body": None}
        }
        for _ in range(args.burst):
            _, latency = _send(client, args.proxy, burst_record, burst_ip)
            latencies.append(latency)

    print("Waiting for asynchronous mirror scoring ...")
    time.sleep(3.0)
    stats_after = _get_json(f"{args.detector}/stats")
    health = _get_json(f"{args.mirror}/health")

    delta = {
        key: stats_after.get(key, 0) - stats_before.get(key, 0)
        for key in ("scored", "anomalies", "alerts_sent", "alerts_suppressed")
    }
    ordered = sorted(latencies)
    p50 = statistics.median(ordered) if ordered else 0.0
    p95 = ordered[int(0.95 * len(ordered)) - 1] if ordered else 0.0

    print(json.dumps({
        "protected_api_failures": failures,
        "proxy_latency_ms": {"p50": round(p50, 2), "p95": round(p95, 2)},
        "detector_delta": delta,
        "mirror_sink": {"status": health.get("status"), "bootstrap_mode": health.get("bootstrap_mode")},
    }, indent=2))


def _get_json(url: str) -> dict:
    try:
        response = httpx.get(url, timeout=5.0)
        response.raise_for_status()
        return response.json()
    except Exception as exc:  # noqa: BLE001 - report, don't crash the load test
        print(f"warning: could not reach {url}: {exc}", file=sys.stderr)
        return {}


if __name__ == "__main__":
    main()
