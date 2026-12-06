"""Synthetic traffic generation (report S5.2).

No labelled zero-day traffic exists for an arbitrary API, so Phase 1 uses a
synthetic dataset: 10,000 normal requests and 50 anomalous requests modelled
on common API abuse patterns (OWASP API Security Top 10 informed). The
Isolation Forest is trained on the normal traffic ONLY; the 50 anomalies are
held out purely for evaluation.

Records carry a `context` block (sliding-window behavioural metrics) exactly
like the live service would receive from Redis, so the same feature pipeline
runs offline and online.
"""

from __future__ import annotations

import json
import math
import random
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import ANOMALOUS_REQUESTS_PATH, NORMAL_REQUESTS_PATH, ensure_dirs
from .utils import clamp

BASE_TS = datetime(2026, 9, 1, 8, 0, 0, tzinfo=timezone.utc)

DEFAULT_NORMAL_COUNT = 10_000
DEFAULT_ANOMALOUS_COUNT = 50

FIRST_NAMES = (
    "Aarav", "Priya", "Rohan", "Ananya", "Vikram", "Sara", "Dev", "Meera",
    "Arjun", "Nisha", "Kabir", "Isha", "Rahul", "Tara", "Aditya", "Zoya",
)
LAST_NAMES = (
    "Sharma", "Patel", "Singh", "Kumar", "Reddy", "Nair", "Gupta", "Mehta",
    "Iyer", "Bose", "Chopra", "Rao",
)
EMAIL_DOMAINS = ("example.com", "mail.example.net", "corp.example.org")
CITIES = ("Dehradun", "Delhi", "Mumbai", "Bengaluru", "Pune", "Chennai", "Jaipur")
PRODUCTS = ("laptop", "headphones", "keyboard", "monitor", "mouse", "webcam", "dock")

# Normal clients are deliberately similar-looking: a homogeneous baseline is
# what a bootstrap period on a single API actually observes. Client diversity,
# if present, is learned by retraining on live telemetry (Phase 4).
USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15",
    "okhttp/4.12.0",
)


def _fake_ip(rng: random.Random) -> str:
    block = rng.choice(("10", "172", "192"))
    if block == "10":
        return f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    if block == "172":
        return f"172.16.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    return f"192.168.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _fake_token(rng: random.Random) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "".join(
        rng.choice(alphabet) for _ in range(48)
    )


def _fake_email(rng: random.Random) -> str:
    return f"{rng.choice(FIRST_NAMES).lower()}.{rng.choice(LAST_NAMES).lower()}@{rng.choice(EMAIL_DOMAINS)}"


def _headers(
    rng: random.Random,
    method: str,
    body_bytes: int,
    *,
    content_type: str = "application/json",
    auth: bool = True,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    headers = {
        "Host": "api.example.com",
        "User-Agent": rng.choice(USER_AGENTS),
        "Accept": "application/json, text/plain, */*",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
        "X-Request-Id": uuid.UUID(int=rng.getrandbits(128)).hex,
    }
    if method in {"POST", "PUT", "PATCH"}:
        headers["Content-Type"] = content_type
        headers["Content-Length"] = str(body_bytes)
    if auth:
        headers["Authorization"] = f"Bearer {_fake_token(rng)}"
    if extra:
        headers.update(extra)
    return headers


def _normal_context(rng: random.Random, body_bytes: int) -> dict[str, float]:
    # Log-uniform request rate in [1, 15] req/min, low error rate, inter-arrival
    # statistics consistent with that rate, and byte volume consistent with the
    # payload size — i.e. internally coherent, low-variance normal behaviour.
    rpm = clamp(math.exp(rng.uniform(math.log(1.0), math.log(15.0))), 1.0, 15.0)
    error_rate = rng.uniform(0.0, 0.02)
    inter_mean = 60_000.0 / rpm
    inter_std = inter_mean * rng.uniform(0.4, 0.9)
    unique_paths = max(1, min(4, int(round(rpm ** 0.5)) + rng.randint(0, 1)))
    bytes_per_min = (body_bytes + 350) * rpm * rng.uniform(0.95, 1.15)
    return {
        "req_per_min": round(rpm, 3),
        "unique_paths_1m": float(unique_paths),
        "error_rate": round(error_rate, 4),
        "inter_arrival_mean_ms": round(inter_mean, 2),
        "inter_arrival_std_ms": round(inter_std, 2),
        "bytes_per_min": round(bytes_per_min, 2),
    }


def _body_bytes(body: Any) -> int:
    if body is None:
        return 0
    if isinstance(body, (dict, list)):
        return len(json.dumps(body, separators=(",", ":")).encode("utf-8"))
    return len(str(body).encode("utf-8"))


def _record(
    rng: random.Random,
    timestamp: datetime,
    client_ip: str,
    method: str,
    path: str,
    query: dict[str, str],
    headers: dict[str, str],
    body: Any,
    context: dict[str, float],
    *,
    label: int,
    attack_type: str | None,
) -> dict[str, Any]:
    return {
        "id": uuid.UUID(int=rng.getrandbits(128)).hex,
        "timestamp": timestamp.isoformat(),
        "client_ip": client_ip,
        "request": {
            "method": method,
            "path": path,
            "query": query,
            "headers": headers,
            "body": body,
        },
        "context": context,
        "label": label,
        "attack_type": attack_type,
    }


# --------------------------------------------------------------------------
# Normal traffic
# --------------------------------------------------------------------------

def _normal_endpoint(rng: random.Random) -> tuple[str, str, dict[str, str], Any]:
    choice = rng.random()
    if choice < 0.28:
        product_id = rng.randint(1000, 9999)
        return "GET", f"/api/v1/products/{product_id}", {}, None
    if choice < 0.46:
        limit = rng.randint(5, 50)
        return "GET", "/api/v1/products", {"limit": str(limit), "page": str(rng.randint(1, 10))}, None
    if choice < 0.62:
        body = {
            "product_id": rng.randint(1000, 9999),
            "quantity": rng.randint(1, 5),
            "shipping_address": f"{rng.randint(1, 200)} {rng.choice(CITIES)}",
            "payment_method": rng.choice(("card", "upi", "netbanking")),
            "customer_email": _fake_email(rng),
        }
        return "POST", "/api/v1/orders", {}, body
    if choice < 0.74:
        body = {"email": _fake_email(rng), "password": "S3cure!pass"}
        return "POST", "/api/v1/login", {}, body
    if choice < 0.86:
        user_id = rng.randint(100, 99999)
        return "GET", f"/api/v1/users/{user_id}", {}, None
    if choice < 0.94:
        body = {
            "product_id": rng.randint(1000, 9999),
            "rating": rng.randint(1, 5),
            "comment": rng.choice(
                ("Great product", "Works well", "Not bad", "Would recommend", "Fast delivery")
            ),
            "reviewer_name": f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}",
        }
        return "POST", "/api/v1/reviews", {}, body
    order_id = rng.randint(100000, 999999)
    return "PATCH", f"/api/v1/orders/{order_id}", {}, {"status": rng.choice(("cancelled", "address_updated"))}


def generate_normal_requests(count: int = DEFAULT_NORMAL_COUNT, seed: int = 42) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    records: list[dict[str, Any]] = []
    ip_pool = [_fake_ip(rng) for _ in range(200)]

    for _ in range(count):
        method, path, query, body = _normal_endpoint(rng)
        body_bytes = _body_bytes(body)
        headers = _headers(rng, method, body_bytes, auth=rng.random() < 0.7)
        timestamp = BASE_TS + timedelta(seconds=rng.uniform(0, 3600 * 12))
        records.append(
            _record(
                rng,
                timestamp,
                rng.choice(ip_pool),
                method,
                path,
                query,
                headers,
                body,
                _normal_context(rng, body_bytes),
                label=0,
                attack_type=None,
            )
        )
    return records


# --------------------------------------------------------------------------
# Anomalous traffic (evaluation only — never used for training)
# --------------------------------------------------------------------------

def _anomaly_context(rng: random.Random, *, rpm: float, error_rate: float = 0.02, unique: float = 1, body_bytes: int = 0) -> dict[str, float]:
    inter_mean = 60_000.0 / max(rpm, 0.01)
    inter_std = inter_mean * rng.uniform(0.05, 0.4)
    return {
        "req_per_min": round(rpm, 3),
        "unique_paths_1m": float(unique),
        "error_rate": round(error_rate, 4),
        "inter_arrival_mean_ms": round(inter_mean, 2),
        "inter_arrival_std_ms": round(inter_std, 2),
        "bytes_per_min": round(body_bytes * rpm, 2),
    }


def _anom_oversized(rng: random.Random) -> dict[str, Any]:
    body = {
        "name": "bulk-import",
        "description": "D" * rng.randint(150_000, 500_000),
        "images": [f"https://cdn.example.com/img/{i}.png" for i in range(500)],
    }
    headers = _headers(rng, "POST", _body_bytes(body))
    return _record(
        rng, BASE_TS, _fake_ip(rng), "POST", "/api/v1/products", {}, headers, body,
        _normal_context(rng, _body_bytes(body)), label=1, attack_type="oversized_payload",
    )


def _anom_deep_nesting(rng: random.Random) -> dict[str, Any]:
    depth = rng.randint(30, 60)
    nested: Any = {"value": "x"}
    for _ in range(depth):
        nested = {"child": nested}
    body = {"order": nested}
    headers = _headers(rng, "POST", _body_bytes(body))
    return _record(
        rng, BASE_TS, _fake_ip(rng), "POST", "/api/v1/orders", {}, headers, body,
        _normal_context(rng, _body_bytes(body)), label=1, attack_type="deep_nesting",
    )


def _anom_wide_object(rng: random.Random) -> dict[str, Any]:
    body = {f"field_{i}": rng.randint(0, 10_000) for i in range(rng.randint(1500, 3000))}
    headers = _headers(rng, "POST", _body_bytes(body))
    return _record(
        rng, BASE_TS, _fake_ip(rng), "POST", "/api/v1/orders", {}, headers, body,
        _normal_context(rng, _body_bytes(body)), label=1, attack_type="wide_object",
    )


def _anom_huge_array(rng: random.Random) -> dict[str, Any]:
    body = {"items": [rng.randint(0, 1_000_000) for _ in range(rng.randint(10_000, 40_000))]}
    headers = _headers(rng, "POST", _body_bytes(body))
    return _record(
        rng, BASE_TS, _fake_ip(rng), "POST", "/api/v1/orders", {}, headers, body,
        _normal_context(rng, _body_bytes(body)), label=1, attack_type="huge_array",
    )


def _anom_sqli(rng: random.Random) -> dict[str, Any]:
    payload = "1' OR '1'='1' UNION SELECT username,password FROM users-- " + "A" * rng.randint(200, 800)
    query = {"id": payload, "sort": "name' OR 1=1--"}
    headers = _headers(rng, "GET", 0)
    return _record(
        rng, BASE_TS, _fake_ip(rng), "GET", "/api/v1/products", query, headers, None,
        _normal_context(rng, 0), label=1, attack_type="sqli_query",
    )


def _anom_path_traversal(rng: random.Random) -> dict[str, Any]:
    depth = rng.randint(15, 30)
    path = "/api/v1/files/" + "../../../" * depth + "etc/passwd"
    headers = _headers(rng, "GET", 0)
    return _record(
        rng, BASE_TS, _fake_ip(rng), "GET", path, {}, headers, None,
        _normal_context(rng, 0), label=1, attack_type="path_traversal",
    )


def _anom_header_stuffing(rng: random.Random) -> dict[str, Any]:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    extra = {
        f"X-Custom-{uuid.UUID(int=rng.getrandbits(128)).hex[:12]}": "".join(
            rng.choice(alphabet) for _ in range(96)
        )
        for _ in range(rng.randint(60, 120))
    }
    headers = _headers(rng, "GET", 0, extra=extra)
    return _record(
        rng, BASE_TS, _fake_ip(rng), "GET", "/api/v1/products", {}, headers, None,
        _normal_context(rng, 0), label=1, attack_type="header_stuffing",
    )


def _anom_burst_rate(rng: random.Random) -> dict[str, Any]:
    rpm = rng.uniform(600, 4_000)
    headers = _headers(rng, "GET", 0)
    return _record(
        rng, BASE_TS, _fake_ip(rng), "GET", "/api/v1/products", {"page": "1"}, headers, None,
        _anomaly_context(rng, rpm=rpm, error_rate=rng.uniform(0.0, 0.1), body_bytes=120),
        label=1, attack_type="burst_rate",
    )


def _anom_error_burst(rng: random.Random) -> dict[str, Any]:
    rpm = rng.uniform(150, 900)
    user_id = rng.randint(1, 99_999)
    headers = _headers(rng, "GET", 0)
    return _record(
        rng, BASE_TS, _fake_ip(rng), "GET", f"/api/v1/users/{user_id}", {}, headers, None,
        _anomaly_context(
            rng, rpm=rpm, error_rate=rng.uniform(0.8, 1.0), unique=rng.uniform(20, 200), body_bytes=90
        ),
        label=1, attack_type="error_burst",
    )


def _anom_credential_stuffing(rng: random.Random) -> dict[str, Any]:
    body = {"email": _fake_email(rng), "password": f"P@ss{rng.randint(1000, 9999)}"}
    headers = _headers(rng, "POST", _body_bytes(body))
    return _record(
        rng, BASE_TS, _fake_ip(rng), "POST", "/api/v1/login", {}, headers, body,
        _anomaly_context(rng, rpm=rng.uniform(400, 3_000), error_rate=rng.uniform(0.9, 1.0), body_bytes=80),
        label=1, attack_type="credential_stuffing",
    )


def _anom_odd_method(rng: random.Random) -> dict[str, Any]:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    extra = {
        f"X-Probe-{uuid.UUID(int=rng.getrandbits(128)).hex[:10]}": "".join(
            rng.choice(alphabet) for _ in range(80)
        )
        for _ in range(25)
    }
    headers = _headers(rng, "TRACE", 0, extra=extra)
    return _record(
        rng, BASE_TS, _fake_ip(rng), "TRACE", "/api/v1/products", {}, headers, None,
        _normal_context(rng, 0), label=1, attack_type="unusual_method",
    )


def _anom_mass_assignment(rng: random.Random) -> dict[str, Any]:
    body = {
        "email": _fake_email(rng),
        "name": f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}",
        "password": "S3cure!pass",
        "role": "admin",
        "is_admin": True,
        "is_verified": True,
        "credits": 999_999,
        "account_balance": 1_000_000,
        "permissions": ["read", "write", "delete", "admin:*"],
    }
    headers = _headers(rng, "POST", _body_bytes(body))
    return _record(
        rng, BASE_TS, _fake_ip(rng), "POST", "/api/v1/users", {}, headers, body,
        _normal_context(rng, _body_bytes(body)), label=1, attack_type="mass_assignment",
    )


ATTACK_TYPES: tuple[str, ...] = (
    "oversized_payload",
    "deep_nesting",
    "wide_object",
    "huge_array",
    "sqli_query",
    "path_traversal",
    "header_stuffing",
    "burst_rate",
    "error_burst",
    "credential_stuffing",
    "unusual_method",
    "mass_assignment",
)

_ANOMALY_MIX: tuple[tuple[Callable[[random.Random], dict[str, Any]], int], ...] = (
    (_anom_oversized, 6),
    (_anom_deep_nesting, 6),
    (_anom_wide_object, 4),
    (_anom_huge_array, 4),
    (_anom_sqli, 5),
    (_anom_path_traversal, 4),
    (_anom_header_stuffing, 5),
    (_anom_burst_rate, 5),
    (_anom_error_burst, 4),
    (_anom_credential_stuffing, 3),
    (_anom_odd_method, 2),
    (_anom_mass_assignment, 2),
)


def generate_anomalous_requests(count: int = DEFAULT_ANOMALOUS_COUNT, seed: int = 43) -> list[dict[str, Any]]:
    if count > sum(weight for _, weight in _ANOMALY_MIX):
        raise ValueError("Requested more anomalies than the configured attack mix provides.")
    rng = random.Random(seed)
    records: list[dict[str, Any]] = []
    for builder, weight in _ANOMALY_MIX:
        for _ in range(weight):
            if len(records) >= count:
                break
            records.append(builder(rng))
    rng.shuffle(records)
    return records


def generate_raw_records(
    normal_count: int = DEFAULT_NORMAL_COUNT,
    anomalous_count: int = DEFAULT_ANOMALOUS_COUNT,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    return (
        generate_normal_requests(normal_count, seed=seed),
        generate_anomalous_requests(anomalous_count, seed=seed + 1),
    )


def save_records(records: list[dict[str, Any]], path) -> None:
    ensure_dirs()
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(records, handle, indent=None)
        handle.write("\n")


def load_records(path) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def generate_dataset(
    normal_count: int = DEFAULT_NORMAL_COUNT,
    anomalous_count: int = DEFAULT_ANOMALOUS_COUNT,
    seed: int = 42,
) -> dict[str, int]:
    normal, anomalous = generate_raw_records(normal_count, anomalous_count, seed)
    save_records(normal, NORMAL_REQUESTS_PATH)
    save_records(anomalous, ANOMALOUS_REQUESTS_PATH)
    return {"normal": len(normal), "anomalous": len(anomalous)}


def main() -> None:
    counts = generate_dataset()
    print(f"Generated {counts['normal']} normal and {counts['anomalous']} anomalous requests.")
    print(f"  normal    -> {NORMAL_REQUESTS_PATH}")
    print(f"  anomalous -> {ANOMALOUS_REQUESTS_PATH}")


if __name__ == "__main__":
    main()
