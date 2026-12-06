"""Sliding-window behavioural state.

Redis (sorted sets) is the production store; an in-memory deque implementation
is used when Redis is unreachable so the service still works in development
and tests. Both expose the same async interface.

Raw paths are hashed before they are stored; only the hash is retained for
uniqueness counting, so no URL (which may contain identifiers) persists.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any

from src.config import Settings

logger = logging.getLogger(__name__)

RETENTION_MULTIPLIER = 5


@dataclass
class BehaviourContext:
    req_per_min: float = 0.0
    unique_paths_1m: int = 0
    error_rate: float = 0.0
    inter_arrival_mean_ms: float = 0.0
    inter_arrival_std_ms: float = 0.0
    bytes_per_min: float = 0.0
    observed_events: int = 0

    def as_dict(self) -> dict[str, float]:
        data = asdict(self)
        data.pop("observed_events", None)
        return data

    @property
    def is_empty(self) -> bool:
        return self.observed_events == 0


def path_hash(path: str) -> str:
    return hashlib.sha256(path.encode("utf-8", errors="replace")).hexdigest()[:12]


def compute_context(events: list[tuple[float, int, int, str]], now: float, window_seconds: int) -> BehaviourContext:
    """Compute sliding-window metrics from (ts, status, bytes, path_hash) events."""
    window = max(window_seconds, 1)
    in_window = sorted(event for event in events if now - window <= event[0] <= now)
    if not in_window:
        return BehaviourContext()

    count = len(in_window)
    # Only known error statuses count; 0 means "response outcome not observed".
    errors = sum(1 for event in in_window if event[1] >= 400)
    total_bytes = sum(max(event[2], 0) for event in in_window)
    unique_paths = len({event[3] for event in in_window})

    timestamps = [event[0] for event in in_window]
    if len(timestamps) > 1:
        gaps = [b - a for a, b in zip(timestamps, timestamps[1:], strict=False)]
        mean_gap_ms = (sum(gaps) / len(gaps)) * 1000.0
        variance = sum((gap - sum(gaps) / len(gaps)) ** 2 for gap in gaps) / len(gaps)
        std_gap_ms = math.sqrt(variance) * 1000.0
    else:
        mean_gap_ms = 0.0
        std_gap_ms = 0.0

    return BehaviourContext(
        req_per_min=round(count * 60.0 / window, 3),
        unique_paths_1m=unique_paths,
        error_rate=round(errors / count, 4),
        inter_arrival_mean_ms=round(mean_gap_ms, 2),
        inter_arrival_std_ms=round(std_gap_ms, 2),
        bytes_per_min=round(total_bytes * 60.0 / window, 2),
        observed_events=count,
    )


class InMemorySlidingWindowStore:
    """Deque-based store used in development, tests and as a Redis fallback."""

    name = "memory"

    def __init__(self, window_seconds: int = 60) -> None:
        self.window_seconds = window_seconds
        self._events: dict[str, deque[tuple[float, int, int, str]]] = {}
        self._last_alert: dict[str, float] = {}
        self._lock = asyncio.Lock()
        self._stats: dict[str, int] = {
            "scored": 0,
            "anomalies": 0,
            "alerts_sent": 0,
            "alerts_suppressed": 0,
        }

    async def record(self, client_ip: str, timestamp: float, status_code: int | None, size: int, path: str) -> None:
        retention = self.window_seconds * RETENTION_MULTIPLIER
        async with self._lock:
            events = self._events.setdefault(client_ip, deque())
            events.append((timestamp, status_code or 0, size, path_hash(path)))
            cutoff = timestamp - retention
            while events and events[0][0] < cutoff:
                events.popleft()
            if not events:
                self._events.pop(client_ip, None)

    async def snapshot(self, client_ip: str, now: float | None = None) -> BehaviourContext:
        now = time.time() if now is None else now
        async with self._lock:
            events = list(self._events.get(client_ip, ()))
        return compute_context(events, now, self.window_seconds)

    async def allow_alert(self, client_ip: str, cooldown_seconds: int) -> bool:
        now = time.time()
        async with self._lock:
            last = self._last_alert.get(client_ip, 0.0)
            if now - last < cooldown_seconds:
                self._stats["alerts_suppressed"] += 1
                return False
            self._last_alert[client_ip] = now
            return True

    async def increment(self, field: str, amount: int = 1) -> None:
        async with self._lock:
            self._stats[field] = self._stats.get(field, 0) + amount

    async def stats(self) -> dict[str, int]:
        async with self._lock:
            return dict(self._stats)

    async def close(self) -> None:
        return None


class RedisSlidingWindowStore:
    """Redis sorted-set sliding window (production)."""

    name = "redis"
    PREFIX = "zw"

    def __init__(self, client: Any, window_seconds: int = 60) -> None:
        self.client = client
        self.window_seconds = window_seconds

    @classmethod
    async def connect(cls, url: str, window_seconds: int = 60) -> RedisSlidingWindowStore:
        import redis.asyncio as aioredis  # local import keeps the dependency optional

        client = aioredis.from_url(url, decode_responses=True, socket_connect_timeout=2)
        await client.ping()
        return cls(client, window_seconds)

    def _events_key(self, client_ip: str) -> str:
        hashed = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()[:16]
        return f"{self.PREFIX}:ev:{hashed}"

    async def record(self, client_ip: str, timestamp: float, status_code: int | None, size: int, path: str) -> None:
        key = self._events_key(client_ip)
        member = f"{timestamp:.3f}|{status_code or 0}|{size}|{path_hash(path)}"
        retention = self.window_seconds * RETENTION_MULTIPLIER
        pipe = self.client.pipeline()
        pipe.zadd(key, {member: timestamp})
        pipe.zremrangebyscore(key, 0, timestamp - retention)
        pipe.expire(key, retention * 2)
        await pipe.execute()

    async def snapshot(self, client_ip: str, now: float | None = None) -> BehaviourContext:
        now = time.time() if now is None else now
        key = self._events_key(client_ip)
        members = await self.client.zrangebyscore(key, now - self.window_seconds, now)
        events: list[tuple[float, int, int, str]] = []
        for member in members:
            try:
                ts_text, status_text, size_text, phash = str(member).split("|", 3)
                events.append((float(ts_text), int(status_text), int(size_text), phash))
            except (ValueError, TypeError):
                continue
        return compute_context(events, now, self.window_seconds)

    async def allow_alert(self, client_ip: str, cooldown_seconds: int) -> bool:
        key = f"{self.PREFIX}:alert:{hashlib.sha256(client_ip.encode('utf-8')).hexdigest()[:16]}"
        allowed = await self.client.set(key, "1", ex=max(cooldown_seconds, 1), nx=True)
        if not allowed:
            await self.increment("alerts_suppressed")
        return bool(allowed)

    async def increment(self, field: str, amount: int = 1) -> None:
        await self.client.hincrby(f"{self.PREFIX}:stats", field, amount)

    async def stats(self) -> dict[str, int]:
        raw = await self.client.hgetall(f"{self.PREFIX}:stats")
        return {str(key): int(value) for key, value in raw.items()}

    async def close(self) -> None:
        close = getattr(self.client, "aclose", None) or getattr(self.client, "close", None)
        if close:
            result = close()
            if asyncio.iscoroutine(result):
                await result


async def build_store(settings: Settings):
    """Try Redis; fall back to in-memory with a warning."""
    try:
        store = await RedisSlidingWindowStore.connect(settings.redis_url, settings.window_seconds)
        logger.info("Behavioural state: Redis at %s", settings.redis_url)
        return store
    except Exception as exc:  # noqa: BLE001 - fallback is intentional
        logger.warning("Redis unavailable (%s); using in-memory sliding window store", exc)
        return InMemorySlidingWindowStore(settings.window_seconds)
