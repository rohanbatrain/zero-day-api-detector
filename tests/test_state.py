"""Sliding-window behavioural state."""

from __future__ import annotations

import asyncio

from service.state import InMemorySlidingWindowStore, build_store


def test_context_math():
    store = InMemorySlidingWindowStore(window_seconds=60)
    now = 1_000_000.0

    async def scenario():
        await store.record("10.0.0.1", now - 30, 200, 100, "/a")
        await store.record("10.0.0.1", now - 20, 500, 200, "/b")
        await store.record("10.0.0.1", now - 10, 200, 300, "/a")
        return await store.snapshot("10.0.0.1", now=now)

    context = asyncio.run(scenario())
    assert context.observed_events == 3
    assert context.req_per_min == 3.0
    assert context.unique_paths_1m == 2
    assert abs(context.error_rate - 1 / 3) < 1e-3
    assert abs(context.inter_arrival_mean_ms - 10_000.0) < 100
    assert context.bytes_per_min == 600.0


def test_events_outside_window_are_ignored():
    store = InMemorySlidingWindowStore(window_seconds=60)
    now = 1_000_000.0

    async def scenario():
        await store.record("10.0.0.2", now - 300, 200, 100, "/a")
        return await store.snapshot("10.0.0.2", now=now)

    context = asyncio.run(scenario())
    assert context.observed_events == 0
    assert context.is_empty


def test_alert_cooldown():
    store = InMemorySlidingWindowStore(window_seconds=60)

    async def scenario():
        first = await store.allow_alert("10.0.0.3", 300)
        second = await store.allow_alert("10.0.0.3", 300)
        return first, second

    first, second = asyncio.run(scenario())
    assert first is True
    assert second is False
    assert asyncio.run(store.stats())["alerts_suppressed"] == 1


def test_build_store_falls_back_to_memory():
    class FakeSettings:
        redis_url = "redis://127.0.0.1:6399/0"
        window_seconds = 60

    store = asyncio.run(build_store(FakeSettings()))
    assert store.name == "memory"
