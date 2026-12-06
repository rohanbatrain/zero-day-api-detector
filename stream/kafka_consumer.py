"""Kafka consumer (Phase 4, report S8.1.4).

Absorbs mirrored traffic from Kafka and forwards each event to the scoring
service. Kafka decouples ingestion from scoring so bursts are buffered rather
than dropped; the detector remains fail-open if the consumer lags.

Requires: pip install aiokafka

Message format (JSON), either of:
    {"request": {...}, "client_ip": "..."  }
    { method, path, headers, query, body, client_ip, ... }   (a ScoreRequest)

Run:
    python -m stream.kafka_consumer
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
from typing import Any

import httpx

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("zero_day.stream")

BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
TOPIC = os.getenv("KAFKA_TOPIC", "api.mirror")
GROUP_ID = os.getenv("KAFKA_GROUP_ID", "zero-day-detector")
DETECTOR_URL = os.getenv("DETECTOR_URL", "http://localhost:8000/score")
DETECTOR_API_KEY = os.getenv("DETECTOR_API_KEY", "")
CONCURRENCY = int(os.getenv("CONSUMER_CONCURRENCY", "32"))
BATCH_SIZE = int(os.getenv("CONSUMER_BATCH_SIZE", "100"))


def detector_headers() -> dict[str, str]:
    return {"X-API-Key": DETECTOR_API_KEY} if DETECTOR_API_KEY else {}


def build_score_payload(event: dict[str, Any]) -> dict[str, Any]:
    if "request" in event:
        payload = dict(event["request"])
        payload.setdefault("client_ip", event.get("client_ip"))
        payload.setdefault("timestamp", event.get("timestamp"))
        payload.setdefault("context", event.get("context"))
        return payload
    return event


async def run() -> None:
    try:
        from aiokafka import AIOKafkaConsumer
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise SystemExit(
            "aiokafka is required for Phase 4 streaming: pip install aiokafka"
        ) from exc

    consumer = AIOKafkaConsumer(
        TOPIC,
        bootstrap_servers=BOOTSTRAP,
        group_id=GROUP_ID,
        auto_offset_reset="latest",
        enable_auto_commit=False,
        max_poll_records=BATCH_SIZE,
    )
    await consumer.start()
    logger.info(
        "Consuming %s from %s (group=%s) -> %s", TOPIC, BOOTSTRAP, GROUP_ID, DETECTOR_URL
    )

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    semaphore = asyncio.Semaphore(CONCURRENCY)
    processed = 0
    failed = 0

    async with httpx.AsyncClient(timeout=httpx.Timeout(5.0)) as client:
        try:
            while not stop.is_set():
                batch = await asyncio.wait_for(consumer.getmany(timeout_ms=1000), timeout=10)
                tasks = []
                for _, messages in batch.items():
                    for message in messages:
                        tasks.append(_forward(client, semaphore, message.value, build_score_payload))
                if tasks:
                    results = await asyncio.gather(*tasks, return_exceptions=True)
                    processed += len(results)
                    failed += sum(1 for result in results if isinstance(result, Exception))
                    await consumer.commit()
                if processed and processed % 1000 < len(tasks):
                    logger.info("processed=%s failed=%s", processed, failed)
        finally:
            await consumer.stop()
            logger.info("Consumer stopped (processed=%s failed=%s)", processed, failed)


async def _forward(client: httpx.AsyncClient, semaphore: asyncio.Semaphore, raw: bytes, builder) -> None:
    async with semaphore:
        try:
            event = json.loads(raw)
        except json.JSONDecodeError:
            return
        response = await client.post(DETECTOR_URL, json=builder(event), headers=detector_headers())
        response.raise_for_status()


if __name__ == "__main__":
    asyncio.run(run())
