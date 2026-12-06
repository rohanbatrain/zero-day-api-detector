"""Publish recorded traffic to Kafka (Phase 4 demo / replay).

Examples:
    python -m stream.producer --file data/normal_requests.json --rate 200
    python -m stream.producer --file data/anomalous_requests.json --rate 20

Requires: pip install aiokafka
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path

BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
TOPIC = os.getenv("KAFKA_TOPIC", "api.mirror")


async def run(path: Path, rate: float, limit: int | None) -> None:
    try:
        from aiokafka import AIOKafkaProducer
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise SystemExit("aiokafka is required: pip install aiokafka") from exc

    with open(path, encoding="utf-8") as handle:
        records = json.load(handle)
    if limit:
        records = records[:limit]

    producer = AIOKafkaProducer(bootstrap_servers=BOOTSTRAP)
    await producer.start()
    delay = 1.0 / rate if rate > 0 else 0.0
    try:
        for record in records:
            event = {
                "request": record.get("request", {}),
                "client_ip": record.get("client_ip"),
                "timestamp": record.get("timestamp"),
                "context": record.get("context"),
            }
            await producer.send_and_wait(TOPIC, json.dumps(event).encode("utf-8"))
            if delay:
                await asyncio.sleep(delay)
        print(f"published {len(records)} events to {TOPIC}")
    finally:
        await producer.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Publish JSON records to Kafka.")
    parser.add_argument("--file", type=Path, required=True)
    parser.add_argument("--rate", type=float, default=100.0, help="events per second")
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()
    asyncio.run(run(args.file, args.rate, args.limit))


if __name__ == "__main__":
    main()
