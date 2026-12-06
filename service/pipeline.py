"""Shared scoring pipeline used by both the /score API and the mirror sink."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.config import Settings
from src.feature_engineering import BEHAVIOURAL_FEATURES, extract_features
from src.parser import ParsedRequest
from src.pii import sanitize_request

from .alerting import AlertManager, hash_ip
from .model_store import DetectorStore
from .state import BehaviourContext

logger = logging.getLogger(__name__)

_telemetry_lock = threading.Lock()

# Batch scoring configuration
BATCH_MAX_WAIT_MS = 20  # Max time to wait for batch to fill
BATCH_MAX_SIZE = 32     # Max requests per batch


@dataclass
class _ScoreTask:
    """A single scoring request waiting in the batch queue."""
    parsed: ParsedRequest
    context_override: dict[str, float] | None
    future: asyncio.Future
    client_ip: str


class ScoringPipeline:
    def __init__(
        self,
        *,
        settings: Settings,
        detector: DetectorStore,
        store: Any,
        alerts: AlertManager,
    ) -> None:
        self.settings = settings
        self.detector = detector
        self.store = store
        self.alerts = alerts
        # Ring buffer of recent scored events for the live dashboard/SSE feed.
        self._events: deque[dict[str, Any]] = deque(maxlen=1_000)
        self._event_seq = 0
        # Batch scoring queue and worker
        self._score_queue: asyncio.Queue[_ScoreTask] = asyncio.Queue(maxsize=1000)
        self._batch_worker_task: asyncio.Task | None = None
        self._dropped_batches = 0

    @property
    def bootstrap_mode(self) -> bool:
        return self.alerts.bootstrap_mode

    async def start(self) -> None:
        """Start the background batch scoring worker."""
        self._batch_worker_task = asyncio.create_task(self._batch_worker())

    async def score(self, payload: dict[str, Any]) -> dict[str, Any]:
        from src.parser import from_payload

        parsed = from_payload(payload)
        return await self.score_parsed(parsed, context_override=payload.get("context"))

    async def score_parsed(
        self,
        parsed: ParsedRequest,
        context_override: dict[str, float] | None = None,
    ) -> dict[str, Any]:
        """Submit a request for scoring via the batch queue (non-blocking)."""
        if self._batch_worker_task is None or self._batch_worker_task.done():
            # Fallback to synchronous scoring if batch worker not running
            return await self._score_single(parsed, context_override)

        future: asyncio.Future = asyncio.get_event_loop().create_future()
        task = _ScoreTask(
            parsed=parsed,
            context_override=context_override,
            future=future,
            client_ip=parsed.client_ip or "0.0.0.0",
        )
        try:
            self._score_queue.put_nowait(task)
        except asyncio.QueueFull:
            self._dropped_batches += 1
            logger.warning("Score queue full, dropping request (total dropped: %d)", self._dropped_batches)
            # Fallback to synchronous scoring
            return await self._score_single(parsed, context_override)

        return await future

    async def _score_single(
        self,
        parsed: ParsedRequest,
        context_override: dict[str, float] | None = None,
    ) -> dict[str, Any]:
        """Score a single request synchronously (used as fallback)."""
        started = time.perf_counter()
        self.detector.maybe_reload()

        client_ip = parsed.client_ip or "0.0.0.0"
        context = await self.store.snapshot(client_ip)
        override_provided = bool(context_override)
        if override_provided:
            merged = context.as_dict()
            merged.update({k: float(v) for k, v in context_override.items() if v is not None and k in BEHAVIOURAL_FEATURES})
            context = BehaviourContext(**{k: merged[k] for k in BEHAVIOURAL_FEATURES}, observed_events=1)

        baseline = {
            name: float(self.detector.feature_stats.get(name, {}).get("mean", 0.0))
            for name in BEHAVIOURAL_FEATURES
        }
        context_source = "sliding_window"
        if override_provided:
            context_source = "override"
        elif context.is_empty:
            context = BehaviourContext(**baseline, observed_events=0)
            context_source = "baseline"
        elif context.observed_events < 2:
            merged = context.as_dict()
            merged["inter_arrival_mean_ms"] = baseline["inter_arrival_mean_ms"]
            merged["inter_arrival_std_ms"] = baseline["inter_arrival_std_ms"]
            context = BehaviourContext(**merged, observed_events=1)
            context_source = "partial"

        features = extract_features(parsed, context.as_dict())
        result = self.detector.score(features)
        result["latency_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
        result["context"] = context.as_dict()
        result["context_source"] = context_source
        result["bootstrap_mode"] = self.bootstrap_mode
        result["request_id"] = uuid.uuid4().hex

        await self.store.record(
            client_ip,
            parsed.timestamp or time.time(),
            parsed.status_code,
            len(parsed.body),
            parsed.path,
        )
        await self.store.increment("scored")
        if result["is_anomaly"]:
            await self.store.increment("anomalies")

        if self.settings.telemetry_enabled:
            self._write_telemetry(parsed, features, result)

        if result["is_anomaly"]:
            summary = sanitize_request(
                {
                    "method": parsed.method,
                    "path": parsed.path,
                    "query": parsed.query,
                    "body": parsed.body_json if parsed.body_json is not None else parsed.body[:512],
                    "status_code": parsed.status_code,
                    "body_bytes": len(parsed.body),
                }
            )
            self.alerts.fire_and_forget(client_ip=client_ip, result=result, request_summary=summary)

        result["context"] = context.as_dict()
        self._push_event(parsed, client_ip, result)
        return result

    async def _batch_worker(self) -> None:
        """Background worker that collects requests into batches and scores them together."""
        while True:
            try:
                # Wait for first request
                first_task = await self._score_queue.get()
                batch = [first_task]

                # Collect additional requests up to max size or max wait time
                deadline = time.time() + BATCH_MAX_WAIT_MS / 1000.0
                while len(batch) < BATCH_MAX_SIZE:
                    remaining = deadline - time.time()
                    if remaining <= 0:
                        break
                    try:
                        task = await asyncio.wait_for(self._score_queue.get(), timeout=remaining)
                        batch.append(task)
                    except asyncio.TimeoutError:
                        break

                # Score the batch
                await self._score_batch(batch)

            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                logger.error("Batch worker error: %s", exc)
                # Complete any pending futures with error
                for task in batch:
                    if not task.future.done():
                        task.future.set_exception(exc)

    async def _score_batch(self, batch: list[_ScoreTask]) -> None:
        """Score a batch of requests together for efficiency."""
        if not batch:
            return

        started = time.perf_counter()
        self.detector.maybe_reload()

        # Extract common data
        parsed_list = [task.parsed for task in batch]
        client_ips = [task.client_ip for task in batch]
        context_overrides = [task.context_override for task in batch]

        # Fetch contexts in parallel
        context_futures = [self.store.snapshot(ip) for ip in client_ips]
        contexts = await asyncio.gather(*context_futures)

        # Prepare features for all requests (without pandas)
        baseline = {
            name: float(self.detector.feature_stats.get(name, {}).get("mean", 0.0))
            for name in BEHAVIOURAL_FEATURES
        }

        all_features = []
        all_contexts = []
        all_context_sources = []
        timestamps = []

        for i, (parsed, context, override, client_ip) in enumerate(zip(parsed_list, contexts, context_overrides, client_ips)):
            override_provided = bool(override)
            if override_provided:
                merged = context.as_dict()
                merged.update({k: float(v) for k, v in override.items() if v is not None and k in BEHAVIOURAL_FEATURES})
                context = BehaviourContext(**{k: merged[k] for k in BEHAVIOURAL_FEATURES}, observed_events=1)

            context_source = "sliding_window"
            if override_provided:
                context_source = "override"
            elif context.is_empty:
                context = BehaviourContext(**baseline, observed_events=0)
                context_source = "baseline"
            elif context.observed_events < 2:
                merged = context.as_dict()
                merged["inter_arrival_mean_ms"] = baseline["inter_arrival_mean_ms"]
                merged["inter_arrival_std_ms"] = baseline["inter_arrival_std_ms"]
                context = BehaviourContext(**merged, observed_events=1)
                context_source = "partial"

            features = extract_features(parsed, context.as_dict())
            all_features.append(features)
            all_contexts.append(context.as_dict())
            all_context_sources.append(context_source)
            timestamps.append(parsed.timestamp or time.time())

        # Batch score using detector (bypasses pandas for single request path)
        # Convert features to array format for batch scoring
        feature_vectors = [[f[name] for name in self.detector.detector.feature_names] for f in all_features]
        results = self.detector.score_batch(feature_vectors)

        # Process results
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        for i, (task, features, context_dict, context_source, timestamp, client_ip, result) in enumerate(
            zip(batch, all_features, all_contexts, all_context_sources, timestamps, client_ips, results)
        ):
            result["latency_ms"] = latency_ms / len(batch) if len(batch) > 0 else latency_ms
            result["context"] = context_dict
            result["context_source"] = context_source
            result["bootstrap_mode"] = self.bootstrap_mode
            result["request_id"] = uuid.uuid4().hex

            # Record to store
            await self.store.record(client_ip, timestamp, task.parsed.status_code, len(task.parsed.body), task.parsed.path)
            await self.store.increment("scored")
            if result["is_anomaly"]:
                await self.store.increment("anomalies")

            # Write telemetry
            if self.settings.telemetry_enabled:
                self._write_telemetry(task.parsed, features, result)

            # Fire alerts
            if result["is_anomaly"]:
                summary = sanitize_request(
                    {
                        "method": task.parsed.method,
                        "path": task.parsed.path,
                        "query": task.parsed.query,
                        "body": task.parsed.body_json if task.parsed.body_json is not None else task.parsed.body[:512],
                        "status_code": task.parsed.status_code,
                        "body_bytes": len(task.parsed.body),
                    }
                )
                self.alerts.fire_and_forget(client_ip=client_ip, result=result, request_summary=summary)

            # Push event
            result["context"] = context_dict
            self._push_event(task.parsed, client_ip, result)

            # Complete future
            if not task.future.done():
                task.future.set_result(result)

    def _push_event(self, parsed: ParsedRequest, client_ip: str, result: dict[str, Any]) -> None:
        self._event_seq += 1
        self._events.append(
            {
                "seq": self._event_seq,
                "request_id": result["request_id"],
                "timestamp": time.time(),
                "method": parsed.method,
                "path": parsed.path,
                "client_ip_hash": hash_ip(client_ip, self.settings.ip_hash_salt),
                "status_code": parsed.status_code,
                "body_bytes": len(parsed.body),
                "score": result["score"],
                "threshold": result["threshold"],
                "percentile": result["percentile"],
                "is_anomaly": result["is_anomaly"],
                "trigger": result["trigger"],
                "components": result.get("components", {}),
                "top_features": result.get("top_features", [])[:5],
                "context_source": result.get("context_source"),
                "latency_ms": result.get("latency_ms"),
                "bootstrap_mode": result.get("bootstrap_mode"),
            }
        )

    def recent_events(self, after_seq: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        events = [event for event in self._events if event["seq"] > after_seq]
        return events[-limit:]

    def _write_telemetry(self, parsed: ParsedRequest, features: dict[str, float], result: dict[str, Any]) -> None:
        record = {
            "timestamp": time.time(),
            "request_id": result["request_id"],
            "method": parsed.method,
            "path": parsed.path,
            "label": None,
            "score": result["score"],
            "is_anomaly": result["is_anomaly"],
            "percentile": result["percentile"],
            "trigger": result["trigger"],
            "features": features,
            "context": result["context"],
        }
        self._append_jsonl(self.settings.telemetry_path, record)

    async def record_observation(
        self,
        *,
        client_ip: str,
        status_code: int | None,
        body_bytes: int = 0,
        path: str = "/",
        timestamp: float | None = None,
    ) -> None:
        """Record a response outcome (e.g. from an access-log forwarder).

        Mirrored requests do not carry the response status, so the error-rate
        behavioural feature relies on this side channel when available.
        """
        await self.store.record(
            client_ip or "0.0.0.0",
            timestamp if timestamp is not None else time.time(),
            status_code,
            int(body_bytes or 0),
            path or "/",
        )

    def record_feedback(self, request_id: str, label: int, notes: str | None = None) -> None:
        record = {"timestamp": time.time(), "request_id": request_id, "label": int(label), "notes": notes}
        self._append_jsonl(self.settings.feedback_path, record)

    @staticmethod
    def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            line = json.dumps(record, default=str) + "\n"
            with _telemetry_lock, open(path, "a", encoding="utf-8") as handle:
                handle.write(line)
        except OSError as exc:
            logger.error("Failed to append telemetry to %s: %s", path, exc)

    async def stats(self) -> dict[str, Any]:
        counters = await self.store.stats()
        return {
            "scored": counters.get("scored", 0),
            "anomalies": counters.get("anomalies", 0),
            "alerts_sent": counters.get("alerts_sent", 0),
            "alerts_suppressed": counters.get("alerts_suppressed", 0),
            "state_store": self.store.name,
            "window_seconds": self.settings.window_seconds,
            "bootstrap_mode": self.bootstrap_mode,
            "events_buffered": len(self._events),
            "dropped_batches": self._dropped_batches,
            "queue_depth": self._score_queue.qsize(),
        }

    async def close(self) -> None:
        if self._batch_worker_task:
            self._batch_worker_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._batch_worker_task
        await self.alerts.close()
        await self.store.close()
        await asyncio.sleep(0)

    async def ai_score(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Alias kept for readability in tests: score with await."""
        return await self.score(payload)
