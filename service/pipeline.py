"""Shared scoring pipeline used by both the /score API and the mirror sink."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
import uuid
from collections import deque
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

    @property
    def bootstrap_mode(self) -> bool:
        return self.alerts.bootstrap_mode

    async def score(self, payload: dict[str, Any]) -> dict[str, Any]:
        from src.parser import from_payload

        parsed = from_payload(payload)
        return await self.score_parsed(parsed, context_override=payload.get("context"))

    async def score_parsed(
        self,
        parsed: ParsedRequest,
        context_override: dict[str, float] | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        self.detector.maybe_reload()

        client_ip = parsed.client_ip or "0.0.0.0"
        context = await self.store.snapshot(client_ip)
        override_provided = bool(context_override)
        if override_provided:
            merged = context.as_dict()
            merged.update({k: float(v) for k, v in context_override.items() if v is not None and k in BEHAVIOURAL_FEATURES})
            context = BehaviourContext(**{k: merged[k] for k in BEHAVIOURAL_FEATURES}, observed_events=1)

        # Cold window: with no (or a single) observation the sliding-window
        # statistics are undefined, so substitute the *learned baseline* for
        # the unsupported features rather than feeding zeros to the model.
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

        # The context after recording is what an analyst wants to see.
        result["context"] = context.as_dict()
        self._push_event(parsed, client_ip, result)
        return result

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
        }

    async def close(self) -> None:
        await self.alerts.close()
        await self.store.close()
        # give background tasks a brief moment to finish
        await asyncio.sleep(0)

    async def ai_score(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Alias kept for readability in tests: score with await."""
        return await self.score(payload)
