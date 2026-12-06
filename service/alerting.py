"""Alert delivery: Slack webhook, generic SIEM webhook, structured log fallback.

Privacy rules:
* the alert never contains raw request bodies or sensitive header values —
  the pipeline passes an already-sanitized request summary;
* client IPs are hashed with a salted SHA-256 before they leave the process.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections import deque
from typing import Any

import httpx

from src.config import Settings

logger = logging.getLogger("zero_day.alerts")


def hash_ip(client_ip: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{client_ip}".encode()).hexdigest()[:16]


class AlertManager:
    def __init__(self, settings: Settings, store: Any) -> None:
        self.settings = settings
        self.store = store
        self._client: httpx.AsyncClient | None = None
        self._background: set[asyncio.Task] = set()
        self._alerts: deque[dict[str, Any]] = deque(maxlen=200)
        # Runtime override for shadow mode, toggled from the dashboard.
        self.bootstrap_override: bool | None = None
        self._alert_seq = 0

    @property
    def bootstrap_mode(self) -> bool:
        if self.bootstrap_override is not None:
            return self.bootstrap_override
        return self.settings.bootstrap_mode

    def recent_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        return list(self._alerts)[-limit:][::-1]

    def _log_alert(self, payload: dict[str, Any], status: str) -> None:
        self._alert_seq += 1
        self._alerts.append(
            {
                "seq": self._alert_seq,
                "timestamp": payload.get("timestamp"),
                "status": status,
                "score": payload.get("score"),
                "threshold": payload.get("threshold"),
                "percentile": payload.get("percentile"),
                "trigger": payload.get("trigger"),
                "client_ip_hash": payload.get("client_ip_hash"),
                "method": (payload.get("request") or {}).get("method"),
                "path": (payload.get("request") or {}).get("path"),
                "top_drivers": payload.get("top_drivers"),
            }
        )

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=httpx.Timeout(4.0))
        return self._client

    def build_payload(self, *, client_ip: str, result: dict[str, Any], request_summary: dict[str, Any]) -> dict[str, Any]:
        ip_hash = hash_ip(client_ip, self.settings.ip_hash_salt)
        drivers = ", ".join(
            f"{driver['feature']}={driver['value']} (z={driver['z_score']})"
            for driver in result.get("top_features", [])[:3]
        )
        return {
            "event": "api_anomaly_detected",
            "severity": "high" if result["score"] >= result["threshold"] + 0.01 else "medium",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "score": result["score"],
            "threshold": result["threshold"],
            "percentile": result["percentile"],
            "trigger": result["trigger"],
            "model_trained_at": result.get("model_trained_at"),
            "client_ip_hash": ip_hash,
            "request": request_summary,
            "top_drivers": drivers,
        }

    async def maybe_alert(
        self,
        *,
        client_ip: str,
        result: dict[str, Any],
        request_summary: dict[str, Any],
    ) -> bool:
        """Send alerts if the request is anomalous and not in cooldown."""
        if not result.get("is_anomaly"):
            return False
        if self.bootstrap_mode:
            await self.store.increment("alerts_suppressed")
            payload = self.build_payload(client_ip=client_ip, result=result, request_summary=request_summary)
            self._log_alert(payload, "suppressed_bootstrap")
            logger.info(
                "bootstrap mode: would alert ip_hash=%s score=%.4f",
                payload["client_ip_hash"],
                result["score"],
            )
            return False
        if not await self.store.allow_alert(client_ip, self.settings.alert_cooldown_seconds):
            payload = self.build_payload(client_ip=client_ip, result=result, request_summary=request_summary)
            self._log_alert(payload, "suppressed_cooldown")
            return False

        payload = self.build_payload(client_ip=client_ip, result=result, request_summary=request_summary)
        sent = False
        if self.settings.slack_webhook_url:
            sent |= await self._send_slack(payload)
        if self.settings.siem_webhook_url:
            sent |= await self._send_siem(payload)
        if not sent:
            logger.warning("ANOMALY %s", json.dumps(payload))
        self._log_alert(payload, "sent")
        await self.store.increment("alerts_sent")
        return True

    def fire_and_forget(
        self,
        *,
        client_ip: str,
        result: dict[str, Any],
        request_summary: dict[str, Any],
    ) -> None:
        """Schedule alerting off the request path (used by /score and mirror sink)."""
        task = asyncio.create_task(
            self.maybe_alert(client_ip=client_ip, result=result, request_summary=request_summary)
        )
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    async def _post(self, url: str, payload: dict[str, Any]) -> bool:
        try:
            response = await self._get_client().post(url, json=payload)
            if response.status_code >= 400:
                logger.error("Webhook %s returned HTTP %s", url, response.status_code)
                return False
            return True
        except Exception as exc:  # noqa: BLE001 - alerting must never break scoring
            logger.error("Webhook %s failed: %s", url, exc)
            return False

    async def _send_slack(self, payload: dict[str, Any]) -> bool:
        slack_payload = {
            "text": (
                f":rotating_light: API anomaly detected "
                f"(score {payload['score']:.4f} >= threshold {payload['threshold']:.4f}, "
                f"p{payload['percentile']:.1f})"
            ),
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": "Zero-Day Detector: anomaly detected"},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Method / path:*\n`{payload['request'].get('method')} {payload['request'].get('path')}`"},
                        {"type": "mrkdwn", "text": f"*Client (hashed):*\n`{payload['client_ip_hash']}`"},
                        {"type": "mrkdwn", "text": f"*Score:*\n{payload['score']:.4f} (threshold {payload['threshold']:.4f})"},
                        {"type": "mrkdwn", "text": f"*Percentile:*\n{payload['percentile']:.2f}"},
                        {"type": "mrkdwn", "text": f"*Trigger:*\n{payload['trigger']['type']} / {payload['trigger']['signal']}"},
                        {"type": "mrkdwn", "text": f"*Drivers:*\n{payload['top_drivers'] or 'n/a'}"},
                    ],
                },
            ],
        }
        return await self._post(self.settings.slack_webhook_url, slack_payload)

    async def _send_siem(self, payload: dict[str, Any]) -> bool:
        return await self._post(self.settings.siem_webhook_url, payload)

    async def close(self) -> None:
        for task in list(self._background):
            task.cancel()
        if self._client is not None:
            await self._client.aclose()
            self._client = None
