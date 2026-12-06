"""Pydantic request/response schemas for the scoring service."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ScoreRequest(BaseModel):
    method: str = Field(default="GET", examples=["POST"])
    path: str = Field(default="/", examples=["/api/v1/orders"])
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, Any] = Field(default_factory=dict)
    body: Any = None
    body_is_base64: bool = False
    client_ip: str | None = None
    timestamp: str | float | None = None
    status_code: int | None = None
    latency_ms: float | None = None
    context: dict[str, float] | None = Field(
        default=None,
        description="Optional behavioural metrics override (replay/backfill); "
        "live requests derive these from the sliding window.",
    )


class ScoreResponse(BaseModel):
    request_id: str
    score: float
    threshold: float
    is_anomaly: bool
    percentile: float
    trigger: dict[str, Any]
    components: dict[str, Any]
    top_features: list[dict[str, Any]] = Field(default_factory=list)
    context: dict[str, float]
    context_source: str = "sliding_window"
    model_trained_at: str | None = None
    bootstrap_mode: bool = False
    latency_ms: float


class ObservationRequest(BaseModel):
    client_ip: str
    status_code: int | None = None
    body_bytes: int = 0
    path: str = "/"
    timestamp: float | None = None


class FeedbackRequest(BaseModel):
    request_id: str
    label: int = Field(ge=0, le=1, description="1 = confirmed attack, 0 = false positive")
    notes: str | None = None


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_trained_at: str | None = None
    model_path: str
    model_sha256_verified: bool = False
    environment: str = "development"
    state_store: str
    bootstrap_mode: bool
    uptime_seconds: float


class StatsResponse(BaseModel):
    scored: int = 0
    anomalies: int = 0
    alerts_sent: int = 0
    alerts_suppressed: int = 0
    state_store: str
    window_seconds: int
    bootstrap_mode: bool = False
    events_buffered: int = 0


class ModeRequest(BaseModel):
    bootstrap: bool | None = None


class DemoRequest(BaseModel):
    kind: str = Field(default="normal", pattern="^(normal|attack)$")
    attack_type: str | None = None
    context: bool = Field(default=True, description="include the recorded behavioural context")
    client_ip: str | None = None


class BurstRequest(BaseModel):
    kind: str = Field(default="attack", pattern="^(normal|attack)$")
    attack_type: str | None = None
    count: int = Field(default=25, ge=1, le=200)
    client_ip: str = "203.0.113.250"
