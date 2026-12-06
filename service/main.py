"""Phase 2 scoring microservice.

Endpoints:
    POST /score     score one request (direct / replay / Kafka consumer target)
    GET  /health    liveness + model and state-store status
    GET  /model     model metadata
    GET  /stats     counters since start
    POST /feedback  attach a ground-truth label to a scored request

Run:
    uvicorn service.main:app --host 0.0.0.0 --port 8000

Authentication:
    Set INGEST_API_KEY to protect /score and /observe; set ADMIN_API_KEY to
    protect /feedback, /admin/* and /demo/*. Both are required when
    APP_ENV=production. Clients send the key in the X-API-Key header.
"""

from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from importlib.metadata import version as pkg_version

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from src.config import Settings, get_settings

from .alerting import AlertManager
from .dashboard import router as dashboard_router
from .model_store import DetectorStore
from .pipeline import ScoringPipeline
from .schemas import (
    FeedbackRequest,
    HealthResponse,
    ObservationRequest,
    ScoreRequest,
    ScoreResponse,
    StatsResponse,
)
from .security import (
    MaxBodySizeMiddleware,
    SecurityHeadersMiddleware,
    require_admin_key,
    require_ingest_key,
)
from .state import build_store

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("zero_day.service")

__version__ = pkg_version("zero-day-api-detector")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    settings.validate()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = settings
        app.state.started_at = time.time()
        app.state.detector = DetectorStore(
            settings.model_path,
            expected_sha256=settings.model_sha256_expected,
            alert_percentile=settings.alert_percentile,
        )
        app.state.detector.load()
        app.state.store = await build_store(settings)
        app.state.alerts = AlertManager(settings, app.state.store)
        app.state.pipeline = ScoringPipeline(
            settings=settings,
            detector=app.state.detector,
            store=app.state.store,
            alerts=app.state.alerts,
        )
        logger.info(
            "Detector ready (env=%s, bootstrap_mode=%s, store=%s, percentile=%.2f)",
            settings.environment,
            settings.bootstrap_mode,
            app.state.store.name,
            settings.alert_percentile,
        )
        yield
        await app.state.pipeline.close()

    docs_enabled = settings.enable_dashboard and not settings.is_production
    app = FastAPI(
        title="Zero-Day API Anomaly Detection Service",
        version=__version__,
        description=(
            "Out-of-band, API-agnostic anomaly detection. Requests are scored against an "
            "unsupervised Isolation Forest ensemble calibrated to the top percentile of "
            "normal traffic."
        ),
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    if settings.allowed_hosts != ("*",):
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
    app.add_middleware(MaxBodySizeMiddleware, max_bytes=settings.max_request_bytes)
    app.add_middleware(SecurityHeadersMiddleware, production=settings.is_production)

    if settings.enable_dashboard:
        app.include_router(dashboard_router)

    @app.post("/score", response_model=ScoreResponse, dependencies=[Depends(require_ingest_key)])
    async def score(payload: ScoreRequest, request: Request) -> ScoreResponse:
        pipeline: ScoringPipeline = app.state.pipeline
        data = payload.model_dump()
        if not data.get("client_ip"):
            data["client_ip"] = request.client.host if request.client else "0.0.0.0"
        try:
            result = await pipeline.score(data)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return ScoreResponse(**result)

    @app.get("/health", response_model=HealthResponse)
    async def health(request: Request) -> HealthResponse:
        detector: DetectorStore = request.app.state.detector
        info = detector.info()
        return HealthResponse(
            status="ok" if info.get("model_loaded") else "degraded",
            model_loaded=bool(info.get("model_loaded")),
            model_trained_at=info.get("model_trained_at"),
            model_path=str(settings.model_path),
            model_sha256_verified=bool(info.get("model_sha256_verified", False)),
            environment=settings.environment,
            state_store=getattr(request.app.state, "store", None).name,
            bootstrap_mode=request.app.state.pipeline.bootstrap_mode,
            uptime_seconds=round(time.time() - request.app.state.started_at, 3),
        )



    @app.get("/stats", response_model=StatsResponse)
    async def stats(request: Request) -> StatsResponse:
        pipeline: ScoringPipeline = request.app.state.pipeline
        return StatsResponse(**await pipeline.stats())

    @app.post("/observe", dependencies=[Depends(require_ingest_key)])
    async def observe(payload: ObservationRequest, request: Request) -> dict:
        """Record a response outcome so the error-rate window stays accurate."""
        await request.app.state.pipeline.record_observation(
            client_ip=payload.client_ip,
            status_code=payload.status_code,
            body_bytes=payload.body_bytes,
            path=payload.path,
            timestamp=payload.timestamp,
        )
        return {"recorded": True}

    @app.post("/feedback", dependencies=[Depends(require_admin_key)])
    async def feedback(payload: FeedbackRequest, request: Request) -> dict:
        request.app.state.pipeline.record_feedback(
            payload.request_id, payload.label, payload.notes
        )
        return {"recorded": True, "request_id": payload.request_id, "label": payload.label}

    @app.get("/")
    async def root() -> dict:
        endpoints = [
            "/score",
            "/health",
            "/model",
            "/stats",
            "/observe",
            "/feedback",
        ]
        if settings.enable_dashboard:
            endpoints.extend(["/recent", "/alerts", "/events/stream", "/ui", "/docs"])
            if settings.enable_demo:
                endpoints.extend(["/admin/mode", "/demo/generate", "/demo/burst"])
        return {
            "service": "zero-day-api-anomaly-detector",
            "phase": "2 - real-time scoring",
            "environment": settings.environment,
            "dashboard": "/ui" if settings.enable_dashboard else None,
            "docs": "/docs" if settings.enable_dashboard else None,
            "endpoints": endpoints,
        }

    return app


app = create_app()
