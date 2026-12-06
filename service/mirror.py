"""Mirror sink (Phase 3).

Envoy / NGINX duplicate production requests to this service. It accepts ANY
method and path, reconstructs the HTTP request, and scores it asynchronously —
the mirror response is discarded by the proxy, so it returns 202 immediately.

Run:
    uvicorn service.mirror:app --host 0.0.0.0 --port 8001
"""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from src.config import Settings, get_settings
from src.parser import HOP_BY_HOP_HEADERS, normalize_headers, parse_raw_http

from .alerting import AlertManager
from .model_store import DetectorStore
from .pipeline import ScoringPipeline
from .security import MaxBodySizeMiddleware, SecurityHeadersMiddleware
from .state import build_store

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("zero_day.mirror")


def create_mirror_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    settings.validate()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = settings
        app.state.started_at = time.time()
        app.state.detector = DetectorStore(settings.model_path, expected_sha256=settings.model_sha256_expected)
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
            "Mirror sink ready (shadow mode; bootstrap=%s, store=%s)",
            settings.bootstrap_mode,
            app.state.store.name,
        )
        yield
        await app.state.pipeline.close()

    app = FastAPI(
        title="Zero-Day Detector Mirror Sink",
        version="1.0.0",
        description="Receives mirrored production traffic and scores it out-of-band.",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    if settings.allowed_hosts != ("*",):
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
    app.add_middleware(MaxBodySizeMiddleware, max_bytes=settings.max_request_bytes)
    app.add_middleware(SecurityHeadersMiddleware, production=settings.is_production)

    @app.get("/health")
    async def health(request: Request) -> dict:
        detector: DetectorStore = request.app.state.detector
        return {
            "status": "ok" if detector.ready else "degraded",
            "model": detector.info(),
            "state_store": request.app.state.store.name,
            "bootstrap_mode": settings.bootstrap_mode,
            "uptime_seconds": round(time.time() - request.app.state.started_at, 3),
        }

    @app.api_route(
        "/{path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"],
    )
    async def mirror(path: str, request: Request) -> JSONResponse:
        raw = await request.body()
        headers = normalize_headers(
            {
                name: value
                for name, value in request.headers.items()
                if name.lower() not in HOP_BY_HOP_HEADERS and name.lower() != "content-length"
            }
        )
        query_string = request.url.query
        target = f"/{path}" + (f"?{query_string}" if query_string else "")
        raw_request = _reconstruct(request.method, target, headers, raw)

        forwarded = request.headers.get("x-forwarded-for")
        client_ip = forwarded.split(",")[0].strip() if forwarded else (
            request.client.host if request.client else "0.0.0.0"
        )
        parsed = parse_raw_http(raw_request, client_ip=client_ip, timestamp=time.time())

        if request.app.state.detector.ready:
            asyncio.create_task(request.app.state.pipeline.score_parsed(parsed))

        return JSONResponse({"mirrored": True, "method": parsed.method, "path": parsed.path}, status_code=202)

    return app


def _reconstruct(method: str, target: str, headers: dict[str, str], body: bytes) -> bytes:
    lines = [f"{method} {target} HTTP/1.1".encode("latin-1")]
    lines.extend(f"{name}: {value}".encode("latin-1", errors="replace") for name, value in headers.items())
    if not any(name.lower() == "host" for name in headers):
        lines.append(b"Host: mirror")
    lines.append(f"Content-Length: {len(body)}".encode("latin-1"))
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


app = create_mirror_app()
