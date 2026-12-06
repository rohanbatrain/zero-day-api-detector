"""Dashboard router: static SOC UI + live feed + demo traffic generator.

* ``GET /ui``                — the dashboard single-page app
* ``GET /ui/static/<file>``  — its assets
* ``GET /recent``            — recent scored events (ring buffer) — requires admin key
* ``GET /events/stream``     — Server-Sent Events feed of scored requests — requires admin key
* ``GET /alerts``            — recent alert decisions — requires admin key
* ``GET /model``             — model metadata — requires admin key
* ``POST /admin/mode``       — runtime shadow-mode toggle — requires admin key
* ``GET /demo/attack-types`` — synthetic attack catalogue — requires admin key
* ``POST /demo/generate``    — generate + score one synthetic request — requires admin key
* ``POST /demo/burst``       — generate + score a burst from one client IP — requires admin key
"""

from __future__ import annotations

import asyncio
import json
import random
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse

from src.dataset_generator import (
    ATTACK_TYPES,
    generate_anomalous_requests,
    generate_normal_requests,
)
from src.pii import sanitize_request

from .schemas import BurstRequest, DemoRequest, ModeRequest
from .security import require_admin_key

router = APIRouter(tags=["dashboard"], dependencies=[Depends(require_admin_key)])

DASHBOARD_DIR = Path(__file__).resolve().parents[1] / "dashboard"
ALLOWED_ASSETS = {"styles.css", "app.js"}


def _dashboard_file(name: str) -> Path:
    path = DASHBOARD_DIR / name
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"dashboard asset not found: {name}")
    return path


@router.get("/ui", include_in_schema=False)
async def dashboard_index() -> HTMLResponse:
    if not (DASHBOARD_DIR / "index.html").exists():
        raise HTTPException(status_code=404, detail="dashboard is not installed")
    return HTMLResponse((DASHBOARD_DIR / "index.html").read_text(encoding="utf-8"))


@router.get("/ui/", include_in_schema=False)
async def dashboard_index_slash() -> HTMLResponse:
    return await dashboard_index()


@router.get("/ui/static/{asset}", include_in_schema=False)
async def dashboard_asset(asset: str) -> FileResponse:
    if asset not in ALLOWED_ASSETS:
        raise HTTPException(status_code=404, detail="unknown asset")
    return FileResponse(_dashboard_file(asset))


@router.get("/recent")
async def recent_events(request: Request, after: int = 0, limit: int = Query(default=200, le=1000)) -> dict[str, Any]:
    pipeline = request.app.state.pipeline
    return {"events": pipeline.recent_events(after_seq=after, limit=limit)}


@router.get("/events/stream")
async def events_stream(request: Request) -> StreamingResponse:
    pipeline = request.app.state.pipeline

    async def generator():
        last_seq = 0
        yield ": zero-day detector event stream\n\n"
        while True:
            if await request.is_disconnected():
                break
            try:
                events = pipeline.recent_events(after_seq=last_seq, limit=200)
                for event in events:
                    last_seq = event["seq"]
                    yield f"data: {json.dumps(event, default=str)}\n\n"
            except Exception as exc:  # noqa: BLE001 - keep the stream alive
                yield f"event: error\ndata: {json.dumps({'detail': str(exc)})}\n\n"
            await asyncio.sleep(1.0)

    return StreamingResponse(
        generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


@router.get("/alerts")
async def recent_alerts(request: Request, limit: int = Query(default=100, le=500)) -> dict[str, Any]:
    alerts = request.app.state.alerts
    return {"alerts": alerts.recent_alerts(limit=limit)}


@router.get("/model")
async def model_info(request: Request) -> dict[str, Any]:
    return request.app.state.detector.info()


@router.post("/admin/mode", dependencies=[Depends(require_admin_key)])
async def set_mode(payload: ModeRequest, request: Request) -> dict[str, Any]:
    """Toggle shadow mode at runtime.

    Requires ``X-API-Key: $ADMIN_API_KEY`` when an admin key is configured.
    """
    alerts = request.app.state.alerts
    alerts.bootstrap_override = payload.bootstrap
    return {
        "bootstrap_mode": alerts.bootstrap_mode,
        "override": alerts.bootstrap_override,
        "source": "override" if alerts.bootstrap_override is not None else "settings",
    }


@router.get("/demo/attack-types")
async def attack_types() -> dict[str, Any]:
    return {"attack_types": list(ATTACK_TYPES), "normal": "normal"}


def _build_demo_record(kind: str, attack_type: str | None, seed: int | None = None) -> dict[str, Any]:
    seed = seed if seed is not None else random.randint(1, 10**9)
    if kind == "normal":
        return generate_normal_requests(1, seed=seed)[0]
    records = generate_anomalous_requests(50, seed=seed)
    if attack_type:
        for record in records:
            if record["attack_type"] == attack_type:
                return record
        raise HTTPException(status_code=404, detail=f"unknown attack type: {attack_type}")
    return records[0]


def _demo_payload(record: dict[str, Any], include_context: bool, client_ip: str | None) -> dict[str, Any]:
    payload = dict(record["request"])
    payload["client_ip"] = client_ip or record.get("client_ip")
    # Synthetic records carry historical timestamps; score them "now" so the
    # sliding window behaves like live traffic (important for burst demos).
    payload["timestamp"] = time.time()
    if include_context:
        payload["context"] = record.get("context")
    return payload


@router.post("/demo/generate")
async def demo_generate(payload: DemoRequest, request: Request) -> JSONResponse:
    if not request.app.state.settings.enable_demo:
        raise HTTPException(status_code=403, detail="demo endpoints are disabled")
    record = _build_demo_record(payload.kind, payload.attack_type)
    built = _demo_payload(record, payload.context, payload.client_ip)
    result = await request.app.state.pipeline.score(built)
    return JSONResponse(
        {
            "ground_truth": "attack" if payload.kind == "attack" else "normal",
            "attack_type": record.get("attack_type"),
            "request": sanitize_request(
                {
                    "method": built.get("method"),
                    "path": built.get("path"),
                    "query": built.get("query"),
                    "headers": built.get("headers"),
                    "body": built.get("body"),
                    "client_ip": built.get("client_ip"),
                }
            ),
            "result": result,
        }
    )


@router.post("/demo/burst")
async def demo_burst(payload: BurstRequest, request: Request) -> JSONResponse:
    if not request.app.state.settings.enable_demo:
        raise HTTPException(status_code=403, detail="demo endpoints are disabled")
    pipeline = request.app.state.pipeline
    started = time.perf_counter()
    results: list[dict[str, Any]] = []

    for index in range(payload.count):
        if payload.kind == "normal":
            record = generate_normal_requests(1, seed=random.randint(1, 10**9))[0]
        else:
            records = generate_anomalous_requests(50, seed=random.randint(1, 10**9))
            if payload.attack_type:
                records = [r for r in records if r["attack_type"] == payload.attack_type] or records
            record = records[index % len(records)]
        built = _demo_payload(record, include_context=False, client_ip=payload.client_ip)
        results.append(await pipeline.score(built))

    flagged = sum(1 for result in results if result["is_anomaly"])
    scores = [result["score"] for result in results]
    return JSONResponse(
        {
            "sent": len(results),
            "flagged": flagged,
            "anomaly_rate": round(flagged / max(len(results), 1), 4),
            "mean_score": round(sum(scores) / max(len(scores), 1), 6),
            "first_score": scores[0] if scores else None,
            "last_score": scores[-1] if scores else None,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "sample": results[-1] if results else None,
        }
    )
