"""FastAPI service behaviour with an in-memory state store."""

from __future__ import annotations

import json


def test_health_reports_model_and_store(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["model_loaded"] is True
    assert body["state_store"] == "memory"
    assert body["status"] in {"ok", "degraded"}


def test_score_normal_and_attack_requests(client, sample_request, attack_request):
    normal = client.post("/score", json=sample_request)
    assert normal.status_code == 200
    normal_body = normal.json()

    attack = client.post("/score", json=attack_request)
    assert attack.status_code == 200
    attack_body = attack.json()

    assert set(normal_body) >= {"request_id", "score", "threshold", "is_anomaly", "percentile", "trigger"}
    assert attack_body["score"] >= normal_body["score"]
    assert attack_body["is_anomaly"] is True
    assert attack_body["top_features"]


def test_stats_accumulate(client, sample_request):
    before = client.get("/stats").json()
    client.post("/score", json=sample_request)
    after = client.get("/stats").json()
    assert after["scored"] == before["scored"] + 1


def test_feedback_is_recorded(client, settings, sample_request):
    body = client.post("/score", json=sample_request).json()
    response = client.post(
        "/feedback", json={"request_id": body["request_id"], "label": 0, "notes": "false positive"}
    )
    assert response.status_code == 200
    assert response.json()["recorded"] is True
    assert settings.feedback_path.exists()
    line = json.loads(settings.feedback_path.read_text().strip())
    assert line["request_id"] == body["request_id"]
    assert line["label"] == 0


def test_observe_records_response_outcome(client):
    response = client.post(
        "/observe",
        json={"client_ip": "198.51.100.55", "status_code": 500, "body_bytes": 120, "path": "/api/v1/orders"},
    )
    assert response.status_code == 200
    assert response.json()["recorded"] is True


def test_bootstrap_mode_never_alerts(settings, attack_request):
    from fastapi.testclient import TestClient

    from service.main import create_app

    bootstrap_settings = type(settings)(
        model_path=settings.model_path,
        redis_url=settings.redis_url,
        bootstrap_mode=True,
        telemetry_enabled=False,
        telemetry_path=settings.telemetry_path,
        feedback_path=settings.feedback_path,
    )
    app = create_app(bootstrap_settings)
    with TestClient(app) as test_client:
        body = test_client.post("/score", json=attack_request).json()
        assert body["is_anomaly"] is True
        assert body["bootstrap_mode"] is True
        assert test_client.get("/stats").json()["alerts_sent"] == 0
