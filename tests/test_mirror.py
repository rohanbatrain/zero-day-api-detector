"""Mirror sink (Phase 3): catch-all ingestion and asynchronous scoring."""

from __future__ import annotations

import time


def _mirror_client(settings):
    from fastapi.testclient import TestClient

    from service.mirror import create_mirror_app

    return TestClient(create_mirror_app(settings))


def test_mirror_health(settings):
    with _mirror_client(settings) as client:
        body = client.get("/health").json()
        assert body["status"] == "ok"
        assert body["model"]["model_loaded"] is True
        assert body["state_store"] == "memory"


def test_mirror_accepts_any_path_and_scores_async(settings):
    with _mirror_client(settings) as client:
        response = client.post(
            "/api/v1/orders?limit=5",
            headers={"Content-Type": "application/json", "X-Forwarded-For": "203.0.113.9"},
            json={"order": {"product_id": "1234", "quantity": 2}},
        )
        assert response.status_code == 202
        assert response.json()["mirrored"] is True
        assert response.json()["path"] == "/api/v1/orders"

        time.sleep(0.4)  # allow the background scoring task to run
        recent = client.get("/health").json()
        assert recent["status"] == "ok"


def test_mirror_preserves_headers_for_features(settings):
    """The reconstructed request must keep original headers (num_headers etc.)."""
    from service.mirror import _reconstruct

    raw = _reconstruct(
        "POST",
        "/api/v1/orders",
        {"Host": "api.example.com", "User-Agent": "okhttp/4.12.0", "X-Custom": "abc"},
        b'{"a":1}',
    )
    text = raw.decode("latin-1")
    assert "User-Agent: okhttp/4.12.0" in text
    assert "X-Custom: abc" in text
    assert "Content-Length: 7" in text


def test_kafka_payload_builder_handles_both_shapes():
    from stream.kafka_consumer import build_score_payload

    wrapped = build_score_payload(
        {"request": {"method": "GET", "path": "/x"}, "client_ip": "10.0.0.1", "context": {"req_per_min": 5}}
    )
    assert wrapped["method"] == "GET"
    assert wrapped["client_ip"] == "10.0.0.1"
    assert wrapped["context"] == {"req_per_min": 5}

    flat = build_score_payload({"method": "POST", "path": "/y", "client_ip": "10.0.0.2"})
    assert flat["method"] == "POST"
