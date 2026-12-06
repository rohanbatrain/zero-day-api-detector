"""Production configuration, API-key auth and HTTP hardening tests."""

from __future__ import annotations

from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from service.main import create_app
from service.model_store import DetectorStore, sha256_file


def _production(settings):
    return replace(
        settings,
        environment="production",
        ingest_api_key="i" * 32,
        admin_api_key="a" * 32,
        ip_hash_salt="s" * 32,
        allowed_hosts=("api.example.com",),
        enable_demo=False,
    )


def test_production_configuration_accepts_hardened_settings(settings):
    _production(settings).validate()


def test_unknown_environment_is_rejected(settings):
    with pytest.raises(RuntimeError, match="Unknown APP_ENV"):
        replace(settings, environment="prod-ish").validate()


def test_production_requires_ingest_key(settings):
    with pytest.raises(RuntimeError, match="INGEST_API_KEY"):
        replace(_production(settings), ingest_api_key=None).validate()


def test_production_requires_admin_key(settings):
    with pytest.raises(RuntimeError, match="ADMIN_API_KEY"):
        replace(_production(settings), admin_api_key=None).validate()


def test_production_rejects_shared_keys(settings):
    with pytest.raises(RuntimeError, match="must be different"):
        replace(_production(settings), admin_api_key="i" * 32).validate()


def test_production_rejects_default_salt(settings):
    with pytest.raises(RuntimeError, match="IP_HASH_SALT"):
        replace(_production(settings), ip_hash_salt="local-dev-salt-change-me").validate()


def test_production_rejects_wildcard_hosts(settings):
    with pytest.raises(RuntimeError, match="ALLOWED_HOSTS"):
        replace(_production(settings), allowed_hosts=("*",)).validate()


def test_production_rejects_demo_endpoints(settings):
    with pytest.raises(RuntimeError, match="ENABLE_DEMO"):
        replace(_production(settings), enable_demo=True).validate()


def test_production_alias_prod_is_supported(settings):
    replace(_production(settings), environment="prod").validate()


def test_ingest_key_protects_score(settings):
    app = create_app(replace(settings, ingest_api_key="i" * 32))
    with TestClient(app) as client:
        assert client.post("/score", json={"path": "/"}).status_code == 401
        response = client.post(
            "/score",
            json={"path": "/"},
            headers={"X-API-Key": "i" * 32},
        )
        assert response.status_code == 200


def test_admin_key_protects_admin_surfaces(settings):
    app = create_app(replace(settings, admin_api_key="a" * 32))
    with TestClient(app) as client:
        assert client.post("/feedback", json={"request_id": "x", "label": 0}).status_code == 401
        assert client.post("/admin/mode", json={"bootstrap": True}).status_code == 401
        assert client.post("/demo/generate", json={"kind": "normal"}).status_code == 401

        headers = {"X-API-Key": "a" * 32}
        assert (
            client.post("/feedback", json={"request_id": "x", "label": 0}, headers=headers).status_code
            == 200
        )
        assert client.post("/admin/mode", json={"bootstrap": True}, headers=headers).status_code == 200
        assert client.post("/demo/generate", json={"kind": "normal"}, headers=headers).status_code == 200


def test_security_headers_are_present(client):
    response = client.get("/ui")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]

    api_response = client.get("/health")
    assert api_response.headers["X-Content-Type-Options"] == "nosniff"
    assert "Content-Security-Policy" not in api_response.headers


def test_request_body_limit_returns_413(settings):
    app = create_app(replace(settings, max_request_bytes=32))
    with TestClient(app) as client:
        response = client.post("/score", json={"path": "/" + "a" * 200})
        assert response.status_code == 413


def test_trusted_hosts_reject_unknown_host(settings):
    app = create_app(replace(settings, allowed_hosts=("api.example.com",)))
    with TestClient(app, base_url="http://api.example.com") as client:
        assert client.get("/health").status_code == 200
    with TestClient(app, base_url="http://attacker.example") as client:
        assert client.get("/health").status_code == 400


def test_dashboard_can_be_disabled(settings):
    app = create_app(replace(settings, enable_dashboard=False))
    with TestClient(app) as client:
        assert client.get("/ui").status_code == 404
        assert client.get("/recent").status_code == 404
        assert client.get("/health").status_code == 200


def test_docs_are_disabled_in_production(settings):
    app = create_app(_production(settings))
    with TestClient(app, base_url="http://api.example.com") as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/health").status_code == 200


def test_model_checksum_is_enforced(trained_model_path):
    with pytest.raises(RuntimeError, match="checksum mismatch"):
        DetectorStore(trained_model_path, expected_sha256="0" * 64).load()

    store = DetectorStore(trained_model_path, expected_sha256=sha256_file(trained_model_path))
    assert store.load().ready
    assert store.info()["model_sha256_verified"] is True


def test_health_reports_environment(client):
    body = client.get("/health").json()
    assert body["environment"] == "test"
    assert body["model_sha256_verified"] is False
