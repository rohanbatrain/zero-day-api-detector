"""Shared fixtures: small synthetic dataset, trained model, service client."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from src.config import Settings
from src.dataset_generator import generate_anomalous_requests, generate_normal_requests
from src.train import build_feature_frame, save_model, train_model


@pytest.fixture(scope="session")
def small_records() -> tuple[list[dict], list[dict]]:
    normal = generate_normal_requests(600, seed=11)
    anomalous = generate_anomalous_requests(20, seed=12)
    return normal, anomalous


@pytest.fixture(scope="session")
def small_frames(small_records) -> tuple[pd.DataFrame, pd.DataFrame]:
    normal, anomalous = small_records
    return build_feature_frame(normal), build_feature_frame(anomalous)


@pytest.fixture(scope="session")
def trained_model_path(tmp_path_factory, small_frames) -> Path:
    frame_normal, _ = small_frames
    model_path = tmp_path_factory.mktemp("models") / "isolation_forest.pkl"
    ensemble = train_model(frame_normal, n_estimators=60, max_samples=256)
    save_model(ensemble, model_path)
    return model_path


@pytest.fixture()
def settings(trained_model_path, tmp_path) -> Settings:
    return Settings(
        model_path=trained_model_path,
        redis_url="redis://127.0.0.1:6399/0",
        bootstrap_mode=False,
        enable_demo=True,
        enable_dashboard=True,
        telemetry_enabled=False,
        telemetry_path=tmp_path / "telemetry.jsonl",
        feedback_path=tmp_path / "feedback.jsonl",
        slack_webhook_url=None,
        siem_webhook_url=None,
        environment="test",
        admin_api_key=None,
        ingest_api_key=None,
        allowed_hosts=("*",),
        model_sha256=None,
    )


@pytest.fixture()
def client(settings):
    from fastapi.testclient import TestClient

    from service.main import create_app

    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def sample_request() -> dict:
    return {
        "method": "GET",
        "path": "/api/v1/products/1234",
        "headers": {
            "Host": "api.example.com",
            "User-Agent": "okhttp/4.12.0",
            "Accept": "application/json",
        },
        "client_ip": "198.51.100.10",
    }


@pytest.fixture()
def attack_request() -> dict:
    nested: dict = {"value": "x"}
    for _ in range(40):
        nested = {"child": nested}
    return {
        "method": "POST",
        "path": "/api/v1/orders",
        "headers": {"Host": "api.example.com", "Content-Type": "application/json"},
        "body": {"order": nested},
        "client_ip": "203.0.113.5",
    }
