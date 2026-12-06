"""Bootstrap recalibration and full retraining from telemetry."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

import numpy as np

from retraining.retrain import (
    full_retrain,
    load_telemetry,
    recalibrate_threshold,
    telemetry_features,
)
from src.feature_engineering import FEATURE_NAMES
from src.train import load_model


def _write_telemetry(path, small_frames, trained_model_path, count: int = 120):
    frame_normal, _ = small_frames
    ensemble = load_model(trained_model_path)
    subset = frame_normal.head(count)
    scores = ensemble.combined_scores(subset)
    now = time.time()
    with open(path, "w", encoding="utf-8") as handle:
        for index, (_, row) in enumerate(subset.iterrows()):
            record = {
                "timestamp": now - index,
                "request_id": f"req-{index}",
                "score": float(scores[index]),
                "is_anomaly": False,
                "label": None,
                "features": {name: float(row[name]) for name in FEATURE_NAMES},
                "context": {},
            }
            handle.write(json.dumps(record) + "\n")


def test_load_telemetry_and_features(tmp_path, small_frames, trained_model_path):
    path = tmp_path / "telemetry.jsonl"
    _write_telemetry(path, small_frames, trained_model_path)
    frame = load_telemetry(path)
    assert len(frame) == 120
    features = telemetry_features(frame)
    assert list(features.columns) == list(FEATURE_NAMES)


def test_bootstrap_recalibrates_threshold(tmp_path, small_frames, trained_model_path):
    path = tmp_path / "telemetry.jsonl"
    _write_telemetry(path, small_frames, trained_model_path)
    frame = load_telemetry(path)
    report = recalibrate_threshold(trained_model_path, frame, percentile=90.0, dry_run=True)
    assert report["mode"] == "bootstrap"
    assert report["new_threshold"] != report["old_threshold"]
    # dry run must not touch the artifact
    assert load_model(trained_model_path).threshold == report["old_threshold"]


def test_full_retrain_dry_run(tmp_path, small_frames, trained_model_path):
    path = tmp_path / "telemetry.jsonl"
    _write_telemetry(path, small_frames, trained_model_path)
    frame = load_telemetry(path)
    args = SimpleNamespace(
        window_hours=72.0,
        min_samples=50,
        n_estimators=40,
        max_samples=128,
        seed=1,
        keep=2,
        dry_run=True,
    )
    report = full_retrain(trained_model_path, frame, args)
    assert report["mode"] == "full_retrain"
    assert report["training_samples"] >= 50
    assert "drift_verdict" in report
    assert np.isfinite(report["new_threshold"])


def test_full_retrain_refuses_when_not_enough_samples(tmp_path, small_frames, trained_model_path):
    path = tmp_path / "telemetry.jsonl"
    _write_telemetry(path, small_frames, trained_model_path, count=10)
    frame = load_telemetry(path)
    args = SimpleNamespace(
        window_hours=72.0,
        min_samples=500,
        n_estimators=40,
        max_samples=128,
        seed=1,
        keep=2,
        dry_run=True,
    )
    try:
        full_retrain(trained_model_path, frame, args)
    except SystemExit as exc:
        assert "confidently-normal" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected SystemExit for insufficient samples")
