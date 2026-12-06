"""Model training, scoring, explanations and persistence."""

from __future__ import annotations

import numpy as np

from src.model import AnomalyEnsemble
from src.train import load_model


def test_anomalies_score_higher_than_normals(trained_model_path, small_frames):
    ensemble = load_model(trained_model_path)
    frame_normal, frame_anomalous = small_frames
    normal_scores = ensemble.combined_scores(frame_normal.head(200))
    anomaly_scores = ensemble.combined_scores(frame_anomalous)
    assert anomaly_scores.mean() > normal_scores.mean()
    assert anomaly_scores.mean() == 1.0
    detection = (anomaly_scores >= ensemble.threshold).mean()
    assert detection >= 0.8


def test_threshold_is_percentile_calibrated(trained_model_path, small_frames):
    ensemble = load_model(trained_model_path)
    frame_normal, _ = small_frames
    flagged = (ensemble.combined_scores(frame_normal) >= ensemble.threshold).mean()
    assert 0.0 < flagged < 0.05


def test_explanations_rank_features(trained_model_path, small_frames):
    ensemble = load_model(trained_model_path)
    _, frame_anomalous = small_frames
    features = frame_anomalous.iloc[0].to_dict()
    drivers = ensemble.explain(features, top_k=5)
    assert len(drivers) == 5
    assert all("feature" in driver and "z_score" in driver for driver in drivers)
    assert abs(drivers[0]["z_score"]) >= abs(drivers[-1]["z_score"])


def test_artifact_roundtrip(trained_model_path):
    ensemble = load_model(trained_model_path)
    clone = AnomalyEnsemble.from_artifact(ensemble.to_artifact())
    assert clone.threshold == ensemble.threshold
    assert clone.feature_names == ensemble.feature_names
    sample = {name: 1.0 for name in ensemble.feature_names}
    assert clone.score_features(sample)["score"] == ensemble.score_features(sample)["score"]


def test_score_features_reports_components(trained_model_path):
    ensemble = load_model(trained_model_path)
    result = ensemble.score_features({name: 0.0 for name in ensemble.feature_names})
    assert set(result["components"]) == {"isolation_forest", "univariate"}
    assert result["trigger"]["type"] in {"isolation_forest", "univariate"}
    assert isinstance(result["score"], float)
    assert np.isfinite(result["score"])
