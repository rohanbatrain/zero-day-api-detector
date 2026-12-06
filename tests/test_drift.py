"""Drift metrics used by the retraining pipeline."""

from __future__ import annotations

import numpy as np

from retraining.drift import drift_verdict, feature_drift_report, score_drift
from src.utils import ks_2samp, population_stability_index


def test_psi_zero_for_identical_distribution():
    rng = np.random.default_rng(0)
    values = rng.normal(0, 1, 2000)
    assert population_stability_index(values, values.copy()) == 0.0


def test_psi_large_for_shifted_distribution():
    rng = np.random.default_rng(1)
    reference = rng.normal(0, 1, 2000)
    shifted = rng.normal(3, 1, 2000)
    assert population_stability_index(reference, shifted) > 0.25


def test_ks_test_detects_shift_and_similarity():
    rng = np.random.default_rng(2)
    same = rng.normal(0, 1, 2000)
    other = rng.normal(0, 1, 2000)
    stat_same, pvalue_same = ks_2samp(same, other)
    assert stat_same < 0.06
    assert pvalue_same > 0.01

    shifted = rng.normal(2, 1, 2000)
    stat_shift, pvalue_shift = ks_2samp(same, shifted)
    assert stat_shift > 0.5
    assert pvalue_shift < 1e-6


def test_feature_drift_report_and_verdict():
    rng = np.random.default_rng(3)
    reference = {"stable": rng.normal(0, 1, 1000), "shifted": rng.normal(0, 1, 1000)}
    current = {"stable": rng.normal(0, 1, 1000), "shifted": rng.normal(4, 1, 1000)}
    rows = feature_drift_report(reference, current)
    by_feature = {row["feature"]: row for row in rows}
    assert by_feature["stable"]["level"] in {"none", "moderate"}
    assert by_feature["shifted"]["level"] == "major"
    assert drift_verdict(rows) == "retrain"
    assert drift_verdict([]) == "stable"


def test_score_drift_returns_summary():
    rng = np.random.default_rng(4)
    summary = score_drift(rng.normal(0.5, 0.05, 500), rng.normal(0.6, 0.05, 500))
    assert summary["ks_statistic"] > 0.5
    assert "current_mean" in summary
