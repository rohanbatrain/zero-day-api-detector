"""Distribution drift metrics (research: PSI + KS-test monitoring).

PSI thresholds (industry convention):
    < 0.10  no significant shift
    < 0.25  moderate shift — monitor
    >= 0.25 major shift — retrain
"""

from __future__ import annotations

from typing import Any

import numpy as np

from src.utils import ks_2samp, population_stability_index


def feature_drift_report(
    reference: dict[str, np.ndarray],
    current: dict[str, np.ndarray],
    *,
    psi_warn: float = 0.1,
    psi_retrain: float = 0.25,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name, ref_values in reference.items():
        current_values = current.get(name)
        if current_values is None or len(current_values) == 0:
            continue
        psi = population_stability_index(np.asarray(ref_values), np.asarray(current_values))
        ks_stat, ks_pvalue = ks_2samp(np.asarray(ref_values), np.asarray(current_values))
        if psi >= psi_retrain:
            level = "major"
        elif psi >= psi_warn:
            level = "moderate"
        else:
            level = "none"
        rows.append(
            {
                "feature": name,
                "psi": round(float(psi), 4),
                "ks_statistic": round(float(ks_stat), 4),
                "ks_p_value": round(float(ks_pvalue), 6),
                "level": level,
            }
        )
    rows.sort(key=lambda row: row["psi"], reverse=True)
    return rows


def drift_verdict(rows: list[dict[str, Any]]) -> str:
    if any(row["level"] == "major" for row in rows):
        return "retrain"
    if any(row["level"] == "moderate" for row in rows):
        return "monitor"
    return "stable"


def score_drift(reference_scores: np.ndarray, current_scores: np.ndarray) -> dict[str, float]:
    stat, pvalue = ks_2samp(np.asarray(reference_scores), np.asarray(current_scores))
    return {
        "ks_statistic": round(float(stat), 4),
        "ks_p_value": round(float(pvalue), 8),
        "reference_mean": round(float(np.mean(reference_scores)), 5),
        "current_mean": round(float(np.mean(current_scores)), 5),
    }
