"""Isolation Forest training (report S5.4, S8.1.1).

The ensemble is fitted on NORMAL traffic only. The alert threshold is the
configured percentile (default: top 1%) of the training combined-score
distribution — a percentile-based cut-off rather than an arbitrary fixed
score (report S8.3).

The saved artifact bundles the group models, the univariate tail guard, the
feature order, the threshold, and per-feature statistics for explanations.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from .config import (
    DEFAULT_MAX_SAMPLES,
    DEFAULT_N_ESTIMATORS,
    DEFAULT_RANDOM_STATE,
    DEFAULT_THRESHOLD_PERCENTILE,
    FEATURES_CSV_PATH,
    MODEL_PATH,
    NORMAL_REQUESTS_PATH,
    ensure_dirs,
)
from .dataset_generator import load_records
from .feature_engineering import extract_features
from .model import AnomalyEnsemble
from .parser import from_payload


def build_feature_frame(records: list[dict[str, Any]]) -> pd.DataFrame:
    """Convert raw request records into a labelled feature DataFrame."""
    rows: list[dict[str, Any]] = []
    for record in records:
        request = from_payload(record.get("request", {}))
        features = extract_features(request, record.get("context"))
        row: dict[str, Any] = {
            "id": record.get("id"),
            "timestamp": record.get("timestamp"),
            "client_ip": record.get("client_ip"),
            "label": int(record.get("label", 0)),
            "attack_type": record.get("attack_type"),
        }
        row.update(features)
        rows.append(row)
    return pd.DataFrame(rows)


def train_model(
    frame: pd.DataFrame,
    *,
    threshold_percentile: float = DEFAULT_THRESHOLD_PERCENTILE,
    n_estimators: int = DEFAULT_N_ESTIMATORS,
    max_samples: int = DEFAULT_MAX_SAMPLES,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> AnomalyEnsemble:
    return AnomalyEnsemble.train(
        frame,
        threshold_percentile=threshold_percentile,
        n_estimators=n_estimators,
        max_samples=max_samples,
        random_state=random_state,
    )


def save_model(ensemble: AnomalyEnsemble, path: Path) -> Path:
    ensure_dirs()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    joblib.dump(ensemble.to_artifact(), tmp_path)
    os.replace(tmp_path, path)
    return path


def load_model(path: Path) -> AnomalyEnsemble:
    artifact = joblib.load(path)
    return AnomalyEnsemble.from_artifact(artifact)


def summarize(ensemble: AnomalyEnsemble, frame: pd.DataFrame) -> dict[str, Any]:
    scores = ensemble.combined_scores(frame)
    flagged = (scores >= ensemble.threshold).astype(int)
    return {
        "train_samples": int(len(frame)),
        "features": len(ensemble.feature_names),
        "feature_groups": {name: len(cols) for name, cols in ensemble.feature_groups.items()},
        "threshold": round(ensemble.threshold, 6),
        "threshold_percentile": ensemble.threshold_percentile,
        "flagged_at_threshold": int(flagged.sum()),
        "flagged_fraction": round(float(flagged.mean()), 5),
        "train_score_mean": round(float(scores.mean()), 6),
        "train_score_std": round(float(scores.std()), 6),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the anomaly detection ensemble.")
    parser.add_argument("--data", type=Path, default=NORMAL_REQUESTS_PATH, help="normal traffic JSON")
    parser.add_argument("--model-out", type=Path, default=MODEL_PATH)
    parser.add_argument("--features-out", type=Path, default=FEATURES_CSV_PATH)
    parser.add_argument("--threshold-percentile", type=float, default=DEFAULT_THRESHOLD_PERCENTILE)
    parser.add_argument("--n-estimators", type=int, default=DEFAULT_N_ESTIMATORS)
    parser.add_argument("--max-samples", type=int, default=DEFAULT_MAX_SAMPLES)
    args = parser.parse_args()

    records = load_records(args.data)
    frame = build_feature_frame(records)
    ensemble = train_model(
        frame,
        threshold_percentile=args.threshold_percentile,
        n_estimators=args.n_estimators,
        max_samples=args.max_samples,
    )
    save_model(ensemble, args.model_out)

    ensure_dirs()
    frame.to_csv(args.features_out, index=False)

    print(json.dumps(summarize(ensemble, frame), indent=2))
    print(f"Model saved to {args.model_out}")
    print(f"Features saved to {args.features_out}")


if __name__ == "__main__":
    main()
