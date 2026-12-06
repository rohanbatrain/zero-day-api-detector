#!/usr/bin/env python3
"""End-to-end Phase 1 pipeline: generate -> featurize -> train -> evaluate.

Run from the repository root:
    python scripts/run_pipeline.py
    python scripts/run_pipeline.py --normal 20000 --anomalies 100
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src import dataset_generator, evaluation  # noqa: E402
from src.config import (  # noqa: E402
    ANOMALOUS_REQUESTS_PATH,
    EVALUATION_REPORT_PATH,
    FEATURES_CSV_PATH,
    MODEL_PATH,
    NORMAL_REQUESTS_PATH,
    ensure_dirs,
)
from src.train import build_feature_frame, save_model, train_model  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the full offline detection pipeline.")
    parser.add_argument("--normal", type=int, default=dataset_generator.DEFAULT_NORMAL_COUNT)
    parser.add_argument("--anomalies", type=int, default=dataset_generator.DEFAULT_ANOMALOUS_COUNT)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--threshold-percentile", type=float, default=99.0)
    parser.add_argument("--skip-generation", action="store_true", help="reuse existing JSON dataset")
    args = parser.parse_args()

    ensure_dirs()
    started = time.perf_counter()

    if args.skip_generation:
        print("[1/4] Reusing existing dataset ...")
    else:
        print("[1/4] Generating synthetic traffic ...")
        counts = dataset_generator.generate_dataset(args.normal, args.anomalies, args.seed)
        print(f"      {counts['normal']:,} normal + {counts['anomalous']} anomalous requests")

    print("[2/4] Extracting features ...")
    normal = dataset_generator.load_records(NORMAL_REQUESTS_PATH)
    anomalous = dataset_generator.load_records(ANOMALOUS_REQUESTS_PATH)
    frame_normal = build_feature_frame(normal)
    frame_anomalous = build_feature_frame(anomalous)
    frame = pd.concat([frame_normal, frame_anomalous], ignore_index=True)
    frame.to_csv(FEATURES_CSV_PATH, index=False)
    print(f"      {frame.shape[0]:,} rows x {frame.shape[1]} columns -> {FEATURES_CSV_PATH}")

    print("[3/4] Training Isolation Forest ensemble on normal traffic only ...")
    ensemble = train_model(
        frame_normal,
        threshold_percentile=args.threshold_percentile,
        n_estimators=args.n_estimators,
    )
    save_model(ensemble, MODEL_PATH)
    print(f"      model -> {MODEL_PATH} (threshold={ensemble.threshold:.6f})")

    print("[4/4] Evaluating on held-out anomalies ...")
    report = evaluation.evaluate(MODEL_PATH, FEATURES_CSV_PATH)

    elapsed = time.perf_counter() - started
    headline = {
        "detection_rate_at_threshold": report["detection_rate_at_threshold"],
        "precision": report["metrics"]["precision"],
        "recall": report["metrics"]["recall"],
        "f1": report["metrics"]["f1"],
        "false_positive_rate": report["metrics"]["false_positive_rate"],
        "roc_auc": report["roc_auc"],
        "average_precision": report["average_precision"],
        "normal_mean_score": report["separation"]["normal_mean_score"],
        "anomaly_mean_score": report["separation"]["anomaly_mean_score"],
        "ks_statistic": report["separation"]["ks_statistic"],
    }
    print(json.dumps(headline, indent=2))
    print(f"\nArtifacts:\n  model    {MODEL_PATH}\n  features {FEATURES_CSV_PATH}"
          f"\n  report   {EVALUATION_REPORT_PATH}\n  summary  {EVALUATION_REPORT_PATH.with_name('evaluation_summary.md')}")
    print(f"Completed in {elapsed:.1f}s")


if __name__ == "__main__":
    main()
