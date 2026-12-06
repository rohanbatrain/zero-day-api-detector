"""Periodic retraining and bootstrap calibration (Phase 4, report S8.4).

Two modes:

* ``--bootstrap`` — Phase 3 shadow-mode calibration. Does not retrain the
  model; it re-calibrates the alert threshold from live telemetry after the
  24–48h baseline period so the 1% alert budget matches real traffic.
* default — full retrain on recent confidently-normal telemetry, with a
  PSI/KS drift report against the previous baseline. The previous artifact is
  archived and the new one replaces it atomically (the service hot-reloads).

Usage:
    python -m retraining.retrain --bootstrap
    python -m retraining.retrain --window-hours 72
    python -m retraining.retrain --dry-run
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import shutil
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from src.config import (
    MODEL_ARCHIVE_DIR,
    MODEL_PATH,
    RETRAINING_LOG_PATH,
    TELEMETRY_PATH,
    ensure_dirs,
)
from src.feature_engineering import FEATURE_NAMES
from src.train import load_model, save_model
from src.utils import iso_now

from .drift import drift_verdict, feature_drift_report, score_drift

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("zero_day.retrain")


def load_telemetry(path: Path, window_hours: float | None = None) -> pd.DataFrame:
    if not path.exists():
        raise SystemExit(f"Telemetry file not found: {path}. Run the detector first.")
    rows: list[dict[str, Any]] = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    if not rows:
        raise SystemExit(f"Telemetry file is empty: {path}")

    frame = pd.json_normalize(rows, sep=".")
    # The service writes features under a "features" object; flatten them so
    # the telemetry frame exposes the same column names as the training frame.
    rename = {
        column: column[len("features."):]
        for column in frame.columns
        if column.startswith("features.")
    }
    if rename:
        frame = frame.rename(columns=rename)
    if window_hours is not None:
        cutoff = time.time() - window_hours * 3600
        frame = frame[frame["timestamp"] >= cutoff]
    if frame.empty:
        raise SystemExit(f"No telemetry within the last {window_hours}h.")

    # Join feedback labels from feedback.jsonl by request_id
    feedback_path = TELEMETRY_PATH.parent / "feedback.jsonl"
    if feedback_path.exists():
        feedback_rows: list[dict[str, Any]] = []
        with open(feedback_path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    feedback_rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        if feedback_rows:
            feedback_df = pd.DataFrame(feedback_rows)
            # Keep only the latest label per request_id
            feedback_df = feedback_df.sort_values("timestamp").drop_duplicates(subset="request_id", keep="last")
            # Merge labels into telemetry
            frame = frame.merge(feedback_df[["request_id", "label"]], on="request_id", how="left")
            logger.info("Merged %d feedback labels into telemetry", feedback_df["label"].notna().sum())

    return frame.reset_index(drop=True)


def telemetry_features(frame: pd.DataFrame) -> pd.DataFrame:
    missing = [name for name in FEATURE_NAMES if name not in frame.columns]
    if missing:
        raise SystemExit(
            f"Telemetry is missing feature columns: {missing[:5]}... "
            "Was it produced by this version of the detector?"
        )
    return frame.loc[:, list(FEATURE_NAMES)].astype(np.float64)


def recalibrate_threshold(model_path: Path, telemetry: pd.DataFrame, percentile: float, dry_run: bool, force: bool = False) -> dict[str, Any]:
    ensemble = load_model(model_path)
    scores = telemetry["score"].astype(float).to_numpy()
    new_threshold = float(np.quantile(scores, percentile / 100.0))

    # Check threshold drift limit
    old_threshold = ensemble.threshold
    if old_threshold > 0:
        threshold_drift = abs(new_threshold - old_threshold) / old_threshold
    else:
        threshold_drift = float("inf")
    threshold_drift_exceeded = threshold_drift > MAX_THRESHOLD_DRIFT_FRACTION

    review_required = threshold_drift_exceeded
    if review_required and not dry_run and not force:
        raise SystemExit(
            "Bootstrap calibration blocked: threshold drift exceeds limit. "
            f"Threshold drift: {threshold_drift:.1%} (limit: {MAX_THRESHOLD_DRIFT_FRACTION:.0%}). "
            "Use --force to override (requires manual review)."
        )

    report = {
        "mode": "bootstrap",
        "calibrated_at": iso_now(),
        "samples": int(len(scores)),
        "percentile": percentile,
        "old_threshold": old_threshold,
        "new_threshold": new_threshold,
        "threshold_drift_fraction": round(threshold_drift, 4) if threshold_drift != float("inf") else None,
        "threshold_drift_exceeded": threshold_drift_exceeded,
        "max_allowed_threshold_drift": MAX_THRESHOLD_DRIFT_FRACTION,
        "review_required": review_required,
        "live_score_mean": round(float(scores.mean()), 6),
        "live_score_p50": round(float(np.quantile(scores, 0.5)), 6),
        "live_score_p99": round(float(np.quantile(scores, 0.99)), 6),
    }
    if not dry_run:
        ensemble.threshold = new_threshold
        ensemble.metadata["bootstrap_calibrated_at"] = report["calibrated_at"]
        ensemble.metadata["bootstrap_samples"] = report["samples"]
        save_model(ensemble, model_path)
        # Write manifest with allowed checksums
        manifest_path = model_path.with_suffix(model_path.suffix + ".sha256")
        import hashlib
        digest = hashlib.sha256()
        with open(model_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        new_checksum = digest.hexdigest()
        with open(manifest_path, "a", encoding="utf-8") as handle:
            handle.write(new_checksum + "\n")
        report["model_sha256"] = new_checksum
    return report


# Drift limits for retraining safety
MAX_THRESHOLD_DRIFT_FRACTION = 0.10  # Max 10% threshold change per retrain
MAX_FEATURE_PSI_DRIFT = 0.25         # Max PSI per feature before requiring review


def full_retrain(model_path: Path, telemetry: pd.DataFrame, args: argparse.Namespace) -> dict[str, Any]:
    ensemble = load_model(model_path)
    scores = telemetry["score"].astype(float).to_numpy()

    if "label" in telemetry.columns and telemetry["label"].notna().any():
        training_mask = telemetry["label"].fillna(-1).astype(float) == 0
    else:
        # No labels: treat everything below the current threshold as
        # confidently normal, and cap the contamination at 10%.
        training_mask = scores < ensemble.threshold
        if training_mask.sum() > 0.9 * len(scores):
            cutoff = float(np.quantile(scores, 0.9))
            training_mask = scores <= cutoff

    training = telemetry[training_mask]
    if len(training) < args.min_samples:
        raise SystemExit(
            f"Only {len(training)} confidently-normal samples in the window "
            f"(need {args.min_samples}); keeping the current model."
        )

    frame = telemetry_features(training)
    new_ensemble = type(ensemble).train(
        frame,
        threshold_percentile=ensemble.threshold_percentile,
        n_estimators=args.n_estimators,
        max_samples=args.max_samples,
        random_state=args.seed,
    )

    reference = {name: ensemble.feature_cdf[name] for name in FEATURE_NAMES if name in ensemble.feature_cdf}
    current = {name: frame[name].to_numpy() for name in reference}
    drift_rows = feature_drift_report(reference, current) if reference else []
    drift_verdict_result = drift_verdict(drift_rows) if drift_rows else "unknown"

    # Check threshold drift limit
    old_threshold = ensemble.threshold
    new_threshold = new_ensemble.threshold
    if old_threshold > 0:
        threshold_drift = abs(new_threshold - old_threshold) / old_threshold
    else:
        threshold_drift = float("inf")
    threshold_drift_exceeded = threshold_drift > MAX_THRESHOLD_DRIFT_FRACTION

    # Check feature drift limits
    major_feature_drift = any(row["level"] == "major" for row in drift_rows)
    moderate_feature_drift = any(row["level"] == "moderate" for row in drift_rows)

    # Determine if review is required
    review_required = drift_verdict_result == "retrain" or threshold_drift_exceeded or major_feature_drift
    if review_required and not args.dry_run and not getattr(args, "force", False):
        raise SystemExit(
            "Retrain blocked: major drift detected or threshold drift exceeds limit. "
            f"Threshold drift: {threshold_drift:.1%} (limit: {MAX_THRESHOLD_DRIFT_FRACTION:.0%}), "
            f"Drift verdict: {drift_verdict_result}. "
            "Use --force to override (requires manual review)."
        )

    report = {
        "mode": "full_retrain",
        "retrained_at": iso_now(),
        "training_samples": int(len(training)),
        "window_hours": args.window_hours,
        "old_threshold": old_threshold,
        "new_threshold": new_threshold,
        "threshold_drift_fraction": round(threshold_drift, 4) if threshold_drift != float("inf") else None,
        "threshold_drift_exceeded": threshold_drift_exceeded,
        "max_allowed_threshold_drift": MAX_THRESHOLD_DRIFT_FRACTION,
        "drift": drift_rows[:15],
        "drift_verdict": drift_verdict_result,
        "major_feature_drift": major_feature_drift,
        "moderate_feature_drift": moderate_feature_drift,
        "review_required": review_required,
        "score_drift": score_drift(ensemble.train_combined_sample, new_ensemble.train_combined_sample)
        if len(ensemble.train_combined_sample)
        else {},
    }

    if not args.dry_run:
        archive = MODEL_ARCHIVE_DIR / f"{model_path.stem}_{time.strftime('%Y%m%d_%H%M%S')}.pkl"
        archive.parent.mkdir(parents=True, exist_ok=True)
        if model_path.exists():
            shutil.copy2(model_path, archive)
        save_model(new_ensemble, model_path)
        # Write manifest with allowed checksums
        manifest_path = model_path.with_suffix(model_path.suffix + ".sha256")
        import hashlib
        digest = hashlib.sha256()
        with open(model_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        new_checksum = digest.hexdigest()
        # Append to manifest
        with open(manifest_path, "a", encoding="utf-8") as handle:
            handle.write(new_checksum + "\n")
        _prune_archives(MODEL_ARCHIVE_DIR, keep=args.keep)
        report["archived_to"] = str(archive)
        report["model_sha256"] = new_checksum

    return report


def _prune_archives(archive_dir: Path, keep: int) -> None:
    archives = sorted(archive_dir.glob("isolation_forest_*.pkl"), key=lambda p: p.stat().st_mtime)
    for old in archives[:-keep] if keep > 0 else archives:
        with contextlib.suppress(OSError):
            old.unlink()


def append_log(report: dict[str, Any], path: Path = RETRAINING_LOG_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(report, default=str) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Retrain or recalibrate the detector.")
    parser.add_argument("--telemetry", type=Path, default=TELEMETRY_PATH)
    parser.add_argument("--model", type=Path, default=MODEL_PATH)
    parser.add_argument("--window-hours", type=float, default=72.0)
    parser.add_argument("--min-samples", type=int, default=2_000)
    parser.add_argument("--percentile", type=float, default=99.0, help="bootstrap alert percentile")
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--max-samples", type=int, default=512)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--keep", type=int, default=5, help="archives to retain")
    parser.add_argument("--bootstrap", action="store_true", help="recalibrate threshold only")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--force", action="store_true", help="override drift limits (requires manual review)")
    args = parser.parse_args()

    ensure_dirs()
    telemetry = load_telemetry(args.telemetry, window_hours=args.window_hours)
    logger.info("Loaded %s telemetry rows from %s", len(telemetry), args.telemetry)

    if args.bootstrap:
        report = recalibrate_threshold(args.model, telemetry, args.percentile, args.dry_run, args.force)
    else:
        report = full_retrain(args.model, telemetry, args)

    append_log(report)
    print(json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()
