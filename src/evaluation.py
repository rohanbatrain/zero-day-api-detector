"""Offline evaluation of the Phase 1 detector (report S10).

Success criterion: the 50 synthetic anomalies should concentrate in the top
percentile of the score distribution, i.e. clear statistical separation from
the normal traffic bulk.

The evaluation reports:

* headline precision / recall / F1 / FPR / ROC-AUC at the calibrated top-1%
  threshold;
* threshold sensitivity, so the operating point is not taken on faith;
* an ablation of the two detector components (feature-bagged Isolation
  Forest ensemble vs univariate tail guard);
* seed stability across re-trained ensembles;
* a two-sample KS test between normal and anomalous score distributions.
"""

from __future__ import annotations

import argparse
import json
import warnings
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

from .config import FEATURES_CSV_PATH, MODEL_PATH, REPORTS_DIR, ensure_dirs
from .train import load_model, train_model
from .utils import ks_2samp, utc_now

THRESHOLD_GRID = (95.0, 99.0, 99.5, 99.9)
SEED_GRID = (7, 21, 42)


def confusion_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "true_positives": int(tp),
        "false_positives": int(fp),
        "true_negatives": int(tn),
        "false_negatives": int(fn),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fp / max(fp + tn, 1)), 6),
    }


def threshold_sensitivity(train_scores: np.ndarray, y_true: np.ndarray, scores: np.ndarray) -> list[dict[str, float]]:
    rows = []
    for percentile in THRESHOLD_GRID:
        threshold = float(np.quantile(train_scores, percentile / 100.0))
        predictions = (scores >= threshold).astype(int)
        rows.append({"percentile": percentile, **confusion_metrics(y_true, predictions)})
    return rows


def seed_stability(train_frame: pd.DataFrame, frame: pd.DataFrame, y_true: np.ndarray, threshold_percentile: float) -> dict[str, Any]:
    f1_scores, detection_rates = [], []
    for seed in SEED_GRID:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ensemble = train_model(
                train_frame, threshold_percentile=threshold_percentile, random_state=seed
            )
        scores = ensemble.combined_scores(frame)
        predictions = (scores >= ensemble.threshold).astype(int)
        f1_scores.append(float(f1_score(y_true, predictions, zero_division=0)))
        detection_rates.append(float(predictions[y_true == 1].mean()))
    f1_array = np.asarray(f1_scores)
    return {
        "seeds": list(SEED_GRID),
        "f1_mean": round(float(f1_array.mean()), 4),
        "f1_std": round(float(f1_array.std()), 4),
        "f1_coefficient_of_variation": round(float(f1_array.std() / max(f1_array.mean(), 1e-9)), 4),
        "detection_rate_mean": round(float(np.mean(detection_rates)), 4),
    }


def feature_separation(frame: pd.DataFrame, feature_names: list[str], top_k: int = 15) -> list[dict[str, Any]]:
    normal = frame[frame["label"] == 0]
    anomalies = frame[frame["label"] == 1]
    rows = []
    for name in feature_names:
        norm_values = normal[name].to_numpy(dtype=float)
        anom_values = anomalies[name].to_numpy(dtype=float)
        std = max(float(norm_values.std()), 1e-9)
        effect = abs(float(anom_values.mean()) - float(norm_values.mean())) / std
        rows.append(
            {
                "feature": name,
                "normal_mean": round(float(norm_values.mean()), 4),
                "anomaly_mean": round(float(anom_values.mean()), 4),
                "effect_size_std": round(effect, 3),
            }
        )
    rows.sort(key=lambda row: row["effect_size_std"], reverse=True)
    return rows[:top_k]


def _save_plots(
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    feature_rows: list[dict[str, Any]],
    reports_dir: Path,
) -> list[str]:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:  # noqa: BLE001 - plots are a nice-to-have
        return []

    saved: list[str] = []
    reports_dir.mkdir(parents=True, exist_ok=True)

    fig, ax = plt.subplots(figsize=(9, 5))
    bins = np.linspace(float(scores.min()), float(scores.max()), 80)
    ax.hist(scores[y_true == 0], bins=bins, alpha=0.7, label="normal", color="#2f81f7")
    ax.hist(scores[y_true == 1], bins=bins, alpha=0.9, label="anomalous", color="#f85149")
    ax.axvline(threshold, color="black", linestyle="--", linewidth=1.2, label="threshold (top 1%)")
    ax.set_yscale("log")
    ax.set_xlabel("Combined anomaly score (higher = more anomalous)")
    ax.set_ylabel("Requests (log scale)")
    ax.set_title("Score distribution: normal vs anomalous traffic")
    ax.legend()
    fig.tight_layout()
    path = reports_dir / "score_distribution.png"
    fig.savefig(path, dpi=140)
    plt.close(fig)
    saved.append(str(path))

    fpr, tpr, _ = roc_curve(y_true, scores)
    auc = roc_auc_score(y_true, scores)
    fig, ax = plt.subplots(figsize=(6.5, 5.5))
    ax.plot(fpr, tpr, color="#2f81f7", linewidth=1.8, label=f"Detector (AUC = {auc:.4f})")
    ax.plot([0, 1], [0, 1], color="grey", linestyle="--", linewidth=1)
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title("ROC curve — detection of synthetic anomalies")
    ax.legend(loc="lower right")
    fig.tight_layout()
    path = reports_dir / "roc_curve.png"
    fig.savefig(path, dpi=140)
    plt.close(fig)
    saved.append(str(path))

    top = feature_rows[:12][::-1]
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.barh([row["feature"] for row in top], [row["effect_size_std"] for row in top], color="#d29922")
    ax.set_xlabel("Effect size (|anomaly mean − normal mean| / normal std)")
    ax.set_title("Features that separate anomalous traffic most strongly")
    fig.tight_layout()
    path = reports_dir / "feature_separation.png"
    fig.savefig(path, dpi=140)
    plt.close(fig)
    saved.append(str(path))

    return saved


def evaluate(
    model_path: Path = MODEL_PATH,
    features_csv: Path = FEATURES_CSV_PATH,
    reports_dir: Path = REPORTS_DIR,
    run_stability: bool = True,
) -> dict[str, Any]:
    ensure_dirs()
    ensemble = load_model(model_path)
    frame = pd.read_csv(features_csv)
    feature_names = list(ensemble.feature_names)
    missing = [name for name in feature_names if name not in frame.columns]
    if missing:
        raise ValueError(f"Feature file is missing columns: {missing[:5]} ... retrain or regenerate features.")

    y_true = frame["label"].astype(int).to_numpy()
    scores = ensemble.combined_scores(frame)
    threshold = float(ensemble.threshold)
    predictions = (scores >= threshold).astype(int)

    group_ranks = ensemble.group_ranks(frame)
    univariate_ranks = ensemble.univariate_ranks(frame)
    group_only = group_ranks.max(axis=1).to_numpy()
    univariate_only = univariate_ranks.max(axis=1).to_numpy()

    train_mask = y_true == 0
    train_scores = scores[train_mask]

    anomaly_scores = scores[y_true == 1]
    normal_scores = scores[y_true == 0]
    detection_in_top_percentile = float((anomaly_scores >= threshold).mean()) if len(anomaly_scores) else 0.0
    ks_statistic, ks_p_value = ks_2samp(normal_scores, anomaly_scores)

    def ablation(name: str, signal: np.ndarray) -> dict[str, Any]:
        cutoff = float(np.quantile(signal[train_mask], ensemble.threshold_percentile / 100.0))
        preds = (signal >= cutoff).astype(int)
        metrics = confusion_metrics(y_true, preds)
        return {"signal": name, "threshold": round(cutoff, 6), **metrics}

    ablation_rows = [
        ablation("isolation_forest_only", group_only),
        ablation("univariate_only", univariate_only),
        ablation("hybrid", scores),
    ]

    stability = (
        seed_stability(frame[train_mask], frame, y_true, ensemble.threshold_percentile)
        if run_stability
        else {}
    )

    separation = feature_separation(frame, feature_names)
    plots = _save_plots(y_true, scores, threshold, separation, reports_dir)

    report: dict[str, Any] = {
        "generated_at": utc_now().isoformat(),
        "threshold": round(threshold, 6),
        "threshold_percentile": ensemble.threshold_percentile,
        "n_normal": int((y_true == 0).sum()),
        "n_anomalous": int((y_true == 1).sum()),
        "detection_rate_at_threshold": round(detection_in_top_percentile, 4),
        "metrics": confusion_metrics(y_true, predictions),
        "roc_auc": round(float(roc_auc_score(y_true, scores)), 6),
        "average_precision": round(float(average_precision_score(y_true, scores)), 6),
        "separation": {
            "normal_mean_score": round(float(normal_scores.mean()), 6),
            "anomaly_mean_score": round(float(anomaly_scores.mean()), 6),
            "normal_p99_score": round(float(np.quantile(normal_scores, 0.99)), 6),
            "anomaly_p50_score": round(float(np.median(anomaly_scores)), 6),
            "ks_statistic": round(ks_statistic, 4),
            "ks_p_value": round(ks_p_value, 8),
        },
        "threshold_sensitivity": threshold_sensitivity(train_scores, y_true, scores),
        "component_ablation": ablation_rows,
        "seed_stability": stability,
        "top_separating_features": separation,
        "plots": plots,
        "model_summary": ensemble.summary(),
    }

    report_path = reports_dir / "evaluation_report.json"
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    _write_markdown_summary(report, reports_dir / "evaluation_summary.md")
    return report


def _write_markdown_summary(report: dict[str, Any], path: Path) -> None:
    metrics = report["metrics"]
    lines = [
        "# Phase 1 Evaluation Summary",
        "",
        f"Generated: {report['generated_at']}  ",
        f"Model trained: {report['model_summary']['metadata'].get('trained_at', 'unknown')}  ",
        f"Dataset: {report['n_normal']:,} normal / {report['n_anomalous']} anomalous requests  ",
        f"Features: {report['model_summary']['n_features']} in "
        + " / ".join(f"{name} ({count})" for name, count in report["model_summary"]["groups"].items())
        + " group(s)",
        "",
        "## Headline metrics (threshold = top "
        f"{report['threshold_percentile']:g}% of training scores)",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Detection rate @ threshold | {report['detection_rate_at_threshold']:.1%} |",
        f"| Precision | {metrics['precision']:.4f} |",
        f"| Recall | {metrics['recall']:.4f} |",
        f"| F1 | {metrics['f1']:.4f} |",
        f"| False positive rate | {metrics['false_positive_rate']:.4%} |",
        f"| ROC-AUC | {report['roc_auc']:.4f} |",
        f"| Average precision | {report['average_precision']:.4f} |",
        f"| KS statistic (normal vs anomalous scores) | {report['separation']['ks_statistic']:.4f} "
        f"(p = {report['separation']['ks_p_value']:.2e}) |",
        "",
        "## Separation",
        "",
        f"- Normal mean score: **{report['separation']['normal_mean_score']:.4f}**",
        f"- Anomalous mean score: **{report['separation']['anomaly_mean_score']:.4f}**",
        f"- Normal p99 score: {report['separation']['normal_p99_score']:.4f}",
        f"- Anomalous median score: {report['separation']['anomaly_p50_score']:.4f}",
        "",
        "## Component ablation (each at the same top-"
        f"{report['threshold_percentile']:g}% operating point)",
        "",
        "| Signal | Precision | Recall | F1 | FP |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in report["component_ablation"]:
        lines.append(
            f"| {row['signal']} | {row['precision']:.4f} | {row['recall']:.4f} | {row['f1']:.4f} | {row['false_positives']} |"
        )
    lines += [
        "",
        "## Threshold sensitivity",
        "",
        "| Percentile | Precision | Recall | F1 | FP |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in report["threshold_sensitivity"]:
        lines.append(
            f"| {row['percentile']:g} | {row['precision']:.4f} | {row['recall']:.4f} | {row['f1']:.4f} | {row['false_positives']} |"
        )
    if report["seed_stability"]:
        stability = report["seed_stability"]
        lines += [
            "",
            "## Seed stability",
            "",
            f"- F1 across seeds {stability['seeds']}: mean {stability['f1_mean']:.4f}, "
            f"std {stability['f1_std']:.4f} (CV {stability['f1_coefficient_of_variation']:.4f})",
            f"- Mean detection rate: {stability['detection_rate_mean']:.1%}",
        ]
    lines += [
        "",
        "## Top separating features",
        "",
        "| Feature | Normal mean | Anomaly mean | Effect size (std) |",
        "| --- | --- | --- | --- |",
    ]
    for row in report["top_separating_features"]:
        lines.append(
            f"| `{row['feature']}` | {row['normal_mean']} | {row['anomaly_mean']} | {row['effect_size_std']} |"
        )
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate the trained detector.")
    parser.add_argument("--model", type=Path, default=MODEL_PATH)
    parser.add_argument("--features", type=Path, default=FEATURES_CSV_PATH)
    parser.add_argument("--reports-dir", type=Path, default=REPORTS_DIR)
    parser.add_argument("--no-stability", action="store_true", help="skip multi-seed retraining")
    args = parser.parse_args()

    report = evaluate(args.model, args.features, args.reports_dir, run_stability=not args.no_stability)
    print(json.dumps({
        "detection_rate_at_threshold": report["detection_rate_at_threshold"],
        "precision": report["metrics"]["precision"],
        "recall": report["metrics"]["recall"],
        "f1": report["metrics"]["f1"],
        "roc_auc": report["roc_auc"],
        "ks_statistic": report["separation"]["ks_statistic"],
    }, indent=2))
    print(f"Full report -> {args.reports_dir / 'evaluation_report.json'}")
    print(f"Summary      -> {args.reports_dir / 'evaluation_summary.md'}")


if __name__ == "__main__":
    main()
