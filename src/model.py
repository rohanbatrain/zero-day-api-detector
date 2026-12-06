"""Hybrid anomaly detection model.

Architecture (all components trained on NORMAL traffic only):

1. **Feature-bagged Isolation Forest ensemble** — one Isolation Forest per
   feature group (body / url / protocol / behaviour). Running forests on
   focused subspaces prevents the dilution that occurs when a single forest
   averages random splits over 30+ mixed features (research: feature bagging
   for outlier detection, Lazarevic & Kumar 2005).

2. **Univariate tail guard** — the empirical CDF of every feature, learned
   from the training baseline. It flags a request that lies beyond the normal
   range of any single feature (e.g. a 60-level JSON bomb) where Isolation
   Forest's leaf-size correction can saturate. This is the production-grade
   answer to Isolation Forest's known weakness with single-dimension
   extremes and binary indicators.

Both signals are mapped to calibrated percentiles in [0, 1] against the
training distribution, combined with a max (either signal firing is enough),
and the alert threshold is the configured percentile of the combined
training score (top 1% by default) — percentile-based, not a fixed cut-off.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .config import (
    DEFAULT_MAX_SAMPLES,
    DEFAULT_N_ESTIMATORS,
    DEFAULT_RANDOM_STATE,
    DEFAULT_THRESHOLD_PERCENTILE,
)
from .feature_engineering import FEATURE_GROUPS, FEATURE_NAMES
from .utils import iso_now

ARTIFACT_VERSION = 3
SCORE_SAMPLE_LIMIT = 5_000


def _ecdf_rank(sorted_reference: np.ndarray, values: np.ndarray) -> np.ndarray:
    """Percentile of each value within a sorted reference sample.

    Values within the training range receive a tie-aware mid-rank; values
    beyond the training maximum receive exactly 1.0.
    """
    left = np.searchsorted(sorted_reference, values, side="left")
    right = np.searchsorted(sorted_reference, values, side="right")
    return (left + 0.5 * (right - left)) / max(len(sorted_reference), 1)


def _lower_cdf(sorted_reference: np.ndarray, values: np.ndarray) -> np.ndarray:
    """Empirical P(X < value) for a sorted reference sample.

    Zero for values at/below the training minimum, 1.0 for values beyond the
    training maximum. Handles zero-inflated and binary features naturally.
    """
    return np.searchsorted(sorted_reference, values, side="left") / max(len(sorted_reference), 1)


class AnomalyEnsemble:
    """Trained ensemble + calibrated threshold. Create via `train()` or `load()`."""

    def __init__(
        self,
        *,
        feature_names: tuple[str, ...] | list[str] = FEATURE_NAMES,
        feature_groups: dict[str, tuple[str, ...]] | None = None,
        group_models: dict[str, IsolationForest] | None = None,
        group_score_samples: dict[str, np.ndarray] | None = None,
        feature_cdf: dict[str, np.ndarray] | None = None,
        threshold: float = 1.0,
        threshold_percentile: float = DEFAULT_THRESHOLD_PERCENTILE,
        feature_stats: dict[str, dict[str, float]] | None = None,
        train_combined_sample: np.ndarray | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.feature_names = list(feature_names)
        self.feature_groups = {
            name: tuple(cols) for name, cols in (feature_groups or FEATURE_GROUPS).items()
        }
        self.group_models = group_models or {}
        self.group_score_samples = {
            name: np.asarray(values) for name, values in (group_score_samples or {}).items()
        }
        self.feature_cdf = {name: np.asarray(values) for name, values in (feature_cdf or {}).items()}
        self.threshold = float(threshold)
        self.threshold_percentile = float(threshold_percentile)
        self.feature_stats = feature_stats or {}
        self.train_combined_sample = np.sort(
            np.asarray(train_combined_sample if train_combined_sample is not None else [0.0])
        )
        self.metadata = metadata or {}

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    @classmethod
    def train(
        cls,
        frame: pd.DataFrame,
        *,
        threshold_percentile: float = DEFAULT_THRESHOLD_PERCENTILE,
        n_estimators: int = DEFAULT_N_ESTIMATORS,
        max_samples: int = DEFAULT_MAX_SAMPLES,
        random_state: int = DEFAULT_RANDOM_STATE,
        feature_names: tuple[str, ...] | list[str] = FEATURE_NAMES,
        feature_groups: dict[str, tuple[str, ...]] | None = None,
    ) -> AnomalyEnsemble:
        groups = feature_groups or FEATURE_GROUPS
        feature_names = list(feature_names)
        X_full = frame.loc[:, feature_names].astype(np.float64)
        y_size = len(X_full)

        group_models: dict[str, IsolationForest] = {}
        group_score_samples: dict[str, np.ndarray] = {}
        for name, columns in groups.items():
            matrix = frame.loc[:, list(columns)].astype(np.float64).to_numpy()
            model = IsolationForest(
                n_estimators=n_estimators,
                max_samples=min(max_samples, y_size),
                contamination="auto",
                random_state=random_state,
                n_jobs=-1,
            )
            model.fit(matrix)
            group_models[name] = model
            group_score_samples[name] = np.sort(-model.score_samples(matrix))

        feature_cdf = {
            name: np.sort(X_full[name].to_numpy(dtype=np.float64)) for name in feature_names
        }

        feature_stats: dict[str, dict[str, float]] = {}
        for name in feature_names:
            values = X_full[name].to_numpy()
            std = float(np.std(values))
            feature_stats[name] = {
                "mean": float(np.mean(values)),
                "std": std if std > 1e-9 else 1e-9,
                "p25": float(np.quantile(values, 0.25)),
                "p50": float(np.quantile(values, 0.50)),
                "p75": float(np.quantile(values, 0.75)),
            }

        ensemble = cls(
            feature_names=feature_names,
            feature_groups=groups,
            group_models=group_models,
            group_score_samples=group_score_samples,
            feature_cdf=feature_cdf,
            threshold=1.0,
            threshold_percentile=threshold_percentile,
            feature_stats=feature_stats,
        )

        combined_train = ensemble.combined_scores(X_full)
        ensemble.threshold = float(np.quantile(combined_train, threshold_percentile / 100.0))
        sample = np.sort(combined_train)
        if len(sample) > SCORE_SAMPLE_LIMIT:
            indices = np.linspace(0, len(sample) - 1, SCORE_SAMPLE_LIMIT).astype(int)
            sample = sample[indices]
        ensemble.train_combined_sample = sample
        ensemble.metadata = {
            "trained_at": iso_now(),
            "n_samples": int(y_size),
            "n_estimators": int(n_estimators),
            "max_samples": int(min(max_samples, y_size)),
            "threshold_percentile": float(threshold_percentile),
            "random_state": int(random_state),
            "score_definition": (
                "combined = max(isolation-forest group rank, univariate tail rank); "
                "higher == more anomalous"
            ),
            "feature_groups": {name: list(cols) for name, cols in groups.items()},
        }
        return ensemble

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    def _ensure_frame(self, data: pd.DataFrame | dict[str, float] | list[dict[str, float]] | np.ndarray) -> pd.DataFrame:
        if isinstance(data, pd.DataFrame):
            frame = data
        elif isinstance(data, np.ndarray):
            frame = pd.DataFrame(data, columns=self.feature_names)
        elif isinstance(data, dict):
            frame = pd.DataFrame([{name: float(data.get(name, 0.0)) for name in self.feature_names}])
        else:
            frame = pd.DataFrame(
                [{name: float(row.get(name, 0.0)) for name in self.feature_names} for row in data]
            )
        missing = [name for name in self.feature_names if name not in frame.columns]
        if missing:
            frame = frame.copy()
            for name in missing:
                frame[name] = 0.0
        return frame.loc[:, self.feature_names].astype(np.float64)

    def group_ranks(self, data: pd.DataFrame | dict[str, float] | list[dict[str, float]]) -> pd.DataFrame:
        frame = self._ensure_frame(data)
        ranks: dict[str, np.ndarray] = {}
        for name, columns in self.feature_groups.items():
            model = self.group_models.get(name)
            if model is None:
                continue
            raw = -model.score_samples(frame.loc[:, list(columns)].to_numpy())
            ranks[name] = _ecdf_rank(self.group_score_samples[name], raw)
        return pd.DataFrame(ranks, index=frame.index)

    def univariate_ranks(self, data: pd.DataFrame | dict[str, float] | list[dict[str, float]]) -> pd.DataFrame:
        frame = self._ensure_frame(data)
        ranks = {
            name: _lower_cdf(self.feature_cdf[name], frame[name].to_numpy())
            for name in self.feature_names
            if name in self.feature_cdf
        }
        return pd.DataFrame(ranks, index=frame.index)

    def combined_scores(self, data: pd.DataFrame | dict[str, float] | list[dict[str, float]]) -> np.ndarray:
        frame = self._ensure_frame(data)
        group = self.group_ranks(frame).max(axis=1).to_numpy()
        univariate = self.univariate_ranks(frame).max(axis=1).to_numpy()
        return np.maximum(group, univariate)

    def score_features(self, features: dict[str, float], explain: bool = True) -> dict[str, Any]:
        frame = self._ensure_frame(features)
        group_ranks = self.group_ranks(frame).iloc[0]
        univariate = self.univariate_ranks(frame).iloc[0]
        score = float(max(group_ranks.max(), univariate.max()))
        is_anomaly = bool(score >= self.threshold)

        trigger_type = "isolation_forest" if group_ranks.max() >= univariate.max() else "univariate"
        trigger = group_ranks.idxmax() if trigger_type == "isolation_forest" else univariate.idxmax()

        percentile = float(
            np.searchsorted(self.train_combined_sample, score, side="right")
            / max(len(self.train_combined_sample), 1)
            * 100.0
        )

        result: dict[str, Any] = {
            "score": round(score, 6),
            "threshold": round(self.threshold, 6),
            "is_anomaly": is_anomaly,
            "percentile": round(percentile, 3),
            "trigger": {"type": trigger_type, "signal": trigger},
            "components": {
                "isolation_forest": {
                    name: round(float(value), 4) for name, value in group_ranks.items()
                },
                "univariate": {
                    name: round(float(value), 4)
                    for name, value in univariate.nlargest(5).items()
                },
            },
            "model_trained_at": self.metadata.get("trained_at"),
        }
        if explain:
            result["top_features"] = self.explain(features)
        return result

    def score_batch(self, feature_vectors: list[list[float]], explain: bool = False) -> list[dict[str, Any]]:
        """Score multiple feature vectors at once for efficiency.

        Args:
            feature_vectors: List of feature vectors (each a list of floats in feature_names order)
            explain: Whether to include top_features explanation (default False for batch)

        Returns:
            List of result dicts (same format as score_features but without top_features by default)
        """
        if not feature_vectors:
            return []

        import numpy as np
        frame = self._ensure_frame(np.array(feature_vectors))
        group_ranks_df = self.group_ranks(frame)
        univariate_df = self.univariate_ranks(frame)

        # Compute combined scores (max of group and univariate)
        group_max = group_ranks_df.max(axis=1).to_numpy()
        univariate_max = univariate_df.max(axis=1).to_numpy()
        scores = np.maximum(group_max, univariate_max)
        is_anomalies = scores >= self.threshold

        # Compute percentiles
        percentiles = (
            np.searchsorted(self.train_combined_sample, scores, side="right")
            / max(len(self.train_combined_sample), 1)
            * 100.0
        )

        # Compute triggers
        trigger_types = np.where(group_max >= univariate_max, "isolation_forest", "univariate")
        trigger_signals = np.where(
            group_max >= univariate_max,
            group_ranks_df.idxmax(axis=1).to_numpy(),
            univariate_df.idxmax(axis=1).to_numpy(),
        )

        results = []
        for i in range(len(feature_vectors)):
            score = float(scores[i])
            is_anomaly = bool(is_anomalies[i])
            percentile = float(percentiles[i])
            trigger_type = str(trigger_types[i])
            trigger_signal = str(trigger_signals[i])

            # Components (simplified for batch)
            group_ranks = {name: round(float(group_ranks_df.iloc[i][name]), 4) for name in group_ranks_df.columns}
            univariate_ranks = {name: round(float(univariate_df.iloc[i][name]), 4) for name in univariate_df.columns}
            univariate_top5 = dict(sorted(univariate_ranks.items(), key=lambda x: x[1], reverse=True)[:5])

            result: dict[str, Any] = {
                "score": round(score, 6),
                "threshold": round(self.threshold, 6),
                "is_anomaly": is_anomaly,
                "percentile": round(percentile, 3),
                "trigger": {"type": trigger_type, "signal": trigger_signal},
                "components": {
                    "isolation_forest": group_ranks,
                    "univariate": univariate_top5,
                },
                "model_trained_at": self.metadata.get("trained_at"),
            }
            if explain:
                # Build features dict for explain
                features = {name: float(frame.iloc[i][name]) for name in self.feature_names}
                result["top_features"] = self.explain(features)
            results.append(result)

        return results

    def explain(self, features: dict[str, float], top_k: int = 5) -> list[dict[str, Any]]:
        """Rank features by absolute z-score vs the learned normal baseline."""
        drivers: list[dict[str, Any]] = []
        for name, value in features.items():
            stats = self.feature_stats.get(name)
            if not stats:
                continue
            z = (float(value) - stats["mean"]) / stats["std"]
            drivers.append(
                {
                    "feature": name,
                    "value": round(float(value), 4),
                    "baseline_mean": round(stats["mean"], 4),
                    "z_score": round(float(z), 3),
                }
            )
        drivers.sort(key=lambda item: abs(item["z_score"]), reverse=True)
        return drivers[:top_k]

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def to_artifact(self) -> dict[str, Any]:
        return {
            "artifact_version": ARTIFACT_VERSION,
            "type": "zero-day-api-anomaly-ensemble",
            "feature_names": list(self.feature_names),
            "feature_groups": {name: list(cols) for name, cols in self.feature_groups.items()},
            "group_models": dict(self.group_models),
            "group_score_samples": {name: values for name, values in self.group_score_samples.items()},
            "feature_cdf": dict(self.feature_cdf),
            "feature_stats": self.feature_stats,
            "threshold": self.threshold,
            "threshold_percentile": self.threshold_percentile,
            "train_combined_sample": self.train_combined_sample,
            "metadata": self.metadata,
        }

    @classmethod
    def from_artifact(cls, artifact: dict[str, Any]) -> AnomalyEnsemble:
        if artifact.get("type") != "zero-day-api-anomaly-ensemble":
            raise ValueError("Unsupported model artifact; retrain with src.train")
        return cls(
            feature_names=artifact["feature_names"],
            feature_groups=artifact["feature_groups"],
            group_models=artifact["group_models"],
            group_score_samples=artifact["group_score_samples"],
            feature_cdf=artifact["feature_cdf"],
            threshold=artifact["threshold"],
            threshold_percentile=artifact.get("threshold_percentile", DEFAULT_THRESHOLD_PERCENTILE),
            feature_stats=artifact.get("feature_stats", {}),
            train_combined_sample=artifact.get("train_combined_sample", []),
            metadata=artifact.get("metadata", {}),
        )

    def summary(self) -> dict[str, Any]:
        return {
            "artifact_version": ARTIFACT_VERSION,
            "threshold": round(self.threshold, 6),
            "threshold_percentile": self.threshold_percentile,
            "groups": {name: len(cols) for name, cols in self.feature_groups.items()},
            "n_features": len(self.feature_names),
            "metadata": self.metadata,
        }
