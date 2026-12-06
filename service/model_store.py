"""Model artifact loading and hot-reload.

The retraining pipeline (Phase 4) atomically replaces the artifact file; the
service polls the file mtime and swaps the in-memory detector without a
restart.

If ``MODEL_SHA256`` is configured, every load and hot-reload verifies the
artifact digest before deserialising it. Model artifacts are trusted code:
only deploy files produced by the project's own training pipeline or another
reviewed source.

Alternatively, a manifest file (``<model_path>.sha256``) can list multiple
allowed checksums (one per line). This allows retrained models to be
hot-reloaded without updating the environment variable each time.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import threading
import time
from pathlib import Path
from typing import Any

from src.predict import AnomalyDetector

logger = logging.getLogger(__name__)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_allowed_checksums(model_path: Path) -> set[str]:
    """Load allowed checksums from manifest file (<model>.sha256)."""
    manifest_path = model_path.with_suffix(model_path.suffix + ".sha256")
    if not manifest_path.exists():
        return set()
    checksums = set()
    with open(manifest_path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#"):
                checksums.add(line.lower())
    return checksums


class DetectorStore:
    def __init__(
        self,
        model_path: Path,
        reload_interval_seconds: float = 30.0,
        *,
        expected_sha256: str | None = None,
        alert_percentile: float | None = None,
    ) -> None:
        self.model_path = Path(model_path)
        self.reload_interval_seconds = reload_interval_seconds
        self.expected_sha256 = expected_sha256.lower() if expected_sha256 else None
        self.alert_percentile = alert_percentile
        self._detector: AnomalyDetector | None = None
        self._mtime: float = 0.0
        self._last_check: float = 0.0
        self._verified: bool = False
        self._lock = threading.Lock()
        self._allowed_checksums: set[str] = set()

    @property
    def ready(self) -> bool:
        return self._detector is not None

    @property
    def detector(self) -> AnomalyDetector:
        if self._detector is None:
            raise RuntimeError("Model is not loaded")
        return self._detector

    @property
    def feature_stats(self) -> dict[str, dict[str, float]]:
        if self._detector is None:
            return {}
        return self._detector.feature_stats

    def _verify_artifact(self) -> None:
        actual = sha256_file(self.model_path)
        allowed = self._get_allowed_checksums()
        if not allowed and not self.expected_sha256:
            self._verified = False
            return
        if actual in allowed or (self.expected_sha256 and hmac.compare_digest(actual, self.expected_sha256)):
            self._verified = True
            return
        raise RuntimeError(
            "Model artifact checksum mismatch: "
            f"expected one of {sorted(allowed) or [self.expected_sha256]}, got {actual}"
        )

    def _get_allowed_checksums(self) -> set[str]:
        """Get allowed checksums from manifest, cached."""
        if not self._allowed_checksums:
            self._allowed_checksums = _load_allowed_checksums(self.model_path)
        return self._allowed_checksums

    def load(self) -> DetectorStore:
        self._verify_artifact()
        detector = AnomalyDetector.load(self.model_path)
        # Apply alert_percentile if configured (recalibrate threshold)
        if self.alert_percentile is not None:
            self._recalibrate_threshold(detector, self.alert_percentile)
        with self._lock:
            self._detector = detector
            self._mtime = self.model_path.stat().st_mtime if self.model_path.exists() else 0.0
            self._last_check = time.time()
        logger.info(
            "Loaded model %s (trained %s, checksum_verified=%s, allowed_checksums=%d, threshold_percentile=%.1f)",
            self.model_path,
            detector.metadata.get("trained_at"),
            self._verified,
            len(self._get_allowed_checksums()),
            self.alert_percentile or detector.ensemble.threshold_percentile,
        )
        return self

    def _recalibrate_threshold(self, detector: AnomalyDetector, percentile: float) -> None:
        """Recalibrate the detector's threshold to the given percentile of training scores."""
        import numpy as np
        # AnomalyDetector wraps AnomalyEnsemble; access the ensemble's train_combined_sample
        ensemble = detector.ensemble
        if len(ensemble.train_combined_sample) > 0:
            new_threshold = float(np.quantile(ensemble.train_combined_sample, percentile / 100.0))
            logger.info("Recalibrated threshold from %.6f to %.6f (percentile=%.1f)", detector.threshold, new_threshold, percentile)
            detector.threshold = new_threshold
            detector.threshold_percentile = percentile
            ensemble.threshold = new_threshold
            ensemble.threshold_percentile = percentile
            detector.metadata["threshold_recalibrated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            detector.metadata["threshold_recalibrated_percentile"] = percentile

    def maybe_reload(self) -> bool:
        """Reload if the artifact file changed on disk."""
        now = time.time()
        if now - self._last_check < self.reload_interval_seconds:
            return False
        self._last_check = now
        try:
            mtime = self.model_path.stat().st_mtime
        except OSError:
            return False
        if mtime <= self._mtime:
            return False
        try:
            # Refresh allowed checksums from manifest in case it was updated
            self._allowed_checksums = _load_allowed_checksums(self.model_path)
            self._verify_artifact()
            detector = AnomalyDetector.load(self.model_path)
            # Apply alert_percentile if configured
            if self.alert_percentile is not None:
                self._recalibrate_threshold(detector, self.alert_percentile)
        except Exception as exc:  # noqa: BLE001 - keep serving the old model
            logger.error("Model reload failed, keeping previous artifact: %s", exc)
            return False
        with self._lock:
            self._detector = detector
            self._mtime = mtime
        logger.info("Hot-reloaded model artifact (mtime %s, checksum_verified=%s, allowed_checksums=%d, threshold_percentile=%.1f)", mtime, self._verified, len(self._allowed_checksums), self.alert_percentile or detector.ensemble.threshold_percentile)
        return True

    def score(self, features: dict[str, float]) -> dict[str, Any]:
        result = self.detector.score_features(features)
        result["model_trained_at"] = self.detector.metadata.get("trained_at")
        return result

    def score_batch(self, feature_vectors: list[list[float]]) -> list[dict[str, Any]]:
        """Score multiple feature vectors at once for efficiency."""
        results = self.detector.score_batch(feature_vectors)
        for result in results:
            result["model_trained_at"] = self.detector.metadata.get("trained_at")
        return results

    def info(self) -> dict[str, Any]:
        if self._detector is None:
            return {"model_loaded": False, "model_path": str(self.model_path)}
        return {
            "model_loaded": True,
            "model_path": str(self.model_path),
            "model_trained_at": self._detector.metadata.get("trained_at"),
            "model_sha256_verified": self._verified,
            "allowed_checksums": len(self._get_allowed_checksums()),
            "threshold": self._detector.threshold,
            "n_features": len(self._detector.feature_names),
        }
