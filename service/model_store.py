"""Model artifact loading and hot-reload.

The retraining pipeline (Phase 4) atomically replaces the artifact file; the
service polls the file mtime and swaps the in-memory detector without a
restart.

If ``MODEL_SHA256`` is configured, every load and hot-reload verifies the
artifact digest before deserialising it. Model artifacts are trusted code:
only deploy files produced by the project's own training pipeline or another
reviewed source.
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


class DetectorStore:
    def __init__(
        self,
        model_path: Path,
        reload_interval_seconds: float = 30.0,
        *,
        expected_sha256: str | None = None,
    ) -> None:
        self.model_path = Path(model_path)
        self.reload_interval_seconds = reload_interval_seconds
        self.expected_sha256 = expected_sha256.lower() if expected_sha256 else None
        self._detector: AnomalyDetector | None = None
        self._mtime: float = 0.0
        self._last_check: float = 0.0
        self._verified: bool = False
        self._lock = threading.Lock()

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
        if not self.expected_sha256:
            self._verified = False
            return
        actual = sha256_file(self.model_path)
        if not hmac.compare_digest(actual, self.expected_sha256):
            raise RuntimeError(
                "Model artifact checksum mismatch: "
                f"expected {self.expected_sha256}, got {actual}"
            )
        self._verified = True

    def load(self) -> DetectorStore:
        self._verify_artifact()
        detector = AnomalyDetector.load(self.model_path)
        with self._lock:
            self._detector = detector
            self._mtime = self.model_path.stat().st_mtime if self.model_path.exists() else 0.0
            self._last_check = time.time()
        logger.info(
            "Loaded model %s (trained %s, checksum_verified=%s)",
            self.model_path,
            detector.metadata.get("trained_at"),
            self._verified,
        )
        return self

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
            self._verify_artifact()
            detector = AnomalyDetector.load(self.model_path)
        except Exception as exc:  # noqa: BLE001 - keep serving the old model
            logger.error("Model reload failed, keeping previous artifact: %s", exc)
            return False
        with self._lock:
            self._detector = detector
            self._mtime = mtime
        logger.info("Hot-reloaded model artifact (mtime %s, checksum_verified=%s)", mtime, self._verified)
        return True

    def score(self, features: dict[str, float]) -> dict[str, Any]:
        result = self.detector.score_features(features)
        result["model_trained_at"] = self.detector.metadata.get("trained_at")
        return result

    def info(self) -> dict[str, Any]:
        if self._detector is None:
            return {"model_loaded": False, "model_path": str(self.model_path)}
        return {
            "model_loaded": True,
            "model_path": str(self.model_path),
            "model_trained_at": self._detector.metadata.get("trained_at"),
            "model_sha256_verified": self._verified,
            "threshold": self._detector.threshold,
            "n_features": len(self._detector.feature_names),
        }
