"""Central configuration.

All paths are derived from the repository root so every module agrees on
where data, models and reports live regardless of the current working
directory. Runtime-tunable values are read from environment variables with
safe defaults (see .env.example).

``APP_ENV=production`` enables fail-closed validation: the service refuses to
start with demo endpoints enabled, a default IP salt, wildcard hosts or
missing API keys.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"

NORMAL_REQUESTS_PATH = DATA_DIR / "normal_requests.json"
ANOMALOUS_REQUESTS_PATH = DATA_DIR / "anomalous_requests.json"
FEATURES_CSV_PATH = DATA_DIR / "features.csv"
TELEMETRY_PATH = DATA_DIR / "telemetry.jsonl"
FEEDBACK_PATH = DATA_DIR / "feedback.jsonl"
MODEL_PATH = MODELS_DIR / "isolation_forest.pkl"
MODEL_ARCHIVE_DIR = MODELS_DIR / "archive"
EVALUATION_REPORT_PATH = REPORTS_DIR / "evaluation_report.json"
RETRAINING_LOG_PATH = REPORTS_DIR / "retraining_log.jsonl"

# Anomaly scores are defined as `-model.score_samples(X)` so that
# HIGHER score == MORE anomalous. The alert threshold is a percentile of the
# training-score distribution, not a fixed cut-off (report S8.3).
DEFAULT_THRESHOLD_PERCENTILE = 99.0
DEFAULT_CONTAMINATION = "auto"
DEFAULT_N_ESTIMATORS = 200
DEFAULT_MAX_SAMPLES = 256
DEFAULT_RANDOM_STATE = 42

DEFAULT_IP_HASH_SALT = "change-me"
UNSAFE_IP_HASH_SALTS = {DEFAULT_IP_HASH_SALT, "local-dev-salt-change-me"}
MIN_API_KEY_LENGTH = 24
VALID_ENVIRONMENTS = {"development", "dev", "test", "staging", "production", "prod"}


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_path(name: str, default: Path) -> Path:
    raw = os.getenv(name)
    return Path(raw) if raw else default


def _env_optional(name: str) -> str | None:
    raw = os.getenv(name)
    value = raw.strip() if raw else ""
    return value or None


def _env_list(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None:
        return default
    values = tuple(item.strip() for item in raw.split(",") if item.strip())
    return values or default


def ensure_dirs() -> None:
    """Create the directories the pipeline writes to (idempotent)."""
    for directory in (DATA_DIR, MODELS_DIR, REPORTS_DIR, MODEL_ARCHIVE_DIR):
        directory.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True)
class Settings:
    """Runtime settings for the scoring service and retraining jobs."""

    model_path: Path = field(default_factory=lambda: _env_path("MODEL_PATH", MODEL_PATH))
    redis_url: str = field(default_factory=lambda: os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    window_seconds: int = field(default_factory=lambda: _env_int("WINDOW_SECONDS", 60))

    slack_webhook_url: str | None = field(
        default_factory=lambda: _env_optional("SLACK_WEBHOOK_URL")
    )
    siem_webhook_url: str | None = field(
        default_factory=lambda: _env_optional("SIEM_WEBHOOK_URL")
    )
    alert_percentile: float = field(
        default_factory=lambda: _env_float("ALERT_PERCENTILE", DEFAULT_THRESHOLD_PERCENTILE)
    )
    alert_cooldown_seconds: int = field(
        default_factory=lambda: _env_int("ALERT_COOLDOWN_SECONDS", 300)
    )

    bootstrap_mode: bool = field(default_factory=lambda: _env_bool("BOOTSTRAP_MODE", False))
    enable_demo: bool = field(default_factory=lambda: _env_bool("ENABLE_DEMO", True))
    enable_dashboard: bool = field(default_factory=lambda: _env_bool("ENABLE_DASHBOARD", False))
    telemetry_enabled: bool = field(default_factory=lambda: _env_bool("TELEMETRY_ENABLED", True))
    telemetry_path: Path = field(default_factory=lambda: _env_path("TELEMETRY_PATH", TELEMETRY_PATH))
    feedback_path: Path = field(default_factory=lambda: _env_path("FEEDBACK_PATH", FEEDBACK_PATH))

    ip_hash_salt: str = field(default_factory=lambda: os.getenv("IP_HASH_SALT", DEFAULT_IP_HASH_SALT))
    trusted_proxy_hops: int = field(default_factory=lambda: _env_int("TRUSTED_PROXY_HOPS", 0))

    # Production hardening. All optional in development; validated for production.
    environment: str = field(
        default_factory=lambda: os.getenv("APP_ENV", "development").strip().lower()
    )
    admin_api_key: str | None = field(default_factory=lambda: _env_optional("ADMIN_API_KEY"))
    ingest_api_key: str | None = field(default_factory=lambda: _env_optional("INGEST_API_KEY"))
    allowed_hosts: tuple[str, ...] = field(
        default_factory=lambda: _env_list("ALLOWED_HOSTS", ("*",))
    )
    max_request_bytes: int = field(
        default_factory=lambda: _env_int("MAX_REQUEST_BYTES", 10 * 1024 * 1024)
    )
    model_sha256: str | None = field(default_factory=lambda: _env_optional("MODEL_SHA256"))

    @property
    def alert_threshold_percentile(self) -> float:
        """Percentile as a fraction in [0, 1]."""
        return min(max(self.alert_percentile / 100.0, 0.0), 1.0)

    @property
    def is_production(self) -> bool:
        return self.environment in {"production", "prod"}

    @property
    def model_sha256_expected(self) -> str | None:
        return self.model_sha256.lower() if self.model_sha256 else None

    def validate(self) -> None:
        """Fail closed on unsafe production configuration.

        Development and test environments keep permissive defaults so the
        demo, tests and local quickstart work without ceremony.
        """
        if self.environment not in VALID_ENVIRONMENTS:
            raise RuntimeError(
                f"Unknown APP_ENV={self.environment!r}; expected one of "
                f"{sorted(VALID_ENVIRONMENTS)}"
            )

        if self.max_request_bytes < 1:
            raise RuntimeError("MAX_REQUEST_BYTES must be a positive integer")

        if not self.is_production:
            if self.ip_hash_salt in UNSAFE_IP_HASH_SALTS:
                logger.warning(
                    "IP_HASH_SALT is using a development default; set a random value "
                    "before exposing alerts or the dashboard."
                )
            return

        problems: list[str] = []
        if not self.ingest_api_key or len(self.ingest_api_key) < MIN_API_KEY_LENGTH:
            problems.append(
                f"INGEST_API_KEY must be set to at least {MIN_API_KEY_LENGTH} characters"
            )
        if not self.admin_api_key or len(self.admin_api_key) < MIN_API_KEY_LENGTH:
            problems.append(
                f"ADMIN_API_KEY must be set to at least {MIN_API_KEY_LENGTH} characters"
            )
        if self.ingest_api_key and self.ingest_api_key == self.admin_api_key:
            problems.append("INGEST_API_KEY and ADMIN_API_KEY must be different")
        if len(self.ip_hash_salt) < 16 or self.ip_hash_salt in UNSAFE_IP_HASH_SALTS:
            problems.append("IP_HASH_SALT must be a unique value of at least 16 characters")
        if "*" in self.allowed_hosts:
            problems.append("ALLOWED_HOSTS must list explicit hostnames in production")
        if self.enable_demo:
            problems.append("ENABLE_DEMO must be false in production")
        if self.enable_dashboard:
            logger.warning(
                "ENABLE_DASHBOARD is true in production; ensure ADMIN_API_KEY is set and "
                "dashboard endpoints are protected (they now require admin key)."
            )

        if problems:
            raise RuntimeError("Invalid production configuration: " + "; ".join(problems))

        logger.info(
            "Production configuration validated (hosts=%s, dashboard=%s, bootstrap=%s)",
            ",".join(self.allowed_hosts),
            self.enable_dashboard,
            self.bootstrap_mode,
        )


def get_settings() -> Settings:
    return Settings()
