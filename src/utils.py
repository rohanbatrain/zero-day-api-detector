"""Small statistical / time helpers shared across modules.

The two-sample Kolmogorov-Smirnov test and the Population Stability Index
are implemented directly on top of NumPy so the project does not need a
SciPy dependency for drift detection.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone

import numpy as np


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat()


def parse_timestamp(value: object) -> float:
    """Best-effort conversion of a timestamp-ish value to epoch seconds."""
    if value is None:
        return utc_now().timestamp()
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return utc_now().timestamp()
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return utc_now().timestamp()


def ks_2samp(a: np.ndarray, b: np.ndarray) -> tuple[float, float]:
    """Two-sample KS test (asymptotic p-value).

    Returns (statistic, p_value). A small p-value means the two samples are
    unlikely to share the same distribution — i.e. the score distribution has
    drifted (report S8.4, research: KS stability test).
    """
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    a = a[np.isfinite(a)]
    b = b[np.isfinite(b)]
    n1, n2 = len(a), len(b)
    if n1 == 0 or n2 == 0:
        return 0.0, 1.0

    data = np.concatenate([a, b])
    cdf_a = np.searchsorted(np.sort(a), data, side="right") / n1
    cdf_b = np.searchsorted(np.sort(b), data, side="right") / n2
    statistic = float(np.max(np.abs(cdf_a - cdf_b)))

    en = math.sqrt(n1 * n2 / (n1 + n2))
    if statistic <= 0:
        return 0.0, 1.0
    # Kolmogorov distribution asymptotic survival function.
    lam = (en + 0.12 + 0.11 / en) * statistic
    p_value = 2.0 * sum((-1) ** (k - 1) * math.exp(-2.0 * k * k * lam * lam) for k in range(1, 101))
    return statistic, float(min(max(p_value, 0.0), 1.0))


def population_stability_index(
    expected: np.ndarray, actual: np.ndarray, buckets: int = 10, eps: float = 1e-6
) -> float:
    """PSI between two univariate distributions.

    PSI < 0.1  -> no significant shift
    PSI < 0.25 -> moderate shift
    PSI >= 0.25 -> major shift, retrain (research: drift-triggered retraining)
    """
    expected = np.asarray(expected, dtype=float)
    actual = np.asarray(actual, dtype=float)
    expected = expected[np.isfinite(expected)]
    actual = actual[np.isfinite(actual)]
    if len(expected) < buckets or len(actual) == 0:
        return 0.0

    quantiles = np.quantile(expected, np.linspace(0, 1, buckets + 1))
    quantiles = np.unique(quantiles)
    if len(quantiles) < 3:
        return 0.0
    quantiles[0], quantiles[-1] = -np.inf, np.inf

    expected_counts, _ = np.histogram(expected, bins=quantiles)
    actual_counts, _ = np.histogram(actual, bins=quantiles)

    expected_pct = expected_counts / max(len(expected), 1)
    actual_pct = actual_counts / max(len(actual), 1)
    expected_pct = np.clip(expected_pct, eps, None)
    actual_pct = np.clip(actual_pct, eps, None)

    return float(np.sum((actual_pct - expected_pct) * np.log(actual_pct / expected_pct)))


def percentile_of(value: float, sorted_reference: np.ndarray) -> float:
    """Percentile (0-100) of `value` within a sorted reference sample."""
    if sorted_reference is None or len(sorted_reference) == 0:
        return 0.0
    idx = int(np.searchsorted(sorted_reference, value, side="right"))
    return round(100.0 * idx / len(sorted_reference), 3)


def clamp(value: float, low: float, high: float) -> float:
    return float(min(max(value, low), high))
