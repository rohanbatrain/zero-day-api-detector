"""Inference: score a single request or a batch of records.

Usage:
    python -m src.predict --file data/sample_request.json
    python -m src.predict --records data/anomalous_requests.json --limit 5
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .config import MODEL_PATH
from .feature_engineering import extract_features
from .model import AnomalyEnsemble
from .parser import from_payload
from .train import load_model


class AnomalyDetector:
    """Thin wrapper around the trained ensemble for request-level scoring."""

    def __init__(self, ensemble: AnomalyEnsemble):
        self.ensemble = ensemble
        self.threshold = ensemble.threshold
        self.feature_stats = ensemble.feature_stats
        self.metadata = ensemble.metadata
        self.feature_names = ensemble.feature_names

    @classmethod
    def load(cls, path: Path = MODEL_PATH) -> AnomalyDetector:
        return cls(load_model(path))

    def score_features(self, features: dict[str, float], explain: bool = True) -> dict[str, Any]:
        return self.ensemble.score_features(features, explain=explain)

    def explain(self, features: dict[str, float], top_k: int = 5) -> list[dict[str, Any]]:
        return self.ensemble.explain(features, top_k=top_k)

    def score_request(self, record: dict[str, Any]) -> dict[str, Any]:
        request = from_payload(record.get("request", record))
        features = extract_features(request, record.get("context"))
        result = self.score_features(features)
        result["features"] = features
        return result

    def score_records(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [self.score_request(record) for record in records]


def _load_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main() -> None:
    parser = argparse.ArgumentParser(description="Score requests with the trained detector.")
    parser.add_argument("--model", type=Path, default=MODEL_PATH)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", type=Path, help="single request record JSON")
    group.add_argument("--records", type=Path, help="JSON list of request records")
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()

    detector = AnomalyDetector.load(args.model)

    if args.file:
        result = detector.score_request(_load_json(args.file))
        result.pop("features", None)
        print(json.dumps(result, indent=2, default=str))
        return

    records = _load_json(args.records)
    for record in records[: args.limit]:
        result = detector.score_request(record)
        top = result["top_features"][0]["feature"] if result["top_features"] else "-"
        print(
            f"{record.get('attack_type') or 'normal':<22} "
            f"score={result['score']:<8.4f} pct={result['percentile']:<7} "
            f"anomaly={str(result['is_anomaly']):<5} trigger={result['trigger']['type']}:{result['trigger']['signal']:<12} top={top}"
        )


if __name__ == "__main__":
    main()
