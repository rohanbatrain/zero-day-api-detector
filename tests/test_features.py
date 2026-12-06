"""Feature extraction: schema stability and sensitivity to structure."""

from __future__ import annotations

from src.feature_engineering import FEATURE_NAMES, extract_features
from src.parser import from_payload


def _features(payload: dict, context: dict | None = None) -> dict[str, float]:
    return extract_features(from_payload(payload), context)


def test_feature_schema_is_fixed_and_large_enough():
    features = _features({"method": "GET", "path": "/"})
    assert tuple(features.keys()) == FEATURE_NAMES
    assert len(FEATURE_NAMES) >= 20


def test_features_are_deterministic():
    payload = {"method": "POST", "path": "/api/v1/orders", "body": {"a": [1, 2, 3]}}
    assert _features(payload) == _features(payload)


def test_deep_and_large_json_scores_higher_on_structural_features():
    shallow = _features({"method": "POST", "path": "/x", "body": {"a": 1}})
    nested: dict = {"value": 1}
    for _ in range(30):
        nested = {"child": nested}
    deep = _features({"method": "POST", "path": "/x", "body": {"order": nested}})
    assert deep["json_depth"] > shallow["json_depth"]
    assert deep["json_num_nodes"] > shallow["json_num_nodes"]


def test_url_and_method_features():
    features = _features({"method": "TRACE", "path": "/api/v1/files/../../etc/passwd?x=1"})
    assert features["method_other"] == 1.0
    assert features["method_get"] == 0.0
    assert features["query_param_count"] == 1.0
    assert features["path_depth"] >= 4


def test_context_features_are_merged_and_defaulted():
    context = {"req_per_min": 120.0, "error_rate": 0.75, "unique_paths_1m": 9}
    features = _features({"method": "GET", "path": "/x"}, context)
    assert features["req_per_min"] == 120.0
    assert features["error_rate"] == 0.75
    assert features["unique_paths_1m"] == 9.0
    assert features["inter_arrival_std_ms"] == 0.0
