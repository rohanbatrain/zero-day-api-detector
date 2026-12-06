"""Feature extraction.

Every request — synthetic, mirrored live, or submitted directly to /score —
is mapped to the same fixed-length numerical vector. Features deliberately
describe *structure* and *behaviour*, never semantic meaning: no JSON key is
ever looked up for its business meaning (API-agnostic design, report S7.2).

Groups (report table 7.1):

* Structural  — payload size, JSON depth/shape, parameter count
* Protocol    — HTTP method, header size/entropy, content type
* Behavioural — sliding-window metrics (request rate, error rate, timing)

The behavioural values are supplied by the caller (`context`):
  - offline: synthesized by src/dataset_generator.py
  - online : computed by service/state.py from Redis sliding windows
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

from .parser import ParsedRequest
from .pii import sanitize_headers

METHOD_CATEGORIES = ("GET", "POST", "PUT", "PATCH", "DELETE", "OTHER")

BEHAVIOURAL_FEATURES = (
    "req_per_min",
    "unique_paths_1m",
    "error_rate",
    "inter_arrival_mean_ms",
    "inter_arrival_std_ms",
    "bytes_per_min",
)

FEATURE_NAMES: tuple[str, ...] = (
    # --- structural: body ---
    "body_bytes",
    "body_is_json",
    "json_depth",
    "json_num_nodes",
    "json_num_keys",
    "json_max_array_len",
    "json_max_string_len",
    "json_string_ratio",
    "json_number_ratio",
    "json_bool_ratio",
    "json_null_ratio",
    "json_array_ratio",
    # --- structural: URL / query ---
    "path_length",
    "path_depth",
    "longest_segment_len",
    "query_param_count",
    "query_length",
    "has_numeric_segment",
    # --- protocol: method (one-hot) ---
    "method_get",
    "method_post",
    "method_put",
    "method_patch",
    "method_delete",
    "method_other",
    # --- protocol: headers ---
    "num_headers",
    "header_bytes",
    "header_entropy",
    "max_header_value_len",
    "avg_header_value_len",
    "has_content_type_json",
    "has_auth_header",
    "ua_length",
    # --- behavioural (sliding window) ---
    *BEHAVIOURAL_FEATURES,
)

# Feature groups used by the Isolation Forest ensemble. One model per group
# avoids the dimensionality dilution that cripples a single forest when the
# feature vector mixes structural, URL, protocol and behavioural signals.
# Method flags are deliberately excluded from the IF groups (binary features
# cannot be isolated by random splits) and are covered by the univariate tail
# guard instead.
FEATURE_GROUPS: dict[str, tuple[str, ...]] = {
    "body": (
        "body_bytes",
        "json_depth",
        "json_num_nodes",
        "json_num_keys",
        "json_max_array_len",
        "json_max_string_len",
    ),
    "url": (
        "path_length",
        "path_depth",
        "longest_segment_len",
        "query_param_count",
        "query_length",
    ),
    "protocol": (
        "num_headers",
        "header_bytes",
        "header_entropy",
        "max_header_value_len",
    ),
    "behaviour": BEHAVIOURAL_FEATURES,
}

DEFAULT_CONTEXT: dict[str, float] = {
    "req_per_min": 0.0,
    "unique_paths_1m": 0.0,
    "error_rate": 0.0,
    "inter_arrival_mean_ms": 0.0,
    "inter_arrival_std_ms": 0.0,
    "bytes_per_min": 0.0,
}


def shannon_entropy(data: bytes) -> float:
    """Per-character Shannon entropy (bits/char, 0..8) of a byte string."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return float(-sum((count / length) * math.log2(count / length) for count in counts.values()))


def json_shape_stats(value: Any) -> dict[str, float]:
    """Structural statistics of a decoded JSON document."""
    stats = {
        "depth": 0,
        "nodes": 0,
        "keys": 0,
        "max_array_len": 0,
        "max_string_len": 0,
        "strings": 0,
        "numbers": 0,
        "bools": 0,
        "nulls": 0,
        "arrays": 0,
        "objects": 0,
    }

    def visit(node: Any) -> int:
        stats["nodes"] += 1
        if isinstance(node, dict):
            stats["objects"] += 1
            stats["keys"] += len(node)
            child_depth = 0
            for child in node.values():
                child_depth = max(child_depth, visit(child))
            depth = 1 + child_depth
        elif isinstance(node, list):
            stats["arrays"] += 1
            stats["max_array_len"] = max(stats["max_array_len"], len(node))
            child_depth = 0
            for child in node:
                child_depth = max(child_depth, visit(child))
            depth = 1 + child_depth
        elif isinstance(node, str):
            stats["strings"] += 1
            stats["max_string_len"] = max(stats["max_string_len"], len(node))
            depth = 0
        elif isinstance(node, bool):
            stats["bools"] += 1
            depth = 0
        elif node is None:
            stats["nulls"] += 1
            depth = 0
        else:
            stats["numbers"] += 1
            depth = 0
        stats["depth"] = max(stats["depth"], depth)
        return depth

    if value is not None:
        visit(value)
        # A scalar document has depth 0 but is still present.
        if not isinstance(value, (dict, list)) and stats["nodes"] > 0:
            stats["depth"] = max(stats["depth"], 0)
    return {key: float(val) for key, val in stats.items()}


def _merge_context(context: dict[str, Any] | None) -> dict[str, float]:
    merged = dict(DEFAULT_CONTEXT)
    if context:
        for key in DEFAULT_CONTEXT:
            if key in context and context[key] is not None:
                try:
                    merged[key] = float(context[key])
                except (TypeError, ValueError):
                    merged[key] = 0.0
    return merged


def extract_features(req: ParsedRequest, context: dict[str, Any] | None = None) -> dict[str, float]:
    """Convert a ParsedRequest + behavioural context into a feature dict."""
    features: dict[str, float] = {}

    body_json = req.body_json
    if body_json is None and req.body:
        from .parser import parse_json_body

        body_json = parse_json_body(req.body, req.content_type)

    shape = json_shape_stats(body_json) if body_json is not None else json_shape_stats(None)
    nodes = max(shape["nodes"], 1.0)

    features["body_bytes"] = float(len(req.body))
    features["body_is_json"] = 1.0 if body_json is not None else 0.0
    features["json_depth"] = shape["depth"]
    features["json_num_nodes"] = shape["nodes"]
    features["json_num_keys"] = shape["keys"]
    features["json_max_array_len"] = shape["max_array_len"]
    features["json_max_string_len"] = shape["max_string_len"]
    features["json_string_ratio"] = shape["strings"] / nodes
    features["json_number_ratio"] = shape["numbers"] / nodes
    features["json_bool_ratio"] = shape["bools"] / nodes
    features["json_null_ratio"] = shape["nulls"] / nodes
    features["json_array_ratio"] = shape["arrays"] / nodes

    path = req.path or "/"
    segments = [segment for segment in path.split("/") if segment]
    features["path_length"] = float(len(path))
    features["path_depth"] = float(len(segments))
    features["longest_segment_len"] = float(max((len(s) for s in segments), default=0))
    features["query_param_count"] = float(len(req.query))
    features["query_length"] = float(sum(len(k) + len(v) for k, v in req.query.items()))
    features["has_numeric_segment"] = 1.0 if any(s.isdigit() for s in segments) else 0.0

    method = (req.method or "GET").upper()
    for category in METHOD_CATEGORIES:
        if category == "OTHER":
            features["method_other"] = 0.0 if method in METHOD_CATEGORIES[:5] else 1.0
        else:
            features[f"method_{category.lower()}"] = 1.0 if method == category else 0.0

    sanitized = sanitize_headers(req.headers)
    header_blob = "\n".join(f"{name}:{value}" for name, value in sanitized.items()).encode(
        "utf-8", errors="replace"
    )
    value_lengths = [len(value) for value in sanitized.values()]
    lower_headers = {name.lower(): value for name, value in req.headers.items()}

    features["num_headers"] = float(len(sanitized))
    features["header_bytes"] = float(sum(len(name) + len(value) + 4 for name, value in sanitized.items()))
    features["header_entropy"] = shannon_entropy(header_blob)
    features["max_header_value_len"] = float(max(value_lengths, default=0))
    features["avg_header_value_len"] = float(sum(value_lengths) / len(value_lengths)) if value_lengths else 0.0
    features["has_content_type_json"] = (
        1.0 if "json" in lower_headers.get("content-type", "").lower() else 0.0
    )
    features["has_auth_header"] = (
        1.0
        if any(name in lower_headers for name in ("authorization", "x-api-key", "x-auth-token"))
        else 0.0
    )
    features["ua_length"] = float(len(lower_headers.get("user-agent", "")))

    features.update(_merge_context(context))
    return {name: features.get(name, 0.0) for name in FEATURE_NAMES}


def to_vector(features: dict[str, float], feature_names: tuple[str, ...] | list[str] = FEATURE_NAMES) -> list[float]:
    return [float(features.get(name, 0.0)) for name in feature_names]
