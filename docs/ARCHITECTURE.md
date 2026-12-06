# Architecture

## End-to-end topology (Phase 3 reference deployment)

```mermaid
flowchart LR
    C[Client] -->|original request| E[Envoy / NGINX :10000]
    E -->|unmodified| API[Protected API :9000]
    E -.->|mirror copy| M[Mirror sink :8001]
    M --> P[Scoring pipeline]
    P --> F[PII strip + feature extraction]
    F --> S[Detector ensemble]
    S --> R[(Redis sliding window)]
    S -->|anomaly| A[Slack / SIEM webhooks]
    T[Telemetry JSONL] --> RT[Retraining + drift]
    RT -.->|atomic model swap| S
```

The mirror path is **out-of-band and fail-open**: Envoy forwards the original
request to the protected API and duplicates it to the mirror sink, whose
response is discarded. A detector failure or slowdown can never propagate to
the protected API.

## Request lifecycle

```mermaid
sequenceDiagram
    participant C as Client
    participant E as Envoy
    participant A as Protected API
    participant M as Mirror sink
    participant D as Detector

    C->>E: HTTP request
    E->>A: forward (unmodified)
    E--)M: mirror (async, discarded response)
    A-->>C: response
    M->>D: reconstruct request, score in background
    D->>D: PII strip → features (38) → ensemble score
    D->>D: threshold decision (top 1% of baseline)
    D-->>D: alert (Slack/SIEM) if anomalous and not in cooldown
```

## Detector internals

```
request ─► parser ─► PII strip ─► feature extractor ─► ┬─► IF ensemble (body)     ─┐
                     (length-      (structural,       ├─► IF ensemble (url)       │  max of
                      preserving)   protocol,         ├─► IF ensemble (protocol)  │  calibrated
                                    behavioural)      ├─► IF ensemble (behaviour) │  ranks
                                                      └─► univariate tail guard  ─┘
                                                                  │
                                                        score ≥ threshold (top 1%) ?
```

* **Feature-bagged Isolation Forest ensemble** — four forests, each on a
  focused feature group, trained on normal traffic only. Calibrated to
  percentiles of their training distributions.
* **Univariate tail guard** — empirical CDF per feature; catches
  single-dimension extremes and unseen categories that forests dilute or
  cannot isolate.
* **Threshold** — the configured percentile (default top 1%) of the combined
  training-score distribution, stored in the artifact.

## Feature schema (38 features)

| Group | Features |
| --- | --- |
| Body / structure (12) | `body_bytes`, `body_is_json`, `json_depth`, `json_num_nodes`, `json_num_keys`, `json_max_array_len`, `json_max_string_len`, `json_string_ratio`, `json_number_ratio`, `json_bool_ratio`, `json_null_ratio`, `json_array_ratio` |
| URL / query (6) | `path_length`, `path_depth`, `longest_segment_len`, `query_param_count`, `query_length`, `has_numeric_segment` |
| Protocol (14) | `method_get/post/put/patch/delete/other`, `num_headers`, `header_bytes`, `header_entropy`, `max_header_value_len`, `avg_header_value_len`, `has_content_type_json`, `has_auth_header`, `ua_length` |
| Behavioural (6) | `req_per_min`, `unique_paths_1m`, `error_rate`, `inter_arrival_mean_ms`, `inter_arrival_std_ms`, `bytes_per_min` |

No JSON key is ever interpreted semantically: the schema is API-agnostic by
construction.

## Artifact contract

`models/isolation_forest.pkl` (joblib) contains:

| Key | Contents |
| --- | --- |
| `feature_names` | ordered feature list |
| `feature_groups` | group → feature mapping |
| `group_models` | group name → fitted `IsolationForest` |
| `group_score_samples` | group name → sorted training scores (rank calibration) |
| `feature_cdf` | feature name → sorted training values (tail guard) |
| `threshold`, `threshold_percentile` | alerting calibration |
| `train_combined_sample` | sorted combined training scores (percentile reporting) |
| `feature_stats` | mean/std/quantiles per feature (explanations) |
| `metadata` | trained_at, samples, hyperparameters |

The service polls the artifact mtime and hot-reloads it, so retraining needs
no restart.

## Service API

| Endpoint | Purpose |
| --- | --- |
| `POST /score` | score one request (direct/replay/Kafka target) |
| `GET /health` | liveness, model and state-store status |
| `GET /model` | model metadata |
| `GET /stats` | counters (scored, anomalies, alerts) |
| `POST /observe` | record a response outcome (error-rate window) |
| `POST /feedback` | label a scored request (future supervised hybrid) |
| `GET /ui` | security-operations dashboard (single-page app) |
| `GET /recent` | recent scored events (in-memory ring buffer) |
| `GET /events/stream` | Server-Sent Events feed of scored requests |
| `GET /alerts` | recent alert decisions (sent / suppressed) |
| `POST /admin/mode` | runtime shadow-mode toggle (demo convenience) |
| `POST /demo/generate` | generate + score one synthetic request |
| `POST /demo/burst` | generate + score a burst from one client IP |

The mirror sink (`service/mirror.py`, port 8001) accepts every method/path and
scores asynchronously; `GET /health` reports its status.

## Data contracts

| File | Producer | Consumer |
| --- | --- | --- |
| `data/normal_requests.json` | dataset generator | training |
| `data/anomalous_requests.json` | dataset generator | evaluation only |
| `data/features.csv` | pipeline | evaluation, notebook |
| `data/telemetry.jsonl` | service | retraining |
| `data/feedback.jsonl` | service `/feedback` | future supervised layer |
| `reports/evaluation_report.json` / `.md` | evaluation | report/appendices |
| `reports/retraining_log.jsonl` | retraining | operations |

## Phases

| Phase | Artefact | Status |
| --- | --- | --- |
| 1 — Offline PoC | parser, features, dataset, train/predict/evaluate | implemented |
| 2 — Real-time service | FastAPI `/score`, Redis windows, Slack/SIEM alerts | implemented |
| 3 — Shadow mode | Envoy/NGINX mirroring, bootstrap calibration, load test | implemented |
| 4 — Production scale | Kafka ingestion, CRON retraining, drift reports, WAF hook (outline) | implemented (WAF hook left as documented integration point) |
