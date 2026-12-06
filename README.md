# Zero-Day API Anomaly Detection System

**API-agnostic, out-of-band anomaly detection for previously unseen API attacks — unsupervised, no signature database, no impact on the protected API.**

[![CI](https://github.com/rohanbatrain/zero-day-api-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/rohanbatrain/zero-day-api-detector/actions/workflows/ci.yml)
[![CodeQL](https://github.com/rohanbatrain/zero-day-api-detector/actions/workflows/codeql.yml/badge.svg)](https://github.com/rohanbatrain/zero-day-api-detector/actions/workflows/codeql.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/docker-ready-2496ED.svg?logo=docker&logoColor=white)](Dockerfile)

This repository is the full implementation of the B.Tech major project
*"Zero-Day API Anomaly Detection System Using Unsupervised Machine Learning"*
(Aryan Singh Shaktawat, Rohan Batra, Rajdeep Pal — UPES, under Dr. Vikash
Mishra). It covers all four project phases: the offline ML proof of concept,
the real-time scoring service, shadow-mode deployment, and the
production-scale ingestion/retraining path.

> **What "zero-day" means here:** the detector never learns attack signatures.
> It models normal API structure, protocol metadata and request behaviour, then
> flags statistically unusual requests. It is a triage layer, not an
> authorisation replacement — see [Limitations](#limitations).

---

## Contents

- [Results](#results-phase-1-synthetic-benchmark)
- [Architecture](#architecture)
- [Quickstart](#quickstart)
- [Deployment](#deployment)
- [Security model](#security-model)
- [Configuration](#configuration)
- [API](#api)
- [Dashboard](#dashboard)
- [Repository layout](#repository-layout)
- [Testing](#testing)
- [Operations](#operations)
- [Limitations](#limitations)
- [Future work](#future-work)
- [Documentation](#documentation)
- [License](#license)
- [Academic context](#academic-context)

---

## Results (Phase 1, synthetic benchmark)

Trained on **10,000 normal requests**, evaluated on **50 held-out anomalous
requests** (`data/features.csv`, threshold = top 1% of the baseline):

| Metric | Value |
| --- | --- |
| Detection rate @ threshold | **100%** (50/50) |
| False positive rate | **1.09%** |
| Precision / Recall / F1 | 0.31 / **1.00** / 0.48 |
| ROC-AUC / Average precision | **1.000 / 1.000** |
| KS statistic (normal vs anomalous scores) | **1.000** (p ≈ 0) |
| F1 at the top-0.1% operating point | **0.90** (precision 0.82, 11 false positives) |
| F1 across retraining seeds | 0.49 ± 0.01 (100% detection every seed) |

Component ablation at the same operating point:

| Signal | Recall | F1 |
| --- | --- | --- |
| Feature-bagged Isolation Forest ensemble only | 0.64 | 0.35 |
| Univariate tail guard only | 1.00 | 0.48 |
| **Hybrid (deployed)** | **1.00** | **0.48** |

**Read this as a benchmark, not a field result.** The synthetic anomaly set is
easier than real attacks, and sabotage-style anomalies cannot be planted in the
same way in production. The value of the benchmark is the measured mechanics:
the hybrid catches what the Isolation Forest alone misses, at a controlled
false-positive budget. Full report:
[`reports/evaluation_summary.md`](reports/evaluation_summary.md); plots in
[`reports/*.png`](reports/). See [docs/RESEARCH.md](docs/RESEARCH.md) for why the
hybrid is needed (two measured Isolation Forest failure modes and their fixes).

---

## Architecture

```text
Client ──► Envoy / NGINX ──► Protected API        (original path, untouched)
                │
                └── mirror ──► Mirror sink ──► PII strip ──► 38-feature vector
                                                              │
                        ┌─────────────────────────────────────┤
                        │  Isolation Forest ensemble (4 groups: body, url,
                        │  protocol, behaviour)   +  univariate tail guard
                        └─────────────────────────────────────┤
                                                              │
                                    top-1% threshold ──► Slack / SIEM alert
                                    telemetry ──► drift check ──► retraining
```

* **Out-of-band / fail-open** — mirror copies are scored asynchronously; the
  detector can never take down the protected API.
* **API-agnostic** — features describe payload structure, protocol metadata
  and request behaviour; JSON keys are never interpreted.
* **Privacy-first** — sensitive values are stripped before features are
  computed; client IPs are salted and hashed before storage or alerting.
* **SOC dashboard** — live feed, anomaly timeline, score distribution, alert
  log, model status and a synthetic attack test bench, served at `/ui`.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). For a 10-minute
walkthrough, demo sequence, benchmark wording, and expected questions, see
[docs/PRESENTATION_GUIDE.md](docs/PRESENTATION_GUIDE.md).

---

## Quickstart

> **Python 3.10 or newer is required** — the code uses modern union syntax
> (`str | None`) and `asyncio` behaviour that do not exist on 3.9. The Docker
> image and CI reference environment use **Python 3.12**. If your system
> `python3` is older, create the venv with an explicit 3.12 interpreter
> (`python3.12 -m venv .venv`).

### Local

```bash
git clone https://github.com/rohanbatrain/zero-day-api-detector.git
cd zero-day-api-detector

make setup-dev                 # venv + runtime + dev/test dependencies
source .venv/bin/activate

# Phase 1: generate data → features → train → evaluate (~15s)
python scripts/run_pipeline.py

# Score recorded requests
python -m src.predict --records data/anomalous_requests.json --limit 8

# Phase 2: scoring service (falls back to an in-memory window if Redis is absent)
uvicorn service.main:app --port 8000
curl -s localhost:8000/health | python -m json.tool
open http://localhost:8000/ui
```

Development defaults require no secrets and enable demo/dashboard endpoints.
`APP_ENV=production` refuses to start without API keys, a real host allowlist
and a non-default salt.

### Docker (reference shadow-mode stack)

```bash
docker compose -f deploy/docker-compose.yml up --build -d
python scripts/mirror_load_test.py --normal 300 --attacks 20 --burst 40
```

The compose stack builds the image, trains the model on first start if the
volume is empty, and runs:

| Service | Port | Purpose |
| --- | --- | --- |
| Envoy | `10000` | entry point; mirrors every request to the sink |
| demo API | `9000` | synthetic protected API |
| detector | `8000` | scoring, dashboard, alerts |
| mirror sink | `8001` | catch-all ingestion for mirrored traffic |
| Redis | internal | shared sliding-window state |
| Kafka | `9092` (optional profile) | streaming ingestion |

It starts with `BOOTSTRAP_MODE=true` (score and log, never alert). Run the
bootstrap calibration or set `BOOTSTRAP_MODE=false` once the baseline is
validated. Full instructions: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

---

## Deployment

Two supported modes:

1. **Reference stack** — `deploy/docker-compose.yml`, for evaluation and demos.
2. **Production detector** — your edge proxy mirrors traffic to a private
   mirror sink; the detector is not internet-facing. See the production
   topology, TLS/NGINX guidance, sizing and rollout sequence in
   [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

Production startup is **fail-closed**. This configuration is rejected before
the server binds:

```dotenv
APP_ENV=production
INGEST_API_KEY=<32-byte hex>      # required
ADMIN_API_KEY=<different hex>     # required
IP_HASH_SALT=<32-byte hex>        # "change-me" is rejected
ALLOWED_HOSTS=detector.internal.example.com
ENABLE_DEMO=false                 # must be false
```

Generate secrets with `openssl rand -hex 32`. Pin the model artifact with
`MODEL_SHA256`; the service verifies the digest on every load and hot-reload,
and refuses a mismatch. The container runs as a non-root user, includes a
healthcheck, and the image trains only when `AUTO_TRAIN=true` (reference
stack). Deploy a pre-built artifact read-only in production.

Rollout: deploy with `BOOTSTRAP_MODE=true`, observe 24–48 h, recalibrate with
`python -m retraining.retrain --bootstrap --window-hours 48`, then enable
alerts and verify one canary alert. Rollback and key-rotation procedures are in
[docs/OPERATIONS.md](docs/OPERATIONS.md).

---

## Security model

| Control | Implementation |
| --- | --- |
| Authentication | `X-API-Key` on `/score`, `/observe` (ingest key); `/feedback`, `/admin/*`, `/demo/*` (admin key). Constant-time comparison. |
| Production validation | Startup fails on missing keys, default salt, wildcard hosts, or demo endpoints enabled. Exercised in CI. |
| Request limits | `MAX_REQUEST_BYTES` body cap (10 MiB default) with `413` responses. |
| Transport / headers | CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`; HSTS when HTTPS in production. |
| Host allowlist | `ALLOWED_HOSTS` via Starlette `TrustedHostMiddleware`. |
| Model integrity | SHA-256 pinning, refusal on mismatch, pickle treated as executable code. |
| Privacy | Length-preserving PII stripping; salted hashing of client IPs; no raw bodies in alerts. |
| Container | Non-root `app` user, read-only-friendly layout, no docs in the mirror service. |
| Supply chain | Pinned dependency ranges, Dependabot, CodeQL, pip-audit target (`make audit`). |

Found a vulnerability? Follow [SECURITY.md](SECURITY.md) — please do not open a
public issue for security reports.

---

## Configuration

Copy [`.env.example`](.env.example) to `.env` (or export variables). All
development settings have safe defaults; production adds the requirements
above.

| Variable | Default | Purpose |
| --- | --- | --- |
| `APP_ENV` | `development` | `production` enables fail-closed validation |
| `MODEL_PATH` | `models/isolation_forest.pkl` | artifact location |
| `MODEL_SHA256` | empty | optional pinned artifact digest (recommended in production) |
| `REDIS_URL` | `redis://localhost:6379/0` | behavioural state (memory fallback in development) |
| `WINDOW_SECONDS` | `60` | sliding-window length |
| `BOOTSTRAP_MODE` | `false` | shadow mode: score, never alert |
| `ENABLE_DASHBOARD` | `true` | serve `/ui` and dashboard read APIs |
| `ENABLE_DEMO` | `true` | enable `/demo/*` (must be `false` in production) |
| `INGEST_API_KEY` / `ADMIN_API_KEY` | empty | API keys (required in production) |
| `ALLOWED_HOSTS` | `*` | comma-separated host allowlist (`*` development-only) |
| `MAX_REQUEST_BYTES` | `10485760` | maximum accepted request body |
| `ALERT_PERCENTILE` | `99` | alert budget (top 1% of baseline) |
| `ALERT_COOLDOWN_SECONDS` | `300` | per-client alert suppression |
| `SLACK_WEBHOOK_URL` / `SIEM_WEBHOOK_URL` | empty | alert channels (stdout fallback) |
| `TELEMETRY_ENABLED` / `TELEMETRY_PATH` | `true` / `data/telemetry.jsonl` | retraining feed |
| `IP_HASH_SALT` | `change-me` | salt for hashed client identifiers |
| `KAFKA_*` / `DETECTOR_API_KEY` | local defaults | Phase 4 streaming |

---

## API

All request/response models are Pydantic v2; interactive docs are available at
`/docs` outside production. In production, send `X-API-Key` with the ingest key
to `/score` and `/observe`.

```bash
curl -s localhost:8000/score \
  -H 'content-type: application/json' \
  -H 'X-API-Key: $INGEST_API_KEY' \
  -d '{
    "method": "POST",
    "path": "/api/v1/orders",
    "client_ip": "203.0.113.5",
    "headers": {"Content-Type": "application/json"},
    "body": {"order": {"child": {"child": {"child": {"child": {"value": 1}}}}}}
  }'
```

```json
{
  "score": 1.0,
  "threshold": 0.99835,
  "is_anomaly": true,
  "percentile": 100.0,
  "trigger": {"type": "isolation_forest", "signal": "body"},
  "top_features": [{"feature": "json_depth", "value": 5.0, "z_score": 12.9}],
  "context_source": "baseline"
}
```

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `POST /score` | ingest | score one full request |
| `POST /observe` | ingest | score from telemetry fields with server-derived IP |
| `GET /health` | — | liveness, model state, checksum verification |
| `GET /model` | — | model metadata and threshold |
| `GET /stats` | — | counters since start |
| `POST /feedback` | admin | attach ground-truth label to a scored request |
| `GET /recent` / `GET /alerts` | dashboard | live feed / alert decisions |
| `GET /events/stream` | dashboard | Server-Sent Events feed (polling fallback) |
| `POST /admin/mode` | admin | toggle shadow mode at runtime |
| `POST /demo/generate` / `POST /demo/burst` | admin | synthetic traffic (demo only) |
| `GET /ui` | dashboard | SOC single-page console |

The mirror sink (`service.mirror:app`, port 8001) exposes `/health` plus a
catch-all route; it never serves API docs.

---

## Dashboard

`GET /ui` serves a dependency-free single-page SOC console:

* **Live feed** of every scored request (method, path, hashed client, score
  bar, percentile, trigger, top driver) with anomaly-only filtering and a
  detail drawer showing group ranks and deviation drivers.
* **Anomaly timeline** and **score-distribution histogram** with the alert
  threshold overlaid.
* **Alert log** with sent / cooldown / bootstrap-suppressed decisions.
* **Test bench** — send a synthetic normal or attack request, or a 30-request
  burst from one IP, and watch it score in real time (`ENABLE_DEMO=true`).
* **Shadow-mode toggle** to switch between score-only and alerting at runtime.
* **API key prompt** (the key button) stores the admin key per tab and sends it
  as `X-API-Key` for admin and demo actions.

It streams updates over Server-Sent Events and falls back to polling
automatically. Disable the dashboard with `ENABLE_DASHBOARD=false` or put it
behind SSO/VPN when exposed.

---

## Phase 3 and 4 workflows

### Shadow-mode deployment

```bash
docker compose -f deploy/docker-compose.yml up --build -d
python scripts/mirror_load_test.py --normal 300 --attacks 20 --burst 40
```

Traffic goes to `localhost:10000` (Envoy) → demo API on `:9000`; mirror copies
are scored at `:8001`; counters at `:8000/stats`.

### Streaming and retraining

```bash
# Kafka path (profile starts Kafka + consumer)
docker compose -f deploy/docker-compose.yml --profile streaming up --build -d
python -m stream.producer --file data/anomalous_requests.json --rate 50

# Bootstrap threshold calibration after shadow-mode baselining
python -m retraining.retrain --bootstrap --window-hours 48

# Full retrain on recent telemetry, with PSI/KS drift report and archival
python -m retraining.retrain --window-hours 72
cat reports/retraining_log.jsonl
```

`retraining/crontab.example` contains the nightly retrain and hourly drift-check
jobs. The running service hot-reloads a new artifact when its mtime changes and
keeps serving the previous model if verification fails.

---

## Repository layout

```text
zero-day-api-detector/
├── src/                       # Phase 1 core
│   ├── parser.py              # JSON + raw HTTP request parsing
│   ├── pii.py                 # length-preserving PII stripping
│   ├── feature_engineering.py # 38 structural/protocol/behavioural features
│   ├── dataset_generator.py   # 10,000 normal + 50 anomalous requests
│   ├── model.py               # feature-bagged IF ensemble + tail guard
│   ├── train.py / predict.py  # training and inference
│   └── evaluation.py          # metrics, ablation, drift/stability, plots
├── service/                   # Phase 2
│   ├── main.py                # /score /health /model /stats /observe /feedback
│   ├── security.py            # API-key auth, body limits, security headers
│   ├── mirror.py              # catch-all sink for mirrored traffic
│   ├── state.py               # Redis sliding windows (+ in-memory fallback)
│   ├── alerting.py            # Slack / SIEM webhooks, IP hashing, cooldowns
│   ├── dashboard.py           # UI router, live feed, demo generator
│   ├── model_store.py         # artifact loading, SHA-256 verification, reload
│   └── pipeline.py            # shared scoring pipeline
├── dashboard/                 # no-build SOC single-page app (HTML/CSS/JS)
│   └── tests/                 # jsdom UI integration tests
├── stream/                    # Phase 4: Kafka consumer + producer
├── retraining/                # Phase 4: drift (PSI/KS) + retrain + cron
├── deploy/                    # Envoy/NGINX configs, demo API, docker-compose
├── scripts/                   # run_pipeline, load test, docker entrypoint, verify_all
├── notebooks/exploration.ipynb
├── tests/                     # 70 Python tests across all layers
├── docs/                      # architecture, research, deployment, operations
├── reports/                   # curated evaluation summary + plots
├── data/ models/ reports/     # generated artifacts are git-ignored
├── .github/                   # CI, CodeQL, Dependabot, issue/PR templates
├── Dockerfile
└── requirements.txt
```

Generated data, model pickles, telemetry and logs are ignored by design. The
committed `reports/evaluation_summary.md` and plots are a reproducible snapshot
of the Phase 1 benchmark.

---

## Testing

```bash
make verify                   # full verification (8 steps)
make test                     # pytest
make ui-tests                 # headless dashboard DOM checks
make lint                     # ruff
make format                   # ruff format
make audit                    # pip-audit against runtime requirements
```

`./scripts/verify_all.sh` runs compile, ruff, JavaScript syntax + jsdom UI
tests, YAML parsing, pytest, the offline pipeline, a live service/dashboard
smoke test and an optional shadow-mode load test. It prints a pass/fail summary
and exits non-zero if any step fails; Docker-dependent checks skip cleanly when
the stack is not running.

CI runs on Python 3.10/3.11/3.12, plus dashboard tests, a Docker build, a
production-config rejection test, full end-to-end verification, CodeQL and
Dependabot updates.

---

## Operations

* **Golden signals:** `/health`, `/stats`, `/alerts`, scoring latency, telemetry
  freshness, Redis memory, drift reports.
* **Bootstrap:** run in shadow mode for 24–48 h, then recalibrate the threshold
  against real traffic before enabling alerts.
* **Retraining:** nightly job archives the last five models and writes a
  PSI/KS drift report; failed artifacts never replace the serving model.
* **Key rotation and incident response:** see
  [docs/OPERATIONS.md](docs/OPERATIONS.md).

---

## Limitations

* An anomaly is not proof of an attack — statistically unusual legitimate
  traffic (e.g. a marketing spike) can trigger alerts. Shadow mode + cooldowns
  + human triage are part of the design.
* A careful attacker who mimics normal traffic can evade statistical detection;
  this layer complements, not replaces, authorisation controls.
* The synthetic benchmark demonstrates the mechanics; production deployment
  needs a 24–48 h bootstrap period and periodic retraining against real
  traffic.
* Model artifacts are `joblib` pickles: treat them as executable code and never
  load one from an untrusted bucket or pull request.

---

## Future work

* WAF mitigation (AWS WAF / Cloudflare) gated behind sustained shadow-mode
  validation.
* Ensemble/hybrid models using the `/feedback` labels once incident data exists.
* Session-level and cross-endpoint behavioural features for multi-step attacks.
* Online/streaming model updates (e.g. Online-iForest) to reduce drift lag.

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | component design and data flow |
| [docs/RESEARCH.md](docs/RESEARCH.md) | method, failure modes, sources |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | reference and production deployment |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | runbooks, triage, retraining, key rotation |
| [docs/PRESENTATION_GUIDE.md](docs/PRESENTATION_GUIDE.md) | demo script and Q&A |
| [reports/evaluation_summary.md](reports/evaluation_summary.md) | Phase 1 metrics |
| [SECURITY.md](SECURITY.md) | threat model and disclosure |
| [CONTRIBUTING.md](CONTRIBUTING.md) | development workflow |
| [CHANGELOG.md](CHANGELOG.md) | release history |

---

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Rohan Batra,
Aryan Singh Shaktawat, Rajdeep Pal. See [NOTICE](NOTICE) for attribution.

If you use this work academically, please cite it via
[CITATION.cff](CITATION.cff).

---

## Academic context

* Report: *Zero-Day API Anomaly Detection System Using Unsupervised Machine
  Learning*, UPES School of Computer Science, September 2026.
* Research notes and sources: [docs/RESEARCH.md](docs/RESEARCH.md).
