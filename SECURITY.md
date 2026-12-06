# Security policy

## Supported versions

The `main` branch is the supported version. Security fixes are applied there.

## Reporting a vulnerability

Please do **not** open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting:
[Security → Advisories → Report a vulnerability](https://github.com/rohanbatrain/zero-day-api-detector/security/advisories/new).

Include:

* affected version or commit,
* a minimal reproduction,
* impact and any known preconditions,
* suggested fix, if you have one.

You can expect an acknowledgement within 5 business days and a status update
within 10 business days. Please allow time for a fix before public disclosure.

## Threat model and deployment assumptions

This repository is a reference implementation of an out-of-band anomaly
detector. It is designed to sit **beside** an API, not to be the only security
control. The production checklist below is mandatory for any internet-facing
deployment.

### In scope

* Request parsing and feature extraction (`src/parser.py`,
  `src/feature_engineering.py`).
* The scoring service and mirror sink (`service/`).
* Alert delivery and PII handling (`service/alerting.py`, `src/pii.py`).
* Deployment defaults (`Dockerfile`, `deploy/`).

### Out of scope

* The protected API itself.
* The proxy (Envoy / NGINX), Redis, Kafka and the host operating system.
* Slack / SIEM vendors and their webhook security.

### Key properties

* **Fail-open path.** Mirror traffic is scored asynchronously. A detector
  failure must never block or alter the protected API response.
* **No raw payload persistence.** Telemetry stores the 38 computed features
  and sanitized request summaries, not bodies. Sensitive values are stripped
  by `src/pii.py` before summaries are emitted.
* **Hashed clients.** Client IPs are salted and hashed before alert delivery
  and dashboard display.
* **No signature database.** The model is trained only on normal traffic and
  does not need exploit samples at inference time.

### Production requirements

Set `APP_ENV=production` and provide all of the following. Startup fails
closed if any are missing or unsafe:

| Setting | Requirement |
| --- | --- |
| `INGEST_API_KEY` | Long random value protecting `/score` and `/observe` |
| `ADMIN_API_KEY` | Separate long random value protecting `/feedback`, `/admin/*`, `/demo/*` |
| `IP_HASH_SALT` | Random value unique to the deployment; never `change-me` |
| `ALLOWED_HOSTS` | Explicit comma-separated hostnames (no `*`) |
| `ENABLE_DEMO` | `false` |
| `BOOTSTRAP_MODE` | `true` until shadow-mode baselining is complete |

Additional controls:

* Terminate TLS at a trusted proxy and do not publish the mirror or Redis
  ports to the internet.
* Keep `models/`, `data/`, `reports/` writable only by the service account.
  Model artifacts are loaded with `joblib`; only deploy artifacts produced by
  your own training pipeline or another trusted source.
* Pin `MODEL_SHA256` to the expected artifact digest. The service refuses to
  load a model whose digest does not match.
* Rotate webhook URLs and API keys through a secret manager, not `.env` files
  committed to Git.
* Run the container as the non-root `app` user (the supplied image does).
* Enable log shipping and alert on `5xx`, healthcheck failures and missing
  telemetry.

### Known limitations

* Statistical anomaly detection is not proof of an attack. A novel but benign
  traffic pattern can trigger alerts; a patient attacker who mimics normal
  traffic can evade detection. Keep human triage and authorization controls.
* The synthetic benchmark in `reports/` demonstrates mechanics, not field
  performance. A 24–48 hour shadow-mode baseline against real traffic is
  required before enabling alerts.
