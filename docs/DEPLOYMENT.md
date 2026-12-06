# Deployment guide

This project has two supported deployment modes:

1. **Reference shadow-mode stack** — one command, synthetic demo API, Envoy
   mirroring, Redis, optional Kafka. Good for evaluation and demos.
2. **Production detector** — your own proxy mirrors traffic to the mirror
   sink; the scoring service is private; alerts go to Slack/SIEM.

Do not expose the detector directly to the internet. It is a security
telemetry service, not an API gateway.

---

## 1. Local / reference stack

```bash
cp deploy/.env.example deploy/.env        # optional for local demo
docker compose -f deploy/docker-compose.yml up --build -d
```

What happens:

* `trainer` runs `scripts/run_pipeline.py` once if the model volume is empty.
* `detector` starts on `:8000`, `mirror` on `:8001`, the demo API on `:9000`.
* Envoy listens on `:10000` and mirrors every request to the mirror sink.
* Redis is internal only; the stack starts in `BOOTSTRAP_MODE=true`, so
  anomalies are scored and logged but no alerts leave the process.

Verify:

```bash
curl -fsS localhost:8000/health | python -m json.tool
curl -fsS localhost:8001/health | python -m json.tool
curl -fsS localhost:10000/api/v1/products
curl -fsS localhost:8000/stats | python -m json.tool
python scripts/mirror_load_test.py --normal 300 --attacks 20 --burst 40
```

Enable Kafka:

```bash
docker compose -f deploy/docker-compose.yml --profile streaming up --build -d
python -m stream.producer --file data/anomalous_requests.json --rate 50
```

The host producer connects to `localhost:9092`; the in-compose consumer uses
`kafka:9092`. Both are advertised listeners on the same broker.

---

## 2. Production topology

```text
             TLS
Client ─────────────► Edge proxy / WAF ─────────────► Protected API
                              │
                              └── mirror (async, fire-and-forget)
                                        │
                                        ▼
                              Mirror sink (private network)
                                        │
                              ┌─────────┴─────────┐
                              ▼                   ▼
                        Detector :8000       Redis (private)
                              │
                              ├── Slack / SIEM webhook
                              └── telemetry volume ──► retraining job
```

The protected API's response path must not depend on the detector. Configure
the proxy mirror timeout low (e.g. 2–5 s) and discard mirror responses.

### Required production settings

Generate secrets:

```bash
openssl rand -hex 32   # INGEST_API_KEY
openssl rand -hex 32   # ADMIN_API_KEY
openssl rand -hex 32   # IP_HASH_SALT
```

Set:

```dotenv
APP_ENV=production
BOOTSTRAP_MODE=true              # keep true for the first 24–48h
ENABLE_DEMO=false
ENABLE_DASHBOARD=true            # put it behind SSO/VPN if exposed
ALLOWED_HOSTS=detector.internal.example.com
INGEST_API_KEY=<32-byte hex>
ADMIN_API_KEY=<different 32-byte hex>
IP_HASH_SALT=<32-byte hex>
REDIS_URL=redis://redis.internal:6379/0
```

Startup fails closed if a key is missing, the salt is a known default, hosts
are wildcarded or demo endpoints are enabled. This is tested in CI.

### Model artifact

The production image does **not** train by default. Build the artifact in a
trusted environment and deploy it read-only:

```bash
python scripts/run_pipeline.py
sha256sum models/isolation_forest.pkl
```

Set `MODEL_PATH` and `MODEL_SHA256` to the artifact and digest. The service
verifies the digest on every load and hot-reload, and refuses a mismatch.
Artifacts are `joblib` pickles: treat them as executable code and never load
one from an untrusted bucket or PR.

If you use the reference compose file for a private environment, mount the
artifact into the `trainer`/`detector` volume and set `AUTO_TRAIN=false`:

```yaml
services:
  trainer:
    profiles: ["never"]
  detector:
    volumes:
      - /srv/zero-day/models/isolation_forest.pkl:/app/models/isolation_forest.pkl:ro
```

### Reverse proxy

Terminate TLS at the edge. Example NGINX fragment for the detector dashboard:

```nginx
location / {
    proxy_pass http://detector:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

The app emits HSTS only when `APP_ENV=production` and the request is HTTPS
(or `X-Forwarded-Proto: https`). Keep the mirror sink on a private network;
Envoy/NGINX should not publish it.

### Kubernetes / container platforms

Use the supplied `Dockerfile` as the image. Minimal manifests need:

* a Deployment for `service.main:app` (port 8000) and one for
  `service.mirror:app` (port 8001),
* a `Secret` for `INGEST_API_KEY`, `ADMIN_API_KEY`, `IP_HASH_SALT`,
  webhook URLs and `MODEL_SHA256`,
* a `PersistentVolumeClaim` for telemetry/reports, or ship logs to your
  observability stack,
* a liveness/readiness probe on `/health`,
* a read-only model volume or an init container that pulls and verifies the
  artifact,
* Redis with persistence or a managed Redis with TLS/auth.

Run at least two detector replicas behind a service; Redis provides shared
behavioural state. The mirror sink is stateless apart from Redis and can be
scaled horizontally.

### Sizing

* Detector: ~0.5 vCPU / 512 MiB per replica at moderate mirror rates; the
  model artifact is ~10 MiB.
* Redis: memory scales with unique clients × retention window; start with
  256 MiB and monitor eviction.
* Mirror sink: CPU for parsing; keep concurrency bounded at the proxy.

---

## 3. Verification before enabling alerts

1. Deploy with `BOOTSTRAP_MODE=true`.
2. Mirror 24–48 h of representative traffic (or sample 10–100% if volume is
   high).
3. Review `/stats`, `/alerts`, the dashboard and telemetry volume.
4. Recalibrate the threshold against the baseline:

   ```bash
   python -m retraining.retrain --bootstrap --window-hours 48
   ```

5. Confirm the new threshold and drift report.
6. Set `BOOTSTRAP_MODE=false`, restart, and confirm one test alert reaches
   Slack/SIEM.
7. Keep cooldowns and human triage in the loop.

For a proxy sampling example, see the commented `runtime_fraction` block in
`deploy/envoy/envoy.yaml`.

---

## 4. Rollback

* Revert the image tag and restart. Model and code versions are independent.
* Keep the previous model artifact; retraining archives the last five by
  default (`retraining/retraining_log.jsonl`, `models/archive/`).
* To disable alerts immediately, set `BOOTSTRAP_MODE=true` and restart (or use
  `POST /admin/mode` with the admin key).
* To stop scoring without affecting the protected API, stop the mirror sink;
  the proxy discards mirror failures.

---

## 5. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| Startup exits with `Invalid production configuration` | Read the message; set the missing key/salt/hosts or disable demo. |
| `/health` returns `degraded` | Model artifact missing or checksum mismatch. Check the `trainer` logs and `MODEL_SHA256`. |
| `401 invalid or missing API key` | Send `X-API-Key` with the matching ingest/admin key. The dashboard's **API key** button stores it per tab. |
| `413 request body exceeds ...` | Raise `MAX_REQUEST_BYTES` or enforce the real limit at the proxy. |
| Redis warnings | The service falls back to in-memory state in development; production should fail over to a managed Redis, not rely on the fallback. |
| No alerts | `BOOTSTRAP_MODE=true`, cooldown active, no webhook configured, or threshold not recalibrated. |
| Envoy 503 | `demo-api` or `mirror` unhealthy; `docker compose ps` and the service healthchecks. |
| Kafka consumer restart loop | Broker not ready; `restart: unless-stopped` retries. Check `KAFKA_ADVERTISED_LISTENERS`. |

See [OPERATIONS.md](OPERATIONS.md) for runbooks and [SECURITY.md](../SECURITY.md)
for the threat model.
