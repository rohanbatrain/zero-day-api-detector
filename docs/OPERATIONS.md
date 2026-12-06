# Operations runbook

## Golden signals

| Signal | Where | Action |
| --- | --- | --- |
| Liveness / model state | `GET /health` | Page if non-200 or `model_loaded=false` for 5 min |
| Score throughput | `GET /stats` → `scored` | Alert on stall relative to mirror volume |
| Anomaly rate | `GET /stats` → `anomalies / scored` | Investigate sustained jumps above the calibrated budget |
| Alert delivery | `GET /alerts`, webhook logs | Page if anomalies are found but `alerts_sent` stays flat |
| Suppression | `/stats` → `alerts_suppressed` | High values can mean cooldown or bootstrap mode |
| Latency | `ScoreResponse.latency_ms` | p99 should stay well below the mirror timeout |
| Drift | `reports/retraining_log.jsonl` | `major` PSI → schedule retraining |
| Telemetry freshness | `data/telemetry.jsonl` mtime | Alert if older than the mirror window |
| Dashboard | `/ui`, `/events/stream` | Check for SSE disconnects / polling fallback |

## Alert triage

1. Open the dashboard detail drawer for the request.
2. Check the trigger: `isolation_forest` (group rank) or `univariate`
   (single-feature tail). The top drivers are z-scores against the baseline.
3. Compare with the client's hashed ID and recent request mix.
4. Classify:
   * **True positive** → record `/feedback` label `1`, follow incident
     response, preserve the raw request in your existing edge logs.
   * **False positive** → label `0`, note the legitimate pattern change, and
     consider a baseline refresh after enough examples.
5. Never paste raw request bodies into Slack/SIEM tickets. The detector
   sanitizes summaries, but edge logs may not.

## Shadow-mode baseline

1. Start with `BOOTSTRAP_MODE=true`.
2. Observe for 24–48 h. Watch `/stats`, dashboard volume and Redis memory.
3. Recalibrate:

   ```bash
   python -m retraining.retrain --bootstrap --window-hours 48 --dry-run
   python -m retraining.retrain --bootstrap --window-hours 48
   ```

4. Confirm the new threshold in `/model` and the report.
5. Flip `BOOTSTRAP_MODE=false` and verify one canary alert.

## Nightly retraining

`retraining/crontab.example` contains the reference jobs:

```cron
15 2 * * *  cd /srv/zero-day && .venv/bin/python -m retraining.retrain --window-hours 72 >> logs/retrain.log 2>&1
5 * * * *   cd /srv/zero-day && .venv/bin/python -m retraining.drift --window-hours 24 >> logs/drift.log 2>&1
```

Check:

```bash
tail -n 5 reports/retraining_log.jsonl | python -m json.tool --json-lines
ls -lt models/archive | head
```

The service hot-reloads when the artifact mtime changes (30 s poll). If the
new artifact fails checksum or deserialisation, the previous model keeps
serving and an error is logged.

## Key rotation

1. Generate a new key with `openssl rand -hex 32`.
2. Update the secret in the platform and restart the detector.
3. Update each client (`X-API-Key`) and the Kafka consumer's
   `DETECTOR_API_KEY`.
4. Rotate `INGEST_API_KEY` and `ADMIN_API_KEY` separately.
5. Rotate `IP_HASH_SALT` only if you accept that historical hashes no longer
   correlate with new ones.

## Incident: detector unavailable

The mirror path is fail-open by design. The protected API should continue.

1. Confirm the protected API is healthy; the detector is out-of-band.
2. Check `docker compose ps`, container logs and `/health`.
3. If the model is missing/corrupt, restore the previous artifact or run
   `python scripts/run_pipeline.py` in a safe environment.
4. If Redis is down, the detector falls back to memory in development. In
   production, restore Redis or accept weaker behavioural features; do not
   block the API.
5. If alerts are noisy during the incident, set `BOOTSTRAP_MODE=true`.

## Incident: false-positive spike after a product launch

1. Confirm the new traffic is legitimate (marketing, new client version,
   bulk import) from edge logs.
2. Keep alerts in shadow mode while the baseline catches up.
3. Label a sample through `/feedback` if you have ground truth.
4. Retrain on recent confidently-normal telemetry once the new pattern is
   stable; compare the drift report and new threshold.
5. Do not lower the alert percentile blindly; document the operating point.

## Backup / restore

* Model: copy `models/isolation_forest.pkl` and the archive; pin SHA-256.
* Telemetry: ship `data/telemetry.jsonl` to durable storage; it is the
  retraining input.
* Reports: keep `reports/retraining_log.jsonl` for audit.
* Redis: cache only; losing it degrades behavioural context temporarily.

## Security checks

* `/health` model path is informational; restrict the dashboard behind SSO or
  VPN in production.
* `/docs` is disabled when `ENABLE_DASHBOARD=false`; otherwise it is public
  within the service. Put it behind the same access control as `/ui`.
* API keys are compared in constant time. Do not put them in query strings.
* Rotate webhook URLs if they appear in logs. The app never logs the URL
  itself, but proxies might.
* Review `SECURITY.md` before each internet-facing change.
