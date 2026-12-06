# Presentation Guide

## One-sentence pitch

This project detects previously unseen API attack behavior using unsupervised
anomaly detection on mirrored traffic, so the protected API remains unchanged
and fail-open.

## Recommended 10-minute structure

### 1. Problem and motivation — 1 minute

Start with the gap:

> Signature-based defenses are strong against known attacks, but they need a
> new rule for every new attack pattern. We wanted a detector that learns what
> normal API traffic looks like and flags structural, protocol, and behavioral
> deviations without understanding application-specific JSON keys.

Mention the operational constraint immediately: detection must not become a
new failure point for the protected API.

### 2. What the system does — 1 minute

Show the architecture diagram from `docs/ARCHITECTURE.md` and explain the
request path in this order:

1. Envoy or NGINX forwards the original request normally.
2. A mirror copy is sent asynchronously to the detector.
3. PII is stripped before feature extraction.
4. Thirty-eight structural, URL, protocol, and behavioral features are scored.
5. An anomaly decision is sent to the dashboard and optional alert channels.

Emphasize that the detector is out-of-band and fail-open: a detector outage
cannot block the protected API.

### 3. Detection method — 1.5 minutes

Explain the model without overloading the audience with implementation detail:

- Training uses normal requests only.
- Four feature-focused Isolation Forest groups capture different forms of
  unusual behavior.
- A univariate tail guard catches extreme values that an ensemble may dilute.
- The alert threshold is calibrated to a percentile of the normal baseline.

The important design choice is API-agnostic features. The model measures such
things as body size, nesting depth, header volume, request rate, and error
rate; it does not rely on hard-coded JSON field names.

### 4. Results — 1.5 minutes

Use the synthetic benchmark numbers from `reports/evaluation_summary.md`:

- 10,000 normal requests and 50 held-out anomalous requests.
- 100% anomaly detection at the default top-1% threshold.
- 1.09% false-positive rate and F1 of 0.48 at that operating point.
- At the stricter top-0.1% threshold, F1 rises to 0.90 with 82% precision.
- Detection remained 100% across the tested random seeds.

Present the tradeoff honestly: the default favors recall, while a production
deployment should calibrate the threshold against its alert budget and real
traffic. These are synthetic benchmark results, not a claim of production
attack-detection accuracy.

### 5. Live demonstration — 3 minutes

Run the demo in this order:

```bash
source .venv/bin/activate
python scripts/run_pipeline.py
uvicorn service.main:app --port 8000
```

Open `http://localhost:8000/ui` and show:

1. The health/model status and the live event feed.
2. One normal request from the test bench; point out its score and status.
3. One attack request, preferably `deep_nesting` or `header_stuffing`.
4. The anomaly row, trigger, score percentile, and driver drawer.
5. A burst request to show behavioral features such as request rate.
6. The alert log and the shadow-mode control.

Useful API checks to keep ready in a second terminal:

```bash
curl -s localhost:8000/health | python -m json.tool
curl -s localhost:8000/stats | python -m json.tool
curl -s -X POST localhost:8000/demo/generate \
  -H 'content-type: application/json' \
  -d '{"kind":"attack","attack_type":"deep_nesting"}' | python -m json.tool
```

If the UI demo is unavailable, use the API commands and show the JSON score,
trigger, percentile, and top drivers instead.

### 6. Safety, operations, and limitations — 1 minute

Close with the operational path:

- Start in shadow/bootstrap mode.
- Observe the baseline and calibrate the threshold.
- Enable alerting only after false positives are understood.
- Monitor drift with PSI/KS checks and retrain from recent telemetry.
- Keep demo endpoints disabled in production.

State the limitations plainly:

- The headline evaluation uses generated traffic and generated anomalies.
- The current detector identifies unusual behavior; it does not prove intent
  or replace incident response.
- Thresholds, privacy configuration, retention, and alert routing need
  environment-specific review.
- The WAF enforcement hook is an integration point, not automatic blocking.

## Suggested slide titles

1. Detecting the API attacks signatures have not seen
2. Requirements: API-agnostic, privacy-first, and fail-open
3. Mirrored traffic keeps detection off the critical path
4. From request to anomaly score
5. Why the hybrid detector is used
6. Benchmark results and threshold tradeoffs
7. Live SOC dashboard demonstration
8. Deployment, drift, and retraining
9. Limitations and next steps

## Questions to expect

### Why unsupervised learning?

Because zero-day behavior has no reliable label or signature at detection
time. Normal-only training lets the system establish a baseline before new
attack variants are known.

### Why not inspect JSON keys?

That would couple the detector to one API schema. Structural features preserve
generalization across APIs while still exposing payload bombs, oversized
values, unusual nesting, and other shape changes.

### How do you control false positives?

The threshold is percentile-based and configurable. The evaluation reports the
tradeoff directly, and shadow mode allows calibration on real baseline traffic
before alerts are enabled.

### Can the detector take down the API?

The intended deployment is mirrored and asynchronous. The original request
continues to the protected API independently of detector success or failure.

### What would production validation require?

Replay representative traffic, label a realistic attack corpus, measure alert
volume and latency, validate PII handling, and test failure behavior for the
mirror, state store, model reload, and alert providers.

## Presenter notes

Lead with the system guarantee, not the algorithm name. Use the dashboard to
make the result concrete, then use the benchmark table to establish rigor.
Avoid saying “100% accurate”; say “100% detection on this synthetic held-out
benchmark at the selected threshold.”
