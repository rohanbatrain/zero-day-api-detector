# Research Notes

This document collects the research that shaped the implementation: the
threat landscape, the algorithmic background, and the engineering lessons
that changed the design. It complements the project report's literature
review (Chapter 2) with sources gathered during the build.

---

## 1. Why signature-based API defences are insufficient

* APIs are now the primary web attack surface. Akamai recorded **150 billion
  API attacks in 2023–2024** and a **113% year-over-year rise in daily API
  attacks per organisation** in 2025 ([Akamai 2026 SOTI](https://www.akamai.com/blog/security/api-weak-spot-study-ai-compounding-security-pressures)).
* **87% of organisations reported an API security incident** in the past year,
  and 42% of reported incidents involved APIs linked to AI systems
  (Akamai 2026 API Security Impact Study).
* Attacks increasingly look legitimate: **95% of observed API attacks came
  from authenticated sources**, **98% targeted external-facing APIs**, and
  **61% were behaviour-based** (unauthorised workflows) rather than signature
  payloads ([Salt Security / Akamai summaries](https://www.stingrai.io/blog/api-security-statistics-2026)).
* **43% of CISA's Known Exploited Vulnerabilities additions in 2025 were
  API-related**, 97% exploit with a single request, and 98% are easy or
  trivial to exploit ([Wallarm 2026 API ThreatStats](https://www.wallarm.com/reports/2026-wallarm-api-threatstats-report)).
* Roughly **80% of firms run a WAF, but only 35% run dedicated API security
  tooling** — the exact gap this project targets (Akamai 2026).

**Implication for the design:** behavioural baselining is a complement to
rule-based controls, and it must tolerate attacks that use valid credentials
and valid protocol structure. Features therefore describe *shape and
behaviour*, never known-bad content.

## 2. Anomaly detection with Isolation Forest

* Liu, Ting & Zhou, *Isolation Forest*, ICDM 2008 — anomalies are "few and
  different" and can be isolated with fewer random splits; the anomaly score
  is a function of the average path length across an ensemble of random
  isolation trees.
* Scikit-learn's implementation (`sklearn.ensemble.IsolationForest`) was used
  unchanged as the base estimator (Pedregosa et al., JMLR 2011).

Practical tuning guidance gathered from production write-ups:

| Finding | Source | What we did |
| --- | --- | --- |
| 100–200 trees is the accuracy/cost sweet spot; lower `max_samples` (256–512) keeps trees fast | [Isolation Forest practical guide (2026)](https://mcpanalytics.ai/articles/isolation-forest-practical-guide-for-data-driven-decisions) | 200–300 trees; group models sized to their feature count |
| 58% of real datasets have a true anomaly rate of 0.5–3%; blindly using `contamination=0.1` is the most common deployment failure | same | `contamination="auto"` + percentile threshold (top 1%) instead of a fixed rate |
| Validate with synthetic anomaly injection and multi-seed runs (score CV < 5%) | same | 50 injected anomalies; seed-stability section in the evaluation report |
| Data drifts; use PSI/KS monitoring and periodic retraining | same | `retraining/drift.py` + nightly CRON retraining |
| Streaming alternatives (Online-iForest, ICML 2024) exist for continuous adaptation | [Leveni et al., ICML 2024](https://proceedings.mlr.press/v235/leveni24a.html) | left as a future enhancement |

### 2.1 Two Isolation Forest failure modes we hit (and fixed)

Building the Phase 1 detector surfaced two well-known weaknesses that the
synthetic evaluation made measurable:

1. **Dimensionality dilution.** With 30+ features, a random split rarely
   selects the handful of features in which a request is extreme, and
   scikit-learn caps tree depth at `ceil(log2(max_samples))`. A single forest
   over all features detected only **64% of the injected anomalies** at the
   top-1% threshold.
   *Fix:* **feature-bagged ensemble** — one forest per feature group
   (body, URL, protocol, behaviour). This follows the feature-bagging idea
   from Lazarevic & Kumar, *Feature Bagging for Outlier Detection*, KDD 2005.
2. **Leaf-size saturation for single-dimension extremes.** A value beyond the
   training range can share a leaf with a large cluster of boundary values;
   the leaf-size correction then gives it a mediocre score. This made the
   header-stuffing and path-traversal anomalies score *below* normal p99.
   *Fix:* an **empirical-CDF tail guard** per feature, combined with the
   forest rank via `max()` — either signal may fire. This is a documented,
   cheap remedy for the single-feature case that forests structurally cannot
   isolate (binary indicators are the clearest example).

The resulting hybrid reaches **100% detection at a 1.09% false-positive rate**
on the synthetic dataset, versus 64% for the plain forest. Both components
are trained on normal traffic only.

## 3. Out-of-band traffic mirroring

* Envoy's route-level `request_mirror_policies` duplicates a request to a
  second cluster and discards the response; mirror failures do not affect the
  primary path ([Envoy route mirroring docs](https://www.envoyproxy.io/docs/envoy/latest/start/sandboxes/route-mirror)).
* NGINX offers the same capability through `ngx_http_mirror_module`
  (`mirror` + `mirror_request_body`).
* Mirroring is the standard way to run canary/shadow workloads without adding
  latency or a new failure domain to production.

**Design consequence:** the detector is *fail-open by construction*. It can
only observe, never block (until Phase 4's explicitly-gated WAF hook).

## 4. Privacy and data handling

* Sensitive keys (passwords, tokens, SSNs, card numbers, …) are replaced with
  type/length-preserving placeholders before any feature is computed
  (`src/pii.py`). Embedded PII patterns (emails, SSNs, JWTs, Luhn-valid card
  numbers) are blanked inside free text.
* Redaction is length-preserving, so structural features (payload size, max
  string length) remain valid while the content is irrecoverable.
* Sliding-window state stores only hashed client identifiers and hashed
  paths; alert payloads contain a salted hash of the IP, never the IP itself.
* Regression tests cover both redaction correctness and worst-case regex
  performance (a 300 KB single-token payload used to trigger catastrophic
  backtracking — now bounded).

## 5. Concept drift and retraining

* Feature distributions shift as APIs evolve. PSI (<0.1 stable, <0.25
  monitor, ≥0.25 retrain) and the two-sample KS test are used as the drift
  verdict in `retraining/drift.py`.
* Retraining selects "confidently normal" telemetry (below the current
  threshold, capped at the 90th percentile) so alerts do not poison the new
  baseline, then archives the previous artifact and hot-swaps the new one.
* Bootstrap mode exists for the first 24–48h of shadow-mode traffic: score
  and log, never alert, then re-calibrate the threshold from live scores.

## 6. API security taxonomy used to design the attack mix

The 50 synthetic anomalies map to OWASP API Security Top 10 (2023) categories:

| Synthetic attack | OWASP category |
| --- | --- |
| Credential stuffing burst | API2 Broken Authentication |
| Error storm / ID enumeration | API1 BOLA, API4 Unrestricted Resource Consumption |
| Mass assignment | API3 Broken Object Property Level Authorization |
| Oversized payload / JSON bomb / huge array | API4 Unrestricted Resource Consumption |
| Path traversal / SQLi query | API8 Security Misconfiguration / injection |
| Header stuffing, unusual method | API8, API9 Improper Inventory Management |

## 7. Key references

1. F. T. Liu, K. M. Ting, Z.-H. Zhou. *Isolation Forest.* ICDM 2008.
2. F. Pedregosa et al. *Scikit-learn: Machine Learning in Python.* JMLR 2011.
3. A. Lazarevic, V. Kumar. *Feature Bagging for Outlier Detection.* KDD 2005.
4. F. Leveni et al. *Online Isolation Forest.* ICML 2024.
5. Envoy Proxy documentation — route mirroring policies.
6. NGINX `ngx_http_mirror_module` documentation.
7. OWASP API Security Top 10 (2023).
8. Wallarm API ThreatStats 2026; Akamai API Security Impact Study 2026; Salt
   Security State of API Security 2025; Cloudflare API Security report.
