/* Headless DOM integration test for dashboard/app.js (jsdom). */
"use strict";

const fs = require("fs");
const path = require("path");
const { JSDOM } = require("jsdom");

const REPO = path.resolve(__dirname, "..", "..");
const html = fs.readFileSync(path.join(REPO, "dashboard/index.html"), "utf8");
const script = fs.readFileSync(path.join(REPO, "dashboard/app.js"), "utf8");

const event = {
  seq: 1,
  request_id: "req-0001",
  timestamp: Date.now() / 1000,
  method: "POST",
  path: "/api/v1/orders",
  client_ip_hash: "abcdef0123456789",
  status_code: null,
  body_bytes: 4096,
  score: 1.0,
  threshold: 0.99835,
  percentile: 100,
  is_anomaly: true,
  trigger: { type: "isolation_forest", signal: "body" },
  components: { isolation_forest: { body: 1.0, url: 0.5 }, univariate: { json_depth: 1.0 } },
  top_features: [{ feature: "json_depth", value: 40, baseline_mean: 0.4, z_score: 99.2 }],
  context_source: "override",
  latency_ms: 2.31,
  bootstrap_mode: false,
};

const responses = {
  "/stats": { scored: 42, anomalies: 3, alerts_sent: 1, alerts_suppressed: 2, state_store: "memory", window_seconds: 60, bootstrap_mode: false, events_buffered: 1 },
  "/health": { status: "ok", model_loaded: true, model_trained_at: "2026-09-18T10:47:24Z", model_path: "models/isolation_forest.pkl", state_store: "memory", bootstrap_mode: false, uptime_seconds: 123 },
  "/model": { model_loaded: true, model_path: "models/isolation_forest.pkl", model_trained_at: "2026-09-18T10:47:24Z", threshold: 0.99835, n_features: 38, artifact_version: 3 },
  "/demo/attack-types": { attack_types: ["deep_nesting", "header_stuffing"], normal: "normal" },
  "/alerts": { alerts: [{ seq: 1, timestamp: new Date().toISOString(), status: "sent", score: 1.0, percentile: 100, trigger: { type: "univariate", signal: "num_headers" }, method: "GET", path: "/api/v1/products", client_ip_hash: "abc" }] },
  "/recent": { events: [event] },
};

let posted = [];
async function fakeFetch(url, options) {
  if (options && options.method === "POST") {
    posted.push(url);
    if (url.startsWith("/admin/mode")) return ok({ bootstrap_mode: true, override: true, source: "override" });
    if (url.startsWith("/demo/burst")) {
      return ok({ sent: 30, flagged: 30, anomaly_rate: 1.0, mean_score: 1.0, first_score: 1.0, last_score: 1.0, elapsed_ms: 900, sample: event });
    }
    return ok({ ground_truth: "attack", attack_type: "deep_nesting", request: {}, result: { ...event, context_source: "override" } });
  }
  const path = url.split("?")[0];
  return ok(responses[path] || {});
}
function ok(data) {
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(data) });
}

const dom = new JSDOM(html, { url: "http://localhost:8000/ui", runScripts: "outside-only", pretendToBeVisual: true });
const { window } = dom;
window.fetch = fakeFetch;

class FakeEventSource {
  constructor() { window.__es = this; }
  close() { this.closed = true; }
}
window.EventSource = FakeEventSource;

const failures = [];
function check(name, condition, detail) {
  if (condition) console.log(`PASS  ${name}`);
  else { failures.push(name); console.log(`FAIL  ${name}${detail ? ` — ${detail}` : ""}`); }
}

(async () => {
  window.eval(script);
  window.document.dispatchEvent(new window.Event("DOMContentLoaded"));
  await new Promise((resolve) => setTimeout(resolve, 250));

  const doc = window.document;
  check("stats KPI rendered", doc.getElementById("kpi-scored").textContent === "42", doc.getElementById("kpi-scored").textContent);
  check("anomaly KPI rendered", doc.getElementById("kpi-anomalies").textContent === "3");
  check("health status operational", doc.getElementById("status-label").textContent === "Operational");
  check("threshold rendered", doc.getElementById("model-threshold").textContent === "0.998350");
  check("model path rendered", doc.getElementById("model-path").textContent.includes("isolation_forest.pkl"));
  check("attack types loaded", doc.getElementById("demo-attack").options.length === 2);
  check("alert log rendered", doc.querySelectorAll("#alerts-list li").length === 1);
  check("feed rendered seeded event", doc.querySelectorAll("#feed-body tr").length >= 1);
  check("anomaly row highlighted", !!doc.querySelector("#feed-body tr.row-anomaly"));
  check("trigger tag rendered", (doc.querySelector("#feed-body .tag") || {}).textContent?.includes("IF"));

  // live SSE push
  const fresh = { ...event, seq: 2, request_id: "req-0002", is_anomaly: false, score: 0.91, trigger: { type: "univariate", signal: "req_per_min" }, path: "/api/v1/products" };
  window.__es.onmessage({ data: JSON.stringify(fresh) });
  await new Promise((resolve) => setTimeout(resolve, 60));
  check("SSE event appended to feed", doc.querySelectorAll("#feed-body tr").length === 2);

  // drawer
  doc.querySelector("#feed-body tr.row-anomaly").dispatchEvent(new window.MouseEvent("click", { bubbles: true }));
  await new Promise((resolve) => setTimeout(resolve, 40));
  check("drawer opens", doc.getElementById("drawer").classList.contains("open"));
  check("drawer shows drivers", doc.getElementById("drawer-body").textContent.includes("json_depth"));
  doc.getElementById("drawer-close").dispatchEvent(new window.MouseEvent("click", { bubbles: true }));
  check("drawer closes", !doc.getElementById("drawer").classList.contains("open"));

  // filters
  doc.querySelector('.chip[data-filter="anomaly"]').dispatchEvent(new window.MouseEvent("click", { bubbles: true }));
  await new Promise((resolve) => setTimeout(resolve, 40));
  check("anomaly filter applied", doc.querySelectorAll("#feed-body tr").length === 1);
  doc.querySelector('.chip[data-filter="all"]').dispatchEvent(new window.MouseEvent("click", { bubbles: true }));

  // test bench
  doc.getElementById("demo-send").dispatchEvent(new window.MouseEvent("click", { bubbles: true }));
  await new Promise((resolve) => setTimeout(resolve, 120));
  check("demo generate called", posted.some((url) => url.startsWith("/demo/generate")));
  check("bench verdict rendered", doc.getElementById("demo-result").textContent.includes("anomaly"));
  check("bench driver rendered", doc.getElementById("demo-result").textContent.includes("json_depth"));

  doc.getElementById("demo-burst").dispatchEvent(new window.MouseEvent("click", { bubbles: true }));
  await new Promise((resolve) => setTimeout(resolve, 120));
  check("burst result rendered", doc.getElementById("demo-result").textContent.includes("30 requests"));

  // shadow toggle
  doc.getElementById("toggle-mode").dispatchEvent(new window.MouseEvent("click", { bubbles: true }));
  await new Promise((resolve) => setTimeout(resolve, 80));
  check("admin mode called", posted.some((url) => url.startsWith("/admin/mode")));

  console.log(failures.length === 0 ? "\nALL UI CHECKS PASSED" : `\n${failures.length} UI CHECKS FAILED: ${failures.join(", ")}`);
  process.exit(failures.length === 0 ? 0 : 1);
})().catch((error) => {
  console.error("UI test crashed:", error);
  process.exit(1);
});
