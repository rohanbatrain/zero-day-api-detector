/* Zero-Day API Detector — dashboard app (no dependencies). */
"use strict";

const $ = (id) => document.getElementById(id);
const MAX_EVENTS = 500;
const MAX_ROWS = 300;

const state = {
  events: [],
  alerts: [],
  seq: 0,
  filter: "all",
  search: "",
  paused: false,
  model: null,
  health: null,
  stats: null,
  attackTypes: [],
  source: null,
  pollTimer: null,
  metaTimer: null,
  alertsTimer: null,
  lastMetaAt: 0,
};

/* ---------------- helpers ---------------- */

const API_KEY_STORAGE = "zeroDayAdminApiKey";

function apiKey() {
  try {
    return sessionStorage.getItem(API_KEY_STORAGE) || "";
  } catch (error) {
    return "";
  }
}

function postHeaders() {
  const headers = { "Content-Type": "application/json" };
  const key = apiKey();
  if (key) headers["X-API-Key"] = key;
  return headers;
}

async function apiGet(path) {
  const response = await fetch(path, { headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error(`${path} -> HTTP ${response.status}`);
  return response.json();
}

async function apiPost(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: postHeaders(),
    body: JSON.stringify(body || {}),
  });
  if (!response.ok) throw new Error(`${path} -> HTTP ${response.status}`);
  return response.json();
}

function configureApiKey() {
  let current = "";
  try {
    current = sessionStorage.getItem(API_KEY_STORAGE) || "";
  } catch (error) {
    current = "";
  }
  const next = window.prompt(
    "Admin API key (stored only in this browser tab). Leave blank to clear:",
    current,
  );
  if (next === null) return;
  try {
    if (next.trim()) sessionStorage.setItem(API_KEY_STORAGE, next.trim());
    else sessionStorage.removeItem(API_KEY_STORAGE);
  } catch (error) {
    toast("This browser blocked session storage.", "error");
    return;
  }
  toast(next.trim() ? "Admin API key set for this tab." : "Admin API key cleared.");
}


function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function fmtTime(ts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
}

function fmtRel(ts) {
  if (!ts) return "—";
  const seconds = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  return `${Math.round(seconds / 3600)}h ago`;
}

function fmtScore(value) {
  return typeof value === "number" ? value.toFixed(4) : "—";
}

function fmtBytes(value) {
  if (!value) return "0 B";
  if (value < 1024) return `${value} B`;
  if (value < 1048576) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / 1048576).toFixed(1)} MB`;
}

function toast(message, kind) {
  const node = document.createElement("div");
  node.className = `toast${kind === "error" ? " toast-error" : ""}`;
  node.textContent = message;
  $("toasts").appendChild(node);
  setTimeout(() => node.remove(), 3200);
}

function throttle(fn, ms) {
  let last = 0;
  let timer = null;
  return (...args) => {
    const now = Date.now();
    if (now - last >= ms) {
      last = now;
      fn(...args);
    } else if (!timer) {
      timer = setTimeout(() => {
        timer = null;
        last = Date.now();
        fn(...args);
      }, ms - (now - last));
    }
  };
}

/* ---------------- events ---------------- */

function pushEvents(incoming) {
  if (!incoming || incoming.length === 0) return;
  for (const event of incoming) {
    if (event.seq <= state.seq) continue;
    state.seq = event.seq;
    state.events.push(event);
  }
  if (state.events.length > MAX_EVENTS) state.events.splice(0, state.events.length - MAX_EVENTS);
  if (!state.paused) {
    renderFeed();
    drawCharts();
    renderKpis();
  }
}

function connectStream() {
  if (!window.EventSource) return startPolling();
  try {
    state.source = new EventSource("/events/stream");
  } catch (error) {
    return startPolling();
  }
  state.source.onmessage = (message) => {
    try {
      pushEvents([JSON.parse(message.data)]);
    } catch (error) {
      /* ignore malformed frame */
    }
  };
  state.source.onerror = () => {
    if (state.source) state.source.close();
    state.source = null;
    startPolling();
  };
}

function startPolling() {
  if (state.pollTimer) return;
  state.pollTimer = setInterval(async () => {
    try {
      const data = await apiGet(`/recent?after=${state.seq}&limit=200`);
      pushEvents(data.events);
    } catch (error) {
      /* keep trying */
    }
  }, 2000);
}

/* ---------------- rendering: KPIs ---------------- */

function renderKpis() {
  const stats = state.stats;
  if (stats) {
    $("kpi-scored").textContent = Number(stats.scored).toLocaleString();
    $("kpi-anomalies").textContent = Number(stats.anomalies).toLocaleString();
    $("kpi-alerts").textContent = Number(stats.alerts_sent).toLocaleString();
    $("kpi-suppressed").textContent = Number(stats.alerts_suppressed).toLocaleString();
    const rate = stats.scored ? (stats.anomalies / stats.scored) * 100 : 0;
    $("kpi-rate").textContent = `${rate.toFixed(2)}%`;
  }
  const scores = state.events.slice(-300).map((event) => event.score).filter(Number.isFinite);
  $("kpi-mean").textContent = scores.length
    ? (scores.reduce((sum, value) => sum + value, 0) / scores.length).toFixed(4)
    : "—";
}

/* ---------------- rendering: feed ---------------- */

function eventMatches(event) {
  if (state.filter === "anomaly" && !event.is_anomaly) return false;
  if (state.search && !String(event.path).toLowerCase().includes(state.search)) return false;
  return true;
}

function triggerTag(trigger) {
  if (!trigger) return '<span class="tag">—</span>';
  const isIf = trigger.type === "isolation_forest";
  const label = isIf ? `IF · ${trigger.signal}` : `tail · ${trigger.signal}`;
  return `<span class="tag ${isIf ? "tag-if" : "tag-uni"}">${escapeHtml(label)}</span>`;
}

function renderFeed() {
  const rows = state.events.filter(eventMatches).slice(-MAX_ROWS).reverse();
  const body = $("feed-body");
  body.innerHTML = rows
    .map(
      (event) => `
      <tr class="${event.is_anomaly ? "row-anomaly" : ""}" data-seq="${event.seq}">
        <td class="cell-time" title="${escapeHtml(fmtTime(event.timestamp))}">${escapeHtml(fmtTime(event.timestamp))}</td>
        <td><span class="method method-${escapeHtml(event.method)}">${escapeHtml(event.method)}</span></td>
        <td title="${escapeHtml(event.path)}">${escapeHtml(event.path)}</td>
        <td class="mono" title="${escapeHtml(event.client_ip_hash)}">${escapeHtml(String(event.client_ip_hash || "").slice(0, 10))}</td>
        <td class="num">
          <span class="score-bar"><i style="width:${Math.min(100, Math.round(event.score * 100))}%"></i></span>
          <span class="score-num">${fmtScore(event.score)}</span>
        </td>
        <td class="num">${event.percentile != null ? event.percentile.toFixed(1) : "—"}</td>
        <td>${triggerTag(event.trigger)}</td>
        <td title="${escapeHtml((event.top_features && event.top_features[0] && event.top_features[0].feature) || "")}">${escapeHtml((event.top_features && event.top_features[0] && event.top_features[0].feature) || "—")}</td>
      </tr>`
    )
    .join("");
  $("feed-empty").hidden = state.events.length > 0;
  $("feed-count").textContent = `${rows.length}/${state.events.length} shown`;
}

/* ---------------- rendering: charts ---------------- */

function fitCanvas(canvas) {
  const ratio = window.devicePixelRatio || 1;
  const width = canvas.clientWidth;
  const height = Number(canvas.getAttribute("height")) || 220;
  if (canvas.width !== Math.floor(width * ratio) || canvas.height !== Math.floor(height * ratio)) {
    canvas.width = Math.floor(width * ratio);
    canvas.height = Math.floor(height * ratio);
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  return { ctx, width, height };
}

function drawTimeline() {
  const canvas = $("timeline");
  if (!canvas.clientWidth) return;
  const { ctx, width, height } = fitCanvas(canvas);
  const events = state.events.slice(-150);
  const pad = { left: 38, right: 12, top: 12, bottom: 24 };

  ctx.clearRect(0, 0, width, height);
  ctx.strokeStyle = "rgba(142,160,196,.18)";
  ctx.fillStyle = "rgba(142,160,196,.75)";
  ctx.font = "10px ui-monospace, monospace";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i += 1) {
    const y = pad.top + ((height - pad.top - pad.bottom) * i) / 4;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
    ctx.fillText((1 - i / 4).toFixed(2), 6, y + 3);
  }
  if (events.length === 0) {
    $("timeline-meta").textContent = "waiting for traffic…";
    return;
  }
  const threshold = events[events.length - 1].threshold || 0.99;
  const x = (index) => pad.left + ((width - pad.left - pad.right) * index) / Math.max(events.length - 1, 1);
  const y = (score) => pad.top + (height - pad.top - pad.bottom) * (1 - Math.max(0, Math.min(1, score)));

  ctx.strokeStyle = "rgba(251,191,36,.8)";
  ctx.setLineDash([6, 4]);
  ctx.beginPath();
  ctx.moveTo(pad.left, y(threshold));
  ctx.lineTo(width - pad.right, y(threshold));
  ctx.stroke();
  ctx.setLineDash([]);

  ctx.strokeStyle = "rgba(56,189,248,.65)";
  ctx.lineWidth = 1.6;
  ctx.beginPath();
  events.forEach((event, index) => {
    const px = x(index);
    const py = y(event.score);
    if (index === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  });
  ctx.stroke();

  events.forEach((event, index) => {
    if (!event.is_anomaly) return;
    ctx.fillStyle = "#f87171";
    ctx.beginPath();
    ctx.arc(x(index), y(event.score), 3.4, 0, Math.PI * 2);
    ctx.fill();
  });
  $("timeline-meta").textContent = `last ${events.length} events · threshold ${threshold.toFixed(4)}`;
}

function drawHistogram() {
  const canvas = $("histogram");
  if (!canvas.clientWidth) return;
  const { ctx, width, height } = fitCanvas(canvas);
  const events = state.events.slice(-500);
  const pad = { left: 38, right: 12, top: 12, bottom: 24 };
  ctx.clearRect(0, 0, width, height);
  if (events.length < 5) {
    $("histogram-meta").textContent = "not enough data yet";
    return;
  }
  const bins = 24;
  const countsNormal = new Array(bins).fill(0);
  const countsAnomaly = new Array(bins).fill(0);
  for (const event of events) {
    const index = Math.max(0, Math.min(bins - 1, Math.floor(event.score * bins)));
    if (event.is_anomaly) countsAnomaly[index] += 1;
    else countsNormal[index] += 1;
  }
  const maxCount = Math.max(...countsNormal.map((value, index) => value + countsAnomaly[index]), 1);
  const plotWidth = width - pad.left - pad.right;
  const plotHeight = height - pad.top - pad.bottom;
  const barWidth = plotWidth / bins;

  ctx.strokeStyle = "rgba(142,160,196,.18)";
  ctx.fillStyle = "rgba(142,160,196,.75)";
  ctx.font = "10px ui-monospace, monospace";
  for (let i = 0; i <= 3; i += 1) {
    const y = pad.top + (plotHeight * i) / 3;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
    ctx.fillText(String(Math.round(maxCount * (1 - i / 3))), 6, y + 3);
  }
  countsNormal.forEach((count, index) => {
    const barHeight = (count / maxCount) * plotHeight;
    const anomalyHeight = (countsAnomaly[index] / maxCount) * plotHeight;
    const x = pad.left + index * barWidth + 1;
    ctx.fillStyle = "rgba(56,189,248,.75)";
    ctx.fillRect(x, pad.top + plotHeight - barHeight, barWidth - 2, barHeight);
    if (anomalyHeight > 0) {
      ctx.fillStyle = "rgba(248,113,113,.9)";
      ctx.fillRect(x, pad.top + plotHeight - barHeight - anomalyHeight, barWidth - 2, anomalyHeight);
    }
  });
  const threshold = events[events.length - 1].threshold || 0.99;
  const tx = pad.left + Math.min(1, threshold) * plotWidth;
  ctx.strokeStyle = "rgba(251,191,36,.9)";
  ctx.setLineDash([5, 4]);
  ctx.beginPath();
  ctx.moveTo(tx, pad.top);
  ctx.lineTo(tx, pad.top + plotHeight);
  ctx.stroke();
  ctx.setLineDash([]);
  $("histogram-meta").textContent = `${events.length} recent events · ${bins} bins`;
}

const drawCharts = throttle(() => {
  drawTimeline();
  drawHistogram();
}, 400);

/* ---------------- detail drawer ---------------- */

function openDrawer(event) {
  $("drawer-title").textContent = `${event.method} ${event.path}`;
  const components = event.components || {};
  const groupRanks = components.isolation_forest || {};
  const tailRanks = components.univariate || {};
  const drivers = event.top_features || [];
  const bars = (entries, cls) =>
    entries
      .map(
        ([name, value]) => `
        <div class="bar-row ${cls}">
          <span>${escapeHtml(name)}</span>
          <span class="bar"><i style="width:${Math.round(Math.max(0, Math.min(1, value)) * 100)}%"></i></span>
          <span>${(value * 100).toFixed(1)}%</span>
        </div>`
      )
      .join("");

  $("drawer-body").innerHTML = `
    <h3>Verdict</h3>
    <div class="mini-grid">
      <div><span>Score</span><strong>${fmtScore(event.score)}</strong></div>
      <div><span>Threshold</span><strong>${fmtScore(event.threshold)}</strong></div>
      <div><span>Percentile</span><strong>${event.percentile != null ? event.percentile.toFixed(2) : "—"}</strong></div>
      <div><span>Decision</span><strong>${event.is_anomaly ? "ANOMALY" : "normal"}</strong></div>
      <div><span>Trigger</span><strong>${escapeHtml(event.trigger ? `${event.trigger.type} / ${event.trigger.signal}` : "—")}</strong></div>
      <div><span>Context source</span><strong>${escapeHtml(event.context_source || "—")}</strong></div>
      <div><span>Latency</span><strong>${event.latency_ms != null ? `${event.latency_ms.toFixed(2)} ms` : "—"}</strong></div>
      <div><span>Body size</span><strong>${fmtBytes(event.body_bytes)}</strong></div>
      <div><span>Client (hashed)</span><strong class="mono">${escapeHtml(event.client_ip_hash || "—")}</strong></div>
      <div><span>Request id</span><strong class="mono">${escapeHtml(String(event.request_id || "").slice(0, 12))}</strong></div>
    </div>

    <h3>Isolation Forest group ranks</h3>
    ${Object.keys(groupRanks).length ? bars(Object.entries(groupRanks), event.trigger && event.trigger.signal === "body" ? "danger" : "") : '<p class="muted">no data</p>'}

    <h3>Univariate tail ranks</h3>
    ${Object.keys(tailRanks).length ? bars(Object.entries(tailRanks), "danger") : '<p class="muted">no data</p>'}

    <h3>Deviation drivers</h3>
    <table class="feed">
      <thead><tr><th>Feature</th><th class="num">Value</th><th class="num">Baseline</th><th class="num">z-score</th></tr></thead>
      <tbody>
        ${drivers
          .map(
            (driver) => `<tr>
              <td class="mono">${escapeHtml(driver.feature)}</td>
              <td class="num">${driver.value}</td>
              <td class="num">${driver.baseline_mean}</td>
              <td class="num">${driver.z_score}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>

    <h3>Raw event</h3>
    <pre class="json">${escapeHtml(JSON.stringify(event, null, 2))}</pre>
  `;
  $("drawer").classList.add("open");
  $("drawer").setAttribute("aria-hidden", "false");
  $("drawer-scrim").hidden = false;
}

function closeDrawer() {
  $("drawer").classList.remove("open");
  $("drawer").setAttribute("aria-hidden", "true");
  $("drawer-scrim").hidden = true;
}

/* ---------------- test bench ---------------- */

function renderDemoResult(data) {
  const result = data.result;
  const verdict = result.is_anomaly ? "anomaly" : "normal";
  const label = data.ground_truth === "attack" ? `attack · ${data.attack_type || "unknown"}` : "normal traffic";
  $("demo-result").className = `bench-result verdict-${verdict}`;
  $("demo-result").innerHTML = `
    <h4>
      <span class="verdict-pill ${verdict}">${verdict}</span>
      &nbsp;${escapeHtml(label)}
    </h4>
    <div class="mini-grid">
      <div><span>Score</span><strong>${fmtScore(result.score)}</strong></div>
      <div><span>Threshold</span><strong>${fmtScore(result.threshold)}</strong></div>
      <div><span>Percentile</span><strong>${result.percentile != null ? result.percentile.toFixed(2) : "—"}</strong></div>
      <div><span>Trigger</span><strong>${escapeHtml(result.trigger.type)} / ${escapeHtml(result.trigger.signal)}</strong></div>
      <div><span>Latency</span><strong>${result.latency_ms.toFixed(2)} ms</strong></div>
      <div><span>Context</span><strong>${escapeHtml(result.context_source)}</strong></div>
    </div>
    <p class="muted" style="margin:8px 0 4px">Top driver:
      <strong>${escapeHtml((result.top_features[0] && result.top_features[0].feature) || "—")}</strong>
      (z=${(result.top_features[0] && result.top_features[0].z_score) || "—"})
    </p>
    <p class="muted mono" style="margin:0">${escapeHtml(result.request_id)}</p>
  `;
}

function renderBurstResult(data) {
  const flagged = data.flagged || 0;
  const verdict = flagged > 0 ? "anomaly" : "normal";
  $("demo-result").className = `bench-result verdict-${verdict}`;
  $("demo-result").innerHTML = `
    <h4><span class="verdict-pill ${verdict}">burst</span>&nbsp;${data.sent} requests from one IP</h4>
    <div class="mini-grid">
      <div><span>Flagged</span><strong>${flagged}</strong></div>
      <div><span>Anomaly rate</span><strong>${(data.anomaly_rate * 100).toFixed(1)}%</strong></div>
      <div><span>Mean score</span><strong>${fmtScore(data.mean_score)}</strong></div>
      <div><span>First → last</span><strong>${fmtScore(data.first_score)} → ${fmtScore(data.last_score)}</strong></div>
      <div><span>Elapsed</span><strong>${data.elapsed_ms.toFixed(0)} ms</strong></div>
      <div><span>Last trigger</span><strong>${data.sample ? `${data.sample.trigger.type} / ${data.sample.trigger.signal}` : "—"}</strong></div>
    </div>
  `;
}

async function loadAttackTypes() {
  try {
    const data = await apiGet("/demo/attack-types");
    state.attackTypes = data.attack_types || [];
    $("demo-attack").innerHTML = state.attackTypes
      .map((name) => `<option value="${escapeHtml(name)}">${escapeHtml(name.replaceAll("_", " "))}</option>`)
      .join("");
  } catch (error) {
    toast("Could not load attack catalogue", "error");
  }
}

async function sendOne() {
  const kind = $("demo-kind").value;
  const attackType = kind === "attack" ? $("demo-attack").value : null;
  $("demo-send").disabled = true;
  try {
    const data = await apiPost("/demo/generate", {
      kind,
      attack_type: attackType,
      context: $("demo-context").checked,
    });
    renderDemoResult(data);
    toast(data.result.is_anomaly ? "Anomaly detected and scored" : "Scored as normal");
  } catch (error) {
    toast(`Demo request failed: ${error.message}`, "error");
  } finally {
    $("demo-send").disabled = false;
  }
}

async function sendBurst() {
  const kind = $("demo-kind").value;
  const attackType = kind === "attack" ? $("demo-attack").value : null;
  $("demo-burst").disabled = true;
  try {
    const data = await apiPost("/demo/burst", { kind, attack_type: attackType, count: 30 });
    renderBurstResult(data);
    toast(`Burst complete: ${data.flagged}/${data.sent} flagged`);
  } catch (error) {
    toast(`Burst failed: ${error.message}`, "error");
  } finally {
    $("demo-burst").disabled = false;
  }
}

/* ---------------- meta: stats / health / model / alerts ---------------- */

async function refreshMeta() {
  try {
    const [stats, health, model] = await Promise.all([apiGet("/stats"), apiGet("/health"), apiGet("/model")]);
    state.stats = stats;
    state.health = health;
    state.model = model;

    const online = health.status === "ok";
    $("status-dot").className = `dot ${online ? "dot-ok" : "dot-warn"}`;
    $("status-label").textContent = online ? "Operational" : "Degraded";
    $("status-sub").textContent = `model ${state.model.model_trained_at ? state.model.model_trained_at.slice(0, 19).replace("T", " ") : "unknown"}`;

    const bootstrap = health.bootstrap_mode;
    $("mode-badge").className = `badge ${bootstrap ? "badge-warn" : "badge-ok"}`;
    $("mode-badge").textContent = bootstrap ? "shadow mode" : "active";
    $("toggle-mode").textContent = bootstrap ? "Exit shadow mode" : "Enter shadow mode";

    $("store-badge").className = "badge badge-muted";
    $("store-badge").textContent = `store: ${health.state_store}`;

    $("model-trained").textContent = health.model_trained_at
      ? health.model_trained_at.slice(0, 19).replace("T", " ")
      : "—";
    $("model-threshold").textContent = typeof state.model.threshold === "number" ? state.model.threshold.toFixed(6) : "—";
    $("model-features").textContent = state.model.n_features ? `${state.model.n_features} features` : "—";
    $("model-store").textContent = health.state_store;
    $("model-uptime").textContent = `${Math.round(health.uptime_seconds)}s`;
    $("model-path").textContent = health.model_path || "—";
    $("model-tag").textContent = `v${state.model.artifact_version || 3}`;
    $("footer-updated").textContent = `updated ${new Date().toLocaleTimeString([], { hour12: false })}`;

    $("kpi-anomalies").textContent = Number(stats.anomalies).toLocaleString();
    $("kpi-scored").textContent = Number(stats.scored).toLocaleString();
    $("kpi-alerts").textContent = Number(stats.alerts_sent).toLocaleString();
    $("kpi-suppressed").textContent = Number(stats.alerts_suppressed).toLocaleString();
    const rate = stats.scored ? (stats.anomalies / stats.scored) * 100 : 0;
    $("kpi-rate").textContent = `${rate.toFixed(2)}%`;
  } catch (error) {
    $("status-dot").className = "dot dot-bad";
    $("status-label").textContent = "Unreachable";
    $("status-sub").textContent = error.message;
  }
}

async function refreshAlerts() {
  try {
    const data = await apiGet("/alerts?limit=40");
    state.alerts = data.alerts || [];
    $("alerts-count").textContent = `${state.alerts.length}`;
    $("alerts-empty").hidden = state.alerts.length > 0;
    $("alerts-list").innerHTML = state.alerts
      .map(
        (alert) => `
        <li class="${alert.status !== "sent" ? "sev-suppressed" : ""}">
          <div class="alert-head">
            <strong>${escapeHtml(alert.trigger ? `${alert.trigger.type}/${alert.trigger.signal}` : "anomaly")}</strong>
            <span class="muted">${escapeHtml(fmtRel(alert.timestamp ? Date.parse(alert.timestamp) / 1000 : null))}</span>
          </div>
          <div class="alert-meta">${escapeHtml(alert.method || "?")} ${escapeHtml(alert.path || "")}</div>
          <div class="alert-meta">score ${fmtScore(alert.score)} · p${alert.percentile != null ? alert.percentile.toFixed(1) : "—"} · ${escapeHtml(alert.status)}</div>
        </li>`
      )
      .join("");
  } catch (error) {
    /* alerts panel is best-effort */
  }
}

async function toggleMode() {
  const current = state.health ? state.health.bootstrap_mode : false;
  try {
    const data = await apiPost("/admin/mode", { bootstrap: !current });
    toast(`Shadow mode ${data.bootstrap_mode ? "enabled" : "disabled"}`);
    await refreshMeta();
  } catch (error) {
    toast(`Could not change mode: ${error.message}`, "error");
  }
}

function togglePause() {
  state.paused = !state.paused;
  $("toggle-pause").textContent = state.paused ? "Resume feed" : "Pause feed";
  if (!state.paused) {
    renderFeed();
    drawCharts();
  }
}

/* ---------------- wiring ---------------- */

function wire() {
  $("toggle-pause").addEventListener("click", togglePause);
  $("toggle-mode").addEventListener("click", toggleMode);
  $("api-key").addEventListener("click", configureApiKey);
  $("demo-send").addEventListener("click", sendOne);
  $("demo-burst").addEventListener("click", sendBurst);
  $("drawer-close").addEventListener("click", closeDrawer);
  $("drawer-scrim").addEventListener("click", closeDrawer);
  $("feed-body").addEventListener("click", (clickEvent) => {
    const row = clickEvent.target.closest("tr[data-seq]");
    if (!row) return;
    const event = state.events.find((candidate) => candidate.seq === Number(row.dataset.seq));
    if (event) openDrawer(event);
  });
  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll(".chip").forEach((other) => other.classList.remove("chip-active"));
      chip.classList.add("chip-active");
      state.filter = chip.dataset.filter;
      renderFeed();
    });
  });
  $("feed-search").addEventListener("input", (inputEvent) => {
    state.search = inputEvent.target.value.trim().toLowerCase();
    renderFeed();
  });
  document.addEventListener("keydown", (keyEvent) => {
    if (["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName)) return;
    if (keyEvent.key === "Escape") closeDrawer();
    if (keyEvent.key === "p") togglePause();
    if (keyEvent.key === "n") {
      $("demo-kind").value = "normal";
      sendOne();
    }
    if (keyEvent.key === "a") {
      $("demo-kind").value = "attack";
      sendOne();
    }
  });
  window.addEventListener("resize", drawCharts);
}

async function boot() {
  wire();
  await Promise.all([refreshMeta(), loadAttackTypes(), refreshAlerts()]);
  connectStream();
  state.metaTimer = setInterval(refreshMeta, 3000);
  state.alertsTimer = setInterval(refreshAlerts, 5000);
  try {
    const data = await apiGet("/recent?limit=200");
    pushEvents(data.events);
  } catch (error) {
    /* stream/polling will populate the feed */
  }
}

document.addEventListener("DOMContentLoaded", boot);
