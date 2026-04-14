/* ============================================================
   FL 5G Dashboard — script.js
   Real-time WebSocket | Chart.js | REST API integration
   ============================================================ */

"use strict";

const API = "http://localhost:8000";
const WS_URL = "ws://localhost:8000/ws";

// ── State ─────────────────────────────────────────────────────────
const state = {
  ws: null,
  wsRetries: 0,
  maxRetries: 10,
  charts: {},
  accuracyData: [],
  lossData:     [],
  labels:       [],
  clientContribData: {},
  anomalyTimeline: [],
  telemetryInterval: null,
  statusInterval: null,
  registeredClientId: null,
  registeredToken: null,
};

// ── DOM helpers ───────────────────────────────────────────────────
const $  = (sel, ctx = document) => ctx.querySelector(sel);
const $$ = (sel, ctx = document) => [...ctx.querySelectorAll(sel)];

// ── On load ───────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  initNav();
  initCharts();
  connectWebSocket();
  startPolling();
  renderApiExplorer();
  startTelemetrySimulation();
});

// ── Navigation ────────────────────────────────────────────────────
function initNav() {
  $$(".nav-item").forEach(item => {
    item.addEventListener("click", () => {
      const target = item.dataset.page;
      if (!target) return;
      $$(".nav-item").forEach(n => n.classList.remove("active"));
      item.classList.add("active");
      $$(".page").forEach(p => p.classList.remove("active"));
      const pg = $(`#page-${target}`);
      if (pg) pg.classList.add("active");
    });
  });
}

// ── WebSocket ─────────────────────────────────────────────────────
function connectWebSocket() {
  setWsStatus("connecting");
  try {
    state.ws = new WebSocket(WS_URL);
  } catch (e) {
    setWsStatus("disconnected");
    scheduleReconnect();
    return;
  }

  state.ws.onopen = () => {
    setWsStatus("connected");
    state.wsRetries = 0;
    addLog("info", "🔗", "WebSocket connected to FL server", "System");
    // heartbeat
    setInterval(() => {
      if (state.ws && state.ws.readyState === WebSocket.OPEN) {
        state.ws.send("ping");
      }
    }, 25000);
  };

  state.ws.onmessage = (e) => {
    try {
      const msg = JSON.parse(e.data);
      handleWsMessage(msg);
    } catch (_) {}
  };

  state.ws.onclose = () => {
    setWsStatus("disconnected");
    scheduleReconnect();
  };

  state.ws.onerror = () => {
    setWsStatus("disconnected");
  };
}

function scheduleReconnect() {
  if (state.wsRetries >= state.maxRetries) return;
  state.wsRetries++;
  const delay = Math.min(2000 * state.wsRetries, 15000);
  setTimeout(connectWebSocket, delay);
}

function setWsStatus(status) {
  const el = $("#ws-indicator");
  if (!el) return;
  el.className = `ws-indicator ${status}`;
  const dot = status === "connected" ? "🟢" : status === "connecting" ? "🟡" : "🔴";
  el.innerHTML = `${dot} WS ${status}`;
}

// ── WebSocket message handler ─────────────────────────────────────
function handleWsMessage(msg) {
  const { type, data, ts } = msg;

  switch (type) {
    case "connected":
      break;

    case "heartbeat":
    case "pong":
      break;

    case "client_training":
      handleClientTraining(data, ts);
      break;

    case "weight_submitted":
      addLog("info", "📤", `Client <strong>${data.client_id}</strong> submitted weights (${data.n_samples} samples)`, "FL Engine");
      updatePendingBadge();
      break;

    case "security_alert":
      handleSecurityAlert(data, ts);
      break;

    case "round_complete":
      handleRoundComplete(data, ts);
      break;

    default:
      break;
  }
}

function handleClientTraining(data, ts) {
  const icon = data.is_malicious ? "⚠️" : "📡";
  const type = data.is_malicious ? "warning" : "info";
  addLog(type, icon,
    `Client <strong>${data.name}</strong> [${data.region}] ${data.is_malicious ? "🚨 MALICIOUS — training locally" : "training locally"}`,
    "Edge Node"
  );

  // Update client contribution chart
  state.clientContribData[data.client_id] = (state.clientContribData[data.client_id] || 0) + 1;
  updateContribChart();

  // Update telemetry display
  if (data.telemetry) {
    updateTelemetryFromServer(data.telemetry, data.name, data.is_malicious);
  }
}

function handleSecurityAlert(data, ts) {
  addLog("danger", "🛡️",
    `<strong>ANOMALY DETECTED</strong> — Client ${data.client_id} rejected | Method: ${data.method}`,
    "Security"
  );
  toast("Security Alert", `Malicious update blocked from ${data.client_id}`, "error");

  // Update anomaly chart
  state.anomalyTimeline.push({
    label: shortTime(ts),
    value: 1,
  });
  if (state.anomalyTimeline.length > 20) state.anomalyTimeline.shift();
  updateAnomalyChart();

  // Flash red badge
  const badge = $("#alert-badge");
  if (badge) {
    badge.classList.add("show");
    const cur = parseInt(badge.textContent) || 0;
    badge.textContent = cur + 1;
  }

  // Update malicious counter
  fetchAndUpdateStatus();
}

function handleRoundComplete(data, ts) {
  const label = `R${data.round}`;
  state.labels.push(label);
  state.accuracyData.push((data.accuracy * 100).toFixed(2));
  state.lossData.push((data.loss * 100).toFixed(2));

  if (state.labels.length > 20) {
    state.labels.shift();
    state.accuracyData.shift();
    state.lossData.shift();
  }

  updateAccuracyChart();

  addLog("success", "✅",
    `Round <strong>${data.round}</strong> complete — Accuracy: ${(data.accuracy*100).toFixed(2)}% | Clean: ${data.clean_clients} | Rejected: ${data.rejected_clients} | Method: ${data.agg_method}`,
    "Aggregator"
  );

  // Update topbar
  $("#top-round").textContent = data.round;
  $("#top-acc").textContent = `${(data.accuracy*100).toFixed(1)}%`;

  toast("Round Complete", `Round ${data.round} — Accuracy ${(data.accuracy*100).toFixed(2)}%`, "success");

  fetchAndUpdateStatus();
}

// ── REST polling ──────────────────────────────────────────────────
function startPolling() {
  fetchAndUpdateStatus();
  state.statusInterval = setInterval(fetchAndUpdateStatus, 5000);
}

async function fetchAndUpdateStatus() {
  try {
    const res = await fetch(`${API}/status`);
    if (!res.ok) return;
    const d = await res.json();
    updateStatCards(d);
    updateRoundsTable(d.last_round);
  } catch (_) {}
}

function updateStatCards(d) {
  setText("#stat-total-clients", d.total_clients ?? 0);
  setText("#stat-active-clients", d.active_clients ?? 0);
  setText("#stat-malicious", d.malicious_clients ?? 0);
  setText("#stat-rounds", d.rounds_completed ?? 0);
  setText("#stat-events", d.security_events ?? 0);
  setText("#stat-pending", d.pending_weights ?? 0);

  if (d.global_model) {
    setText("#stat-model-ver", `v${d.global_model.version}`);
  }

  // Topbar
  setText("#top-clients", d.total_clients ?? 0);
  if (d.last_round) {
    setText("#top-acc", `${(d.last_round.accuracy * 100).toFixed(1)}%`);
    setText("#top-round", d.last_round.round);
  }
}

function updateRoundsTable(last) {
  // Trigger async round history fetch
  fetch(`${API}/rounds`).then(r => r.json()).then(d => {
    const tbody = $("#rounds-tbody");
    if (!tbody) return;
    tbody.innerHTML = "";
    const rows = (d.rounds || []).slice().reverse().slice(0, 10);
    rows.forEach(r => {
      const acc = (r.accuracy * 100).toFixed(2);
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td class="mono">${r.round}</td>
        <td>${r.total_clients}</td>
        <td class="mono" style="color:var(--green)">${r.clean_clients}</td>
        <td class="mono" style="color:var(--red-l)">${r.rejected_clients}</td>
        <td><span class="pill ${parseFloat(acc) > 85 ? 'pill-green' : parseFloat(acc) > 70 ? 'pill-blue' : 'pill-amber'}">${acc}%</span></td>
        <td class="pill pill-blue" style="font-size:10px">${r.agg_method}</td>
        <td class="mono" style="font-size:10px;color:var(--text-3)">${shortTime(r.ts)}</td>
      `;
      tbody.appendChild(tr);
    });
    if (rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state"><div class="empty-icon">⏳</div><p>Waiting for first round...</p></div></td></tr>`;
    }
  }).catch(() => {});
}

function updatePendingBadge() {
  fetch(`${API}/status`).then(r => r.json()).then(d => {
    setText("#stat-pending", d.pending_weights ?? 0);
  }).catch(() => {});
}

// ── Charts ────────────────────────────────────────────────────────
function initCharts() {
  Chart.defaults.color = "#64748b";
  Chart.defaults.borderColor = "rgba(255,255,255,0.05)";

  // Accuracy + Loss line chart
  state.charts.accuracy = new Chart($("#chart-accuracy"), {
    type: "line",
    data: {
      labels: state.labels,
      datasets: [
        {
          label: "Accuracy (%)",
          data: state.accuracyData,
          borderColor: "#3b82f6",
          backgroundColor: "rgba(59,130,246,0.08)",
          pointBackgroundColor: "#3b82f6",
          pointRadius: 3,
          tension: 0.4,
          fill: true,
        },
        {
          label: "Loss (%)",
          data: state.lossData,
          borderColor: "#ef4444",
          backgroundColor: "rgba(239,68,68,0.06)",
          pointBackgroundColor: "#ef4444",
          pointRadius: 3,
          tension: 0.4,
          fill: true,
        },
      ],
    },
    options: chartOpts("Accuracy / Loss per Round", "%"),
  });

  // Client contribution doughnut
  state.charts.contrib = new Chart($("#chart-contrib"), {
    type: "doughnut",
    data: {
      labels: [],
      datasets: [{
        data: [],
        backgroundColor: [
          "#3b82f6","#22c55e","#8b5cf6","#f59e0b","#06b6d4",
          "#ec4899","#14b8a6","#f97316","#84cc16","#a855f7",
        ],
        borderColor: "#0b1120",
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: {
        legend: { position: "right", labels: { font: { size: 11 }, padding: 10, boxWidth: 10 } },
        tooltip: { callbacks: { label: ctx => ` ${ctx.label}: ${ctx.raw} rounds` } },
      },
      cutout: "65%",
    },
  });

  // Anomaly timeline bar chart
  state.charts.anomaly = new Chart($("#chart-anomaly"), {
    type: "bar",
    data: {
      labels: [],
      datasets: [{
        label: "Anomalies",
        data: [],
        backgroundColor: "rgba(239,68,68,0.7)",
        borderColor: "#ef4444",
        borderWidth: 1,
        borderRadius: 4,
      }],
    },
    options: chartOpts("Anomaly Events Timeline"),
  });

  // Telemetry area chart
  state.charts.telem = new Chart($("#chart-telem"), {
    type: "line",
    data: {
      labels: Array.from({length:20}, (_,i) => `T-${19-i}`),
      datasets: [
        {
          label: "Latency (ms)",
          data: Array.from({length:20}, () => rand(10, 60)),
          borderColor: "#06b6d4",
          backgroundColor: "rgba(6,182,212,0.06)",
          tension: 0.4, fill: true, pointRadius: 1,
        },
        {
          label: "Jitter (ms)",
          data: Array.from({length:20}, () => rand(2, 18)),
          borderColor: "#8b5cf6",
          backgroundColor: "rgba(139,92,246,0.06)",
          tension: 0.4, fill: true, pointRadius: 1,
        },
        {
          label: "Packet Loss (%)",
          data: Array.from({length:20}, () => rand(0, 5)),
          borderColor: "#f59e0b",
          backgroundColor: "rgba(245,158,11,0.06)",
          tension: 0.4, fill: true, pointRadius: 1,
        },
      ],
    },
    options: chartOpts("Live 5G Telemetry"),
  });
}

function chartOpts(title, unit = "") {
  return {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: "index", intersect: false },
    plugins: {
      legend: { labels: { font: { size: 11 }, padding: 12, boxWidth: 10 } },
      tooltip: {
        backgroundColor: "rgba(10,15,28,0.95)",
        borderColor: "rgba(255,255,255,0.08)",
        borderWidth: 1,
        padding: 10,
      },
    },
    scales: {
      x: { grid: { color: "rgba(255,255,255,0.04)" }, ticks: { font: { size: 10 } } },
      y: { grid: { color: "rgba(255,255,255,0.04)" }, ticks: { font: { size: 10 } } },
    },
    animation: { duration: 400 },
  };
}

function updateAccuracyChart() {
  const ch = state.charts.accuracy;
  ch.data.labels = [...state.labels];
  ch.data.datasets[0].data = [...state.accuracyData];
  ch.data.datasets[1].data = [...state.lossData];
  ch.update("none");
}

function updateContribChart() {
  const entries = Object.entries(state.clientContribData).slice(-10);
  state.charts.contrib.data.labels = entries.map(([k]) => k.slice(0, 8));
  state.charts.contrib.data.datasets[0].data = entries.map(([, v]) => v);
  state.charts.contrib.update("none");
}

function updateAnomalyChart() {
  const ch = state.charts.anomaly;
  ch.data.labels = state.anomalyTimeline.map(e => e.label);
  ch.data.datasets[0].data = state.anomalyTimeline.map(e => e.value);
  ch.update("none");
}

// ── Telemetry simulation ──────────────────────────────────────────
function startTelemetrySimulation() {
  updateTelemetryCards();
  state.telemetryInterval = setInterval(() => {
    updateTelemetryCards();
    pushTelemChart();
  }, 2000);
}

function updateTelemetryCards() {
  const lat = rand(8, 75);
  const jit = rand(1, 22);
  const pkt = rand(0, 6).toFixed(1);
  const rsrp = -rand(70, 110);
  const ue  = rand(15, 85);
  const snr = rand(5, 35);

  setVal("#telem-latency", lat, "ms", latencyColor(lat));
  setVal("#telem-jitter",  jit, "ms", jitterColor(jit));
  setVal("#telem-pkt",     pkt, "%", pktColor(parseFloat(pkt)));
  setVal("#telem-rsrp",    rsrp, "dBm", rsrpColor(rsrp));
  setVal("#telem-ue",      ue,  "%", ueColor(ue));
  setVal("#telem-snr",     snr, "dB", snrColor(snr));
}

function setVal(sel, val, unit, color) {
  const el = $(sel);
  if (!el) return;
  el.style.color = color;
  el.textContent = val;
  const unitEl = el.nextElementSibling;
  if (unitEl && unitEl.classList.contains("telem-unit")) unitEl.textContent = unit;
}

function latencyColor(v) { return v < 30 ? "var(--green)" : v < 60 ? "var(--amber)" : "var(--red-l)"; }
function jitterColor(v)  { return v < 10 ? "var(--green)" : v < 18 ? "var(--amber)" : "var(--red-l)"; }
function pktColor(v)     { return v < 2  ? "var(--green)" : v < 4  ? "var(--amber)" : "var(--red-l)"; }
function rsrpColor(v)    { return v > -90 ? "var(--green)" : v > -105 ? "var(--amber)" : "var(--red-l)"; }
function ueColor(v)      { return v < 55  ? "var(--green)" : v < 75  ? "var(--amber)" : "var(--red-l)"; }
function snrColor(v)     { return v > 20  ? "var(--green)" : v > 10  ? "var(--amber)" : "var(--red-l)"; }

function updateTelemetryFromServer(telem, name, isMal) {
  // Optionally override cards with server telemetry
  const color = isMal ? "var(--red-l)" : "var(--cyan)";
  addLog("info", "📶", `Telemetry from <strong>${name}</strong> — Latency: ${telem.latency_ms?.toFixed(0)}ms | Loss: ${telem.packet_loss_pct?.toFixed(1)}%`, "Telemetry");
}

function pushTelemChart() {
  const ch = state.charts.telem;
  ch.data.labels.shift(); ch.data.labels.push("now");
  ch.data.datasets[0].data.shift(); ch.data.datasets[0].data.push(rand(8, 75));
  ch.data.datasets[1].data.shift(); ch.data.datasets[1].data.push(rand(1, 22));
  ch.data.datasets[2].data.shift(); ch.data.datasets[2].data.push(rand(0, 5));
  ch.update("none");
}

// ── Control buttons ───────────────────────────────────────────────
async function registerClient() {
  const nameEl = $("#input-client-name");
  const regionEl = $("#input-client-region");
  const name   = nameEl?.value.trim() || `Edge-Node-${rand(100,999)}`;
  const region = regionEl?.value || "Mumbai";

  setButtonLoading("#btn-register", true);
  try {
    const res = await fetch(`${API}/register_client`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, region }),
    });
    const d = await res.json();
    if (res.ok) {
      state.registeredClientId = d.client_id;
      state.registeredToken    = d.token;
      toast("Client Registered", `ID: ${d.client_id} | Region: ${d.region}`, "success");
      addLog("success", "🆕", `Client registered: <strong>${d.name}</strong> [${d.region}] — ID: ${d.client_id}`, "API");
      setText("#reg-client-id", d.client_id);
    } else {
      toast("Error", d.detail || "Registration failed", "error");
    }
  } catch (e) {
    toast("Connection Error", "Cannot reach backend", "error");
  }
  setButtonLoading("#btn-register", false);
}

async function startTraining() {
  setButtonLoading("#btn-train", true);
  try {
    const res = await fetch(`${API}/simulate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ inject_malicious: false }),
    });
    const d = await res.json();
    if (res.ok) {
      toast("Training Started", `Simulated ${d.simulated_clients} edge clients`, "success");
      addLog("info", "🚀", `Training round triggered — <strong>${d.simulated_clients} clients</strong>`, "Control");
    }
  } catch (e) {
    toast("Error", "Cannot reach backend", "error");
  }
  setButtonLoading("#btn-train", false);
}

async function simulateAttack() {
  setButtonLoading("#btn-attack", true);
  toast("Attack Injected", "Malicious client added to next round", "warning");
  addLog("danger", "💀", "<strong>ATTACK SIMULATION</strong> — Injecting malicious client into FL round", "Red Team");
  try {
    const res = await fetch(`${API}/simulate_attack`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    await res.json();
  } catch (e) {
    toast("Error", "Cannot reach backend", "error");
  }
  setButtonLoading("#btn-attack", false);
}

async function resetSystem() {
  if (!confirm("Reset all system state? This clears all clients, rounds, and models.")) return;
  try {
    await fetch(`${API}/reset`, { method: "DELETE" });
    state.accuracyData = [];
    state.lossData = [];
    state.labels = [];
    state.clientContribData = {};
    state.anomalyTimeline = [];
    updateAccuracyChart();
    updateContribChart();
    updateAnomalyChart();
    $("#log-feed").innerHTML = "";
    toast("System Reset", "All state cleared", "info");
    fetchAndUpdateStatus();
  } catch (e) {
    toast("Error", "Cannot reset", "error");
  }
}

// ── API Explorer ──────────────────────────────────────────────────
function renderApiExplorer() {
  const endpoints = [
    { method: "GET",  path: "/status",          desc: "System status & metrics" },
    { method: "GET",  path: "/clients",          desc: "List all registered clients" },
    { method: "GET",  path: "/rounds",           desc: "FL round history" },
    { method: "GET",  path: "/get_global_model", desc: "Current global model weights" },
    { method: "GET",  path: "/security_events",  desc: "Security event log" },
    { method: "GET",  path: "/telemetry",        desc: "Client telemetry data" },
    { method: "POST", path: "/register_client",  desc: "Register new edge client" },
    { method: "POST", path: "/simulate",         desc: "Trigger simulation round" },
    { method: "POST", path: "/simulate_attack",  desc: "Inject malicious client" },
    { method: "DEL",  path: "/reset",            desc: "Reset system state" },
  ];

  const container = $("#api-explorer");
  if (!container) return;
  container.innerHTML = "";

  endpoints.forEach(ep => {
    const row = document.createElement("div");
    row.className = "api-endpoint-row";
    const mClass = ep.method === "GET" ? "method-get" : ep.method === "POST" ? "method-post" : "method-del";
    row.innerHTML = `
      <span class="method-badge ${mClass}">${ep.method}</span>
      <span class="endpoint-path">${ep.path}</span>
      <span class="endpoint-desc">${ep.desc}</span>
      <button class="btn btn-ghost btn-sm" onclick="testEndpoint('${ep.method}', '${ep.path}')">Run ▶</button>
    `;
    container.appendChild(row);
  });
}

async function testEndpoint(method, path) {
  const respEl = $("#api-response");
  if (!respEl) return;
  respEl.textContent = "⏳ Loading...";
  try {
    const opts = { method: method === "DEL" ? "DELETE" : method };
    if (method === "POST") {
      opts.headers = { "Content-Type": "application/json" };
      opts.body = JSON.stringify({ inject_malicious: false, name: "TestClient", region: "Test" });
    }
    const res = await fetch(`${API}${path}`, opts);
    const d = await res.json();
    respEl.textContent = JSON.stringify(d, null, 2);
  } catch (e) {
    respEl.textContent = `❌ Error: ${e.message}\n\nMake sure the backend is running at ${API}`;
  }
}

// ── Log feed ──────────────────────────────────────────────────────
function addLog(type, icon, text, source) {
  const feed = $("#log-feed");
  if (!feed) return;
  const entry = document.createElement("div");
  entry.className = `log-entry ${type}`;
  const now = new Date().toLocaleTimeString();
  entry.innerHTML = `
    <span class="log-icon">${icon}</span>
    <div class="log-text">${text} <small style="color:var(--text-3)">· ${source}</small></div>
    <span class="log-time">${now}</span>
  `;
  feed.insertBefore(entry, feed.firstChild);
  // Cap at 100 entries
  while (feed.children.length > 100) feed.removeChild(feed.lastChild);
}

// ── Toast notifications ───────────────────────────────────────────
function toast(title, msg, level = "info") {
  const icons = { success: "✅", error: "🚨", warning: "⚠️", info: "ℹ️" };
  const container = $("#toast-container");
  if (!container) return;
  const t = document.createElement("div");
  t.className = `toast ${level}`;
  t.innerHTML = `
    <span class="toast-icon">${icons[level]}</span>
    <div class="toast-body">
      <div class="toast-title">${title}</div>
      <div class="toast-msg">${msg}</div>
    </div>
  `;
  container.appendChild(t);
  setTimeout(() => {
    t.classList.add("hide");
    setTimeout(() => t.remove(), 300);
  }, 4000);
}

// ── Helpers ───────────────────────────────────────────────────────
function rand(min, max) {
  return Math.round(Math.random() * (max - min) + min);
}

function setText(sel, val) {
  const el = $(sel);
  if (el) el.textContent = val;
}

function shortTime(ts) {
  if (!ts) return "—";
  try {
    return new Date(ts).toLocaleTimeString();
  } catch (_) { return ts; }
}

function setButtonLoading(sel, loading) {
  const btn = $(sel);
  if (!btn) return;
  if (loading) {
    btn.dataset.origText = btn.innerHTML;
    btn.innerHTML = `<span class="spinner"></span> Working...`;
    btn.disabled = true;
  } else {
    btn.innerHTML = btn.dataset.origText || btn.innerHTML;
    btn.disabled = false;
  }
}

// Expose to HTML onclick
window.registerClient  = registerClient;
window.startTraining   = startTraining;
window.simulateAttack  = simulateAttack;
window.resetSystem     = resetSystem;
window.testEndpoint    = testEndpoint;
