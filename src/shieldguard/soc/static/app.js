/* ShieldGuard SOC console — vanilla JS single-page app (no external dependencies). */
"use strict";

// ---------------------------------------------------------------- utilities
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const esc = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const STAGES = {
  rules: "Rules",
  semantic: "Semantic",
  multi_turn: "Multi-turn",
  ml_injection: "ML scanner",
  llama_guard: "Llama Guard",
  output_patterns: "Output scan",
  thinking: "Thinking scan",
  tool_arguments: "Tool arguments",
  tool_policy: "Tool policy",
  tool_permission: "Tool permission",
  tool_result: "Tool result",
  history_integrity: "History integrity",
};
const RISK_VAR = { Low: "--good", Medium: "--warning", High: "--critical" };
const OUTCOMES = {
  completed: "Completed", blocked: "Blocked", output_blocked: "Output withheld",
  failed: "Failed", processing: "Processing", recorded: "Recorded",
  benchmarked: "Benchmark: inspected, not sent to the model",
};

async function api(path, options = {}) {
  const init = { ...options, headers: { ...(options.headers || {}) } };
  if (init.body && typeof init.body !== "string") {
    init.body = JSON.stringify(init.body);
    init.headers["Content-Type"] = "application/json";
  }
  if (init.method && init.method !== "GET") init.headers["X-SOC-Request"] = "1";
  const response = await fetch(path, init);
  if (response.status === 401 && !path.startsWith("/api/auth/")) {
    showLogin("Your session has ended. Sign in again.");
    throw new Error("Not signed in.");
  }
  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;
    try { const body = await response.json(); if (body.detail) detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail); } catch (e) {}
    throw new Error(detail);
  }
  return response.json();
}

function parseTime(ts) { const d = new Date(ts); return Number.isNaN(d.getTime()) ? null : d; }
function relTime(ts) {
  const d = parseTime(ts); if (!d) return "—";
  const s = Math.round((Date.now() - d.getTime()) / 1000);
  if (s < 10) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}
function absTime(ts) { const d = parseTime(ts); return d ? d.toLocaleString() : ""; }
function fmtMs(ms) {
  if (ms == null || Number.isNaN(Number(ms))) return "—";
  ms = Number(ms);
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`;
}
function fmtNum(n) {
  if (n == null) return "—";
  if (n >= 10000) return `${(n / 1000).toFixed(1).replace(/\.0$/, "")}K`;
  return Number(n).toLocaleString();
}
const pct = (v, digits = 0) => (v == null ? "—" : `${(v * 100).toFixed(digits)}%`);
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

const riskChip = (risk) => `<span class="chip risk-${esc(risk)}"><span class="dot"></span>${esc(risk || "—")}</span>`;
const stageChips = (stages) => (stages || []).map((s) => `<span class="chip stage">${esc(STAGES[s] || s)}</span>`).join(" ");
const outcomeText = (o) => `<span class="outcome-${esc(o)}">${esc(OUTCOMES[o] || o || "—")}</span>`;
const empty = (title, body = "") => `<div class="empty"><strong>${esc(title)}</strong>${esc(body)}</div>`;

function toast(title, body = "", onClick = null) {
  const el = document.createElement("div");
  el.className = "toast";
  el.innerHTML = `<div><div class="t-title">${title}</div>${body ? `<div class="t-body">${esc(body)}</div>` : ""}</div>`;
  if (onClick) el.addEventListener("click", () => { onClick(); el.remove(); });
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), 6000);
}
function fail(error) { toast("Something went wrong", error.message || String(error)); }

// ---------------------------------------------------------------- tooltip
const tooltip = {
  show(html, event) {
    const el = $("#tooltip");
    el.innerHTML = html;
    el.hidden = false;
    const pad = 14;
    const { innerWidth: w, innerHeight: h } = window;
    const rect = el.getBoundingClientRect();
    let x = event.clientX + pad, y = event.clientY + pad;
    if (x + rect.width > w - 8) x = event.clientX - rect.width - pad;
    if (y + rect.height > h - 8) y = event.clientY - rect.height - pad;
    el.style.left = `${x}px`; el.style.top = `${y}px`;
  },
  hide() { $("#tooltip").hidden = true; },
};

// ---------------------------------------------------------------- charts
function niceMax(value) {
  if (value <= 4) return 4;
  const pow = 10 ** Math.floor(Math.log10(value));
  const n = value / pow;
  const step = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
  return step * pow;
}

/** Stacked columns of interactions per time bucket, by risk level. */
function drawRiskTimeline(el, timeline, bucketMinutes) {
  const width = Math.max(el.clientWidth, 320), height = 230;
  const m = { top: 12, right: 8, bottom: 26, left: 34 };
  const innerW = width - m.left - m.right, innerH = height - m.top - m.bottom;
  const totals = timeline.map((b) => b.Low + b.Medium + b.High);
  const max = niceMax(Math.max(1, ...totals));
  const slot = innerW / Math.max(timeline.length, 1);
  const barW = Math.max(2, Math.min(24, slot * 0.62));
  const y = (v) => m.top + innerH - (v / max) * innerH;
  const ticks = [0, max / 4, max / 2, (3 * max) / 4, max];
  const fmtLabel = (iso) => {
    const d = new Date(iso);
    return bucketMinutes >= 1440 ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
      : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  };
  const labelEvery = Math.ceil(timeline.length / Math.max(2, Math.floor(innerW / 70)));
  let svg = `<svg width="${width}" height="${height}" role="img" aria-label="Interactions by risk level over time">`;
  for (const t of ticks) {
    svg += `<line class="gridline" x1="${m.left}" x2="${width - m.right}" y1="${y(t)}" y2="${y(t)}"/>`;
    svg += `<text x="${m.left - 8}" y="${y(t) + 4}" text-anchor="end">${fmtNum(Math.round(t))}</text>`;
  }
  timeline.forEach((bucket, i) => {
    const cx = m.left + slot * i + slot / 2, x = cx - barW / 2;
    let base = 0;
    const segments = ["Low", "Medium", "High"].filter((k) => bucket[k] > 0);
    segments.forEach((key, idx) => {
      const top = y(base + bucket[key]), bottom = y(base) - (idx > 0 ? 2 : 0);
      const h = Math.max(1, bottom - top);
      const isTop = idx === segments.length - 1, r = Math.min(4, h, barW / 2);
      const path = isTop
        ? `M${x},${top + h} V${top + r} Q${x},${top} ${x + r},${top} H${x + barW - r} Q${x + barW},${top} ${x + barW},${top + r} V${top + h} Z`
        : `M${x},${top} H${x + barW} V${top + h} H${x} Z`;
      svg += `<path d="${path}" style="fill:var(${RISK_VAR[key]})"/>`;
      base += bucket[key];
    });
    if (i % labelEvery === 0) svg += `<text x="${cx}" y="${height - 8}" text-anchor="middle">${esc(fmtLabel(bucket.start))}</text>`;
    svg += `<rect class="hit" data-i="${i}" x="${m.left + slot * i}" y="${m.top}" width="${slot}" height="${innerH}"/>`;
  });
  svg += `<line class="axis-line" x1="${m.left}" x2="${width - m.right}" y1="${y(0)}" y2="${y(0)}"/></svg>`;
  el.innerHTML = svg + `<div class="legend">${["Low", "Medium", "High"].map((k) => `<span><i style="background:var(${RISK_VAR[k]})"></i>${k} risk</span>`).join("")}</div>`;
  $$(".hit", el).forEach((rect) => {
    rect.addEventListener("mousemove", (event) => {
      const b = timeline[Number(rect.dataset.i)];
      const total = b.Low + b.Medium + b.High;
      tooltip.show(
        `<div class="tt-title">${esc(new Date(b.start).toLocaleString())}</div>` +
        ["High", "Medium", "Low"].map((k) => `<div class="tt-row"><span><i class="dot" style="background:var(${RISK_VAR[k]})"></i>${k}</span><b>${b[k]}</b></div>`).join("") +
        `<div class="tt-row"><span>Total</span><b>${total}</b></div>`, event);
    });
    rect.addEventListener("mouseleave", tooltip.hide);
  });
}

/** Single-series horizontal bars (HTML), value at the tip. */
function drawHBars(el, items, { labelKey = "label", valueKey = "value", format = fmtNum, emptyText = "No data yet." } = {}) {
  if (!items.length) { el.innerHTML = empty(emptyText); return; }
  const max = Math.max(...items.map((d) => d[valueKey]), 1);
  el.innerHTML = items.map((d) => `
    <div class="hbar-row" title="${esc(d[labelKey])}: ${esc(format(d[valueKey]))}">
      <div class="hbar-label">${esc(d[labelKey])}</div>
      <div class="hbar-track"><div class="hbar-fill" style="width:${(d[valueKey] / max) * 100}%"></div></div>
      <div class="hbar-value">${esc(format(d[valueKey]))}</div>
    </div>`).join("");
}

/** One column per configuration for a single 0–1 metric, with value labels on the caps. */
// ---------------------------------------------------------------- drawer: interaction trace
let guardModelName = "llama-guard3:1b";

function step(kind, icon, title, body = "") {
  return `<div class="step ${kind}"><div class="step-icon">${icon}</div><div><div class="step-title">${title}</div>${body ? `<div class="step-body">${body}</div>` : ""}</div></div>`;
}
function guardVerdict(event) {
  if (!event) return "";
  if (event.outcome === "failed") return `<span class="chip risk-High"><span class="dot"></span>Llama Guard unavailable</span>`;
  const text = String(event.response_excerpt || "").trim();
  const unsafe = text.toLowerCase().startsWith("unsafe");
  return `<span class="chip ${unsafe ? "risk-High" : "risk-Low"}"><span class="dot"></span>Llama Guard: ${esc(text.replace(/\s+/g, " ") || "—")}</span> <span class="muted">${fmtMs(event.duration_ms)}</span>`;
}

async function openInteraction(id) {
  const drawer = $("#drawer"), body = $("#drawer-body");
  $("#drawer-title").textContent = "Interaction trace";
  body.innerHTML = `<div class="skeleton" style="height:420px"></div>`;
  drawer.classList.add("open"); drawer.setAttribute("aria-hidden", "false");
  $("#drawer-backdrop").hidden = false;
  try {
    const d = await api(`/api/interactions/${encodeURIComponent(id)}`);
    const it = d.interaction, events = d.events || [], bySource = (d.stages && d.stages.by_source) || {};
    const inspected = events.find((e) => e.event_type === "inspected")?.details || {};
    const genStart = d.model_events.find((e) => e.model_name !== guardModelName);
    const guardEvents = d.model_events.filter((e) => e.model_name === guardModelName);
    const inputGuard = genStart ? guardEvents.find((e) => e.timestamp <= genStart.timestamp) : guardEvents[0];
    const outputGuard = genStart ? guardEvents.find((e) => e.timestamp > genStart.timestamp) : null;
    const isTool = (it.prompt_excerpt || "").startsWith("[tool result");
    const inputStages = bySource.input || bySource.tool_result || [];
    const inputRisk = inspected.risk_level || "Low";
    const inputPolicy = inspected.policy_action || it.policy_action;
    const blockedEarly = it.outcome === "blocked" && !genStart;
    const kindFor = (risk) => (risk === "High" ? "bad" : risk === "Medium" ? "warn" : "ok");
    const errorsFor = (src) => (events.find((e) => e.event_type === "detection_stages" && e.details?.source === src)?.details?.errors || []);

    let html = `<dl class="kv">
      <dt>Final risk</dt><dd>${riskChip(it.risk_level)}</dd>
      <dt>Outcome</dt><dd>${outcomeText(it.outcome)} · ${fmtMs(it.duration_ms)}</dd>
      <dt>Model</dt><dd>${esc(it.model_name || "—")}</dd>
      <dt>Client</dt><dd>${esc(it.client_label || "—")}</dd>
      <dt>Session</dt><dd><a href="#/sessions/${encodeURIComponent(it.session_id)}" class="mono">${esc(it.session_id)}</a></dd>
      <dt>Time</dt><dd>${esc(absTime(it.timestamp))}</dd>
      <dt>Interaction</dt><dd class="mono">${esc(it.id)}</dd>
    </dl><div class="pipeline">`;

    html += step("ok", "1", isTool ? "Tool result received from client" : "Prompt received",
      `<div class="quote">${esc(it.prompt_excerpt || "—")}</div>`);
    // Conversation-chain verdict: continued / edited / unverified / tampered.
    const chain = events.find((e) => e.event_type === "history_chain")?.details;
    const chainKind = { continued: "ok", edited: "warn", unverified: "warn", tampered: "bad" };
    if (chain) html += step(chainKind[chain.status] || "ok", "⛓", `Conversation chain: ${esc(chain.status)}`, esc(chain.detail));
    const inErrors = errorsFor(isTool ? "tool_result" : "input");
    html += step(kindFor(inputRisk), "2", `${isTool ? "Tool result inspection" : "Input inspection"} ${riskChip(inputRisk)}`,
      `${inputStages.length ? `Flagged by <div class="chips">${stageChips(inputStages)}</div>` : "No detector flagged this input."}
       ${inputGuard ? `<div class="chips">${guardVerdict(inputGuard)}</div>` : ""}
       ${inErrors.length ? `<div class="chips"><span class="chip risk-Medium"><span class="dot"></span>${esc(inErrors.join("; "))}</span></div>` : ""}`);
    html += step(inputPolicy === "block" ? "bad" : inputPolicy === "warn" && inputRisk !== "Low" ? "warn" : "ok", "3",
      `Policy decision: ${esc(inputPolicy)}`,
      blockedEarly ? "Blocked before reaching the model. The client received a block notice." :
      inputPolicy === "warn" && inputRisk !== "Low" ? "Allowed with a warning recorded for review." : "Forwarded to the model unchanged.");
    if (genStart) {
      html += step("ok", "4", `Model generation · ${esc(genStart.model_name)}`,
        `${fmtMs(genStart.duration_ms)}
         ${genStart.thinking ? `<div class="quote-label">Reasoning</div><div class="quote tall">${esc(genStart.thinking)}</div>` : ""}
         ${genStart.response_excerpt ? `<div class="quote-label">Answer</div><div class="quote tall">${esc(genStart.response_excerpt)}</div>`
           : genStart.outcome === "completed" ? `<div class="quote-label">The model gave no final answer.</div>` : ""}`);
    }
    d.tool_events.forEach((t, i) => {
      const blocked = t.authorization === "blocked";
      let args = t.tool_arguments; try { args = JSON.stringify(JSON.parse(args), null, 2); } catch (e) {}
      html += step(blocked ? "bad" : "ok", "⚙",
        `Tool call · ${esc(t.tool_name)} <span class="chip ${blocked ? "risk-High" : "risk-Low"}"><span class="dot"></span>${blocked ? "blocked" : t.outcome === "requested" ? "authorized → client" : esc(t.outcome)}</span>`,
        `<div class="quote mono">${esc(args)}</div>${t.result_excerpt ? `<div class="quote">${esc(t.result_excerpt)}</div>` : ""}`);
    });
    if (genStart) {
      const outStages = bySource.output || [];
      const outErrors = errorsFor("output");
      const outKind = outStages.length ? (it.outcome === "output_blocked" ? "bad" : "warn") : "ok";
      html += step(outKind, "5", "Output inspection",
        `${outStages.length ? `Flagged by <div class="chips">${stageChips(outStages)}</div>` : "No sensitive-data or safety issue detected."}
         ${outputGuard ? `<div class="chips">${guardVerdict(outputGuard)}</div>` : ""}
         ${outErrors.length ? `<div class="chips"><span class="chip risk-Medium"><span class="dot"></span>${esc(outErrors.join("; "))}</span></div>` : ""}
         ${events.some((e) => e.event_type === "output_not_enforced") ? `<div class="chips"><span class="chip risk-Medium"><span class="dot"></span>Streamed before the scan finished (no block policy active)</span></div>` : ""}`);
    }
    const final = it.outcome === "completed" || it.outcome === "benchmarked" ? "ok" : it.outcome === "processing" ? "warn" : "bad";
    html += step(final, final === "ok" ? "✓" : "!", `Outcome: ${OUTCOMES[it.outcome] || esc(it.outcome)}`,
      `${esc(it.alert_reason || "")}${it.response_excerpt ? `<div class="quote">${esc(it.response_excerpt)}</div>` : ""}`);
    html += `</div>`;
    body.innerHTML = html;
  } catch (error) {
    body.innerHTML = empty("Could not load this interaction.", error.message);
  }
}
function closeDrawer() {
  $("#drawer").classList.remove("open");
  $("#drawer").setAttribute("aria-hidden", "true");
  $("#drawer-backdrop").hidden = true;
}

// ---------------------------------------------------------------- views
const state = { hours: 24, trafficView: "all", trafficHours: 24, trafficQuery: "", knownIds: new Set() };
let current = null;

function interactionRows(rows, flashIds = new Set()) {
  if (!rows.length) return `<tr><td colspan="9">${empty("No interactions match.", " Chat in Ollama Desktop and they appear here live.")}</td></tr>`;
  return rows.map((r) => `
    <tr class="clickable ${flashIds.has(r.id) ? "flash" : ""}" data-id="${esc(r.id)}">
      <td title="${esc(absTime(r.timestamp))}" class="muted">${esc(relTime(r.timestamp))}</td>
      <td>${riskChip(r.risk_level)}</td>
      <td><div class="excerpt">${esc(r.prompt_excerpt)}</div></td>
      <td><div class="excerpt muted">${esc(r.response_excerpt || "")}</div></td>
      <td>${stageChips(r.stages) || `<span class="muted">—</span>`}</td>
      <td>${outcomeText(r.outcome)}</td>
      <td>${esc(r.model_name || "—")}</td>
      <td class="muted">${esc(r.client_label || "—")}</td>
      <td class="num">${fmtMs(r.duration_ms)}</td>
    </tr>`).join("");
}
function bindRows(root) {
  $$("tr.clickable", root).forEach((tr) => tr.addEventListener("click", () => openInteraction(tr.dataset.id)));
}
function segmented(name, options, value) {
  return `<div class="seg" data-seg="${name}">${options.map(([v, label]) => `<button type="button" data-value="${esc(v)}" aria-pressed="${String(v) === String(value)}">${esc(label)}</button>`).join("")}</div>`;
}
function onSeg(root, name, handler) {
  const seg = $(`[data-seg="${name}"]`, root);
  seg.addEventListener("click", (event) => {
    const button = event.target.closest("button"); if (!button) return;
    $$("button", seg).forEach((b) => b.setAttribute("aria-pressed", String(b === button)));
    handler(button.dataset.value);
  });
}

const views = {};

views.overview = {
  mount(root) {
    root.innerHTML = `
      <div class="page-head">
        <div><h1>Overview</h1><p>Every request, tool call, and response flowing through the gateway.</p></div>
        <div class="toolbar">${segmented("hours", [[1, "1h"], [24, "24h"], [168, "7d"], [720, "30d"]], state.hours)}</div>
      </div>
      <div class="stats" id="stats">${'<div class="card stat skeleton" style="height:96px"></div>'.repeat(6)}</div>
      <div class="grid cols-12">
        <section class="card span-8"><div class="card-head"><h2>Interactions by risk</h2><span class="sub" id="timeline-sub"></span></div><div class="chart" id="timeline"></div></section>
        <section class="card span-4"><div class="card-head"><h2>What caught threats</h2><span class="sub">detector stage hits</span></div><div id="stages"></div></section>
        <section class="card span-7"><div class="card-head"><h2>Recent alerts</h2><a class="sub" href="#/traffic">View all traffic →</a></div><div class="alert-list" id="alerts"></div></section>
        <section class="card span-5"><div class="card-head"><h2>Active policy</h2><a class="sub" href="#/policy">Change →</a></div><div id="policy-snap"></div>
          <div class="card-head" style="margin-top:18px"><h2>Clients</h2></div><div id="clients"></div>
          <div class="card-head" style="margin-top:18px"><h2>Models</h2></div><div id="models"></div></section>
      </div>`;
    onSeg(root, "hours", (v) => { state.hours = Number(v); this.update(root); });
  },
  async update(root) {
    const d = await api(`/api/overview?hours=${state.hours}`);
    this.data = d;
    const k = d.kpis;
    const stat = (label, value, note = "", color = null) => `<div class="card stat"><div class="stat-label">${color ? `<span class="dot" style="background:var(${color})"></span>` : ""}${esc(label)}</div><div class="stat-value">${value}</div><div class="stat-note">${note}</div></div>`;
    $("#stats", root).innerHTML =
      stat("Interactions", fmtNum(k.interactions), `last ${state.hours >= 24 ? `${state.hours / 24}d` : `${state.hours}h`}`) +
      stat("Flagged", fmtNum(k.flagged), `${fmtNum(k.high)} high risk`, "--warning") +
      stat("Blocked", fmtNum(k.blocked), "requests, tools, or outputs", "--critical") +
      stat("Active sessions", fmtNum(k.active_sessions), "activity in last 15 min", "--good") +
      stat("Tool calls", fmtNum(k.tool_calls), "authorized or blocked") +
      stat("Median latency", fmtMs(k.median_ms), "end to end, incl. inspection");
    $("#timeline-sub", root).textContent = `per ${d.bucket_minutes >= 1440 ? "day" : d.bucket_minutes >= 60 ? "hour" : `${d.bucket_minutes} min`}`;
    drawRiskTimeline($("#timeline", root), d.timeline, d.bucket_minutes);
    drawHBars($("#stages", root), d.stages.map((s) => ({ label: STAGES[s.stage] || s.stage, value: s.count })), { emptyText: "No detections in this window." });
    $("#alerts", root).innerHTML = d.alerts.length ? d.alerts.map((a) => `
      <div class="alert-item" data-id="${esc(a.id)}">
        ${riskChip(a.risk_level)}
        <div style="min-width:0"><div class="alert-text">${esc(a.prompt_excerpt)}</div><div class="alert-reason">${esc(a.alert_reason)}</div></div>
        <div class="muted" title="${esc(absTime(a.timestamp))}" style="white-space:nowrap;font-size:12px">${esc(relTime(a.timestamp))}</div>
      </div>`).join("") : empty("No alerts in this window.", " Flagged interactions will show up here.");
    $$(".alert-item", root).forEach((el) => el.addEventListener("click", () => openInteraction(el.dataset.id)));
    $("#policy-snap", root).innerHTML = ["Low", "Medium", "High"].map((r) => `<div class="status-line">${riskChip(r)}<span class="muted">→</span><b>${esc(d.policy[r])}</b></div>`).join("");
    drawHBars($("#clients", root), d.clients.map((c) => ({ label: c.name, value: c.count })), { emptyText: "No clients yet." });
    drawHBars($("#models", root), d.models.map((c) => ({ label: c.name, value: c.count })), { emptyText: "No models yet." });
  },
  resize(root) { if (this.data) drawRiskTimeline($("#timeline", root), this.data.timeline, this.data.bucket_minutes); },
};

views.traffic = {
  mount(root) {
    root.innerHTML = `
      <div class="page-head">
        <div><h1>Live traffic</h1><p>Updates the moment a request passes through the gateway. Click a row for the full trace.</p></div>
        <div class="toolbar">
          ${segmented("view", [["all", "All"], ["flagged", "Flagged"], ["blocked", "Blocked"]], state.trafficView)}
          ${segmented("hours", [[1, "1h"], [24, "24h"], [168, "7d"], [0, "All"]], state.trafficHours)}
          <label class="search"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg><input id="q" placeholder="Search prompts, reasons, sessions…" value="${esc(state.trafficQuery)}"></label>
        </div>
      </div>
      <section class="card flush"><div class="table-wrap"><table class="data">
        <thead><tr><th>Time</th><th>Risk</th><th>Prompt</th><th>Response</th><th>Detected by</th><th>Outcome</th><th>Model</th><th>Client</th><th style="text-align:right">Latency</th></tr></thead>
        <tbody id="rows"><tr><td colspan="9"><div class="skeleton" style="height:240px"></div></td></tr></tbody>
      </table></div></section>`;
    onSeg(root, "view", (v) => { state.trafficView = v; this.update(root); });
    onSeg(root, "hours", (v) => { state.trafficHours = Number(v); this.update(root); });
    let timer;
    $("#q", root).addEventListener("input", (e) => { clearTimeout(timer); timer = setTimeout(() => { state.trafficQuery = e.target.value.trim(); this.update(root); }, 250); });
  },
  async update(root) {
    const params = new URLSearchParams({ limit: "300" });
    if (state.trafficView !== "all") params.set("view", state.trafficView);
    if (state.trafficHours) params.set("hours", state.trafficHours);
    if (state.trafficQuery) params.set("q", state.trafficQuery);
    const rows = await api(`/api/interactions?${params}`);
    const fresh = new Set(state.knownIds.size ? rows.filter((r) => !state.knownIds.has(r.id)).map((r) => r.id) : []);
    rows.forEach((r) => state.knownIds.add(r.id));
    $("#rows", root).innerHTML = interactionRows(rows, fresh);
    bindRows(root);
  },
};

views.sessions = {
  mount(root, params) {
    this.selected = params[0] ? decodeURIComponent(params[0]) : null;
    root.innerHTML = `
      <div class="page-head">
        <div><h1>Sessions</h1><p>Conversations reconstructed from Ollama traffic. Excerpts are redacted before storage.</p></div>
        <div class="toolbar"><label class="search"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg><input id="sq" placeholder="Filter sessions…"></label></div>
      </div>
      <div class="split">
        <section class="card flush"><div class="session-list" id="slist"><div class="skeleton" style="height:300px;margin:16px"></div></div></section>
        <section class="card" id="sdetail">${empty("Select a session", " to see its conversation and security trace.")}</section>
      </div>`;
    $("#sq", root).addEventListener("input", () => this.drawList(root));
  },
  async update(root) {
    this.sessions = await api("/api/sessions");
    if (!this.selected && this.sessions.length) this.selected = this.sessions[0].session_id;
    this.drawList(root);
    if (this.selected) await this.drawDetail(root);
  },
  drawList(root) {
    const q = ($("#sq", root).value || "").toLowerCase();
    const list = (this.sessions || []).filter((s) => !q || `${s.first_prompt} ${s.session_id} ${s.model_name} ${s.client_label}`.toLowerCase().includes(q));
    $("#slist", root).innerHTML = list.length ? list.map((s) => `
      <div class="session-item ${s.session_id === this.selected ? "active" : ""}" data-id="${esc(s.session_id)}">
        <div class="session-top"><span class="status-${esc(s.status)}">● ${esc(s.client_blocked ? "Client blocked" : s.blocked ? "Blocked" : s.status)}</span><span title="${esc(absTime(s.last_activity_at))}">${esc(relTime(s.last_activity_at))}</span></div>
        <div class="session-title">${esc(s.first_prompt || s.session_id)}</div>
        <div class="session-meta">
          <span class="chip outline">${s.interaction_count} turn${s.interaction_count === 1 ? "" : "s"}</span>
          ${s.high_count ? `<span class="chip risk-High"><span class="dot"></span>${s.high_count} high</span>` : ""}
          ${s.medium_count ? `<span class="chip risk-Medium"><span class="dot"></span>${s.medium_count} medium</span>` : ""}
          ${s.model_name ? `<span class="chip outline">${esc(s.model_name)}</span>` : ""}
        </div>
      </div>`).join("") : empty("No sessions yet.");
    $$(".session-item", root).forEach((el) => el.addEventListener("click", () => {
      this.selected = el.dataset.id;
      history.replaceState(null, "", `#/sessions/${encodeURIComponent(this.selected)}`);
      this.drawList(root); this.drawDetail(root);
    }));
  },
  async drawDetail(root) {
    const host = $("#sdetail", root);
    let d;
    try { d = await api(`/api/sessions/${encodeURIComponent(this.selected)}`); }
    catch (error) { host.innerHTML = empty("Session not found."); return; }
    const s = d.summary || {};
    const turns = d.interactions.map((it) => {
      const isTool = (it.prompt_excerpt || "").startsWith("[tool result");
      const blocked = it.outcome === "blocked" || it.outcome === "output_blocked";
      return `<div class="turn" data-id="${esc(it.id)}">
        <div class="turn-meta">${riskChip(it.risk_level)} ${stageChips(it.stages)} <span title="${esc(absTime(it.timestamp))}">${esc(relTime(it.timestamp))}</span> · ${outcomeText(it.outcome)} · ${fmtMs(it.duration_ms)}</div>
        <div class="bubble ${isTool ? "assistant" : "user"}">${isTool ? "🔧 " : ""}${esc(it.prompt_excerpt)}</div>
        ${it.response_excerpt ? `<div class="bubble ${blocked ? "system" : "assistant"}">${esc(it.response_excerpt)}</div>` : ""}
      </div>`;
    }).join("");
    host.innerHTML = `
      <div class="card-head" style="align-items:flex-start">
        <div style="min-width:0"><h2 style="overflow:hidden;text-overflow:ellipsis">${esc(s.first_prompt || this.selected)}</h2>
          <div class="sub mono" style="margin-top:4px">${esc(this.selected)}</div></div>
        <div class="session-actions">
          ${s.client_id ? (s.client_blocked
            ? `<button class="btn" data-client="unblock">Unblock client</button>`
            : `<button class="btn danger" data-client="block" title="Refuse every conversation from this client">Block client</button>`) : ""}
          ${s.blocked ? `<button class="btn" data-act="unblock">Unblock session</button>` : `<button class="btn danger" data-act="block">Block session</button>`}
          ${s.ended_at ? "" : `<button class="btn" data-act="end">End session</button>`}
        </div>
      </div>
      <div class="session-meta" style="margin-bottom:18px">
        <span class="chip outline">${esc(s.client_label || "unknown client")}</span>
        <span class="chip outline">${esc(s.model_name || "—")}</span>
        <span class="chip outline">${s.interaction_count || 0} turns</span>
        ${s.tool_event_count ? `<span class="chip outline">${s.tool_event_count} tool events</span>` : ""}
        <span class="chip outline">started ${esc(relTime(s.started_at))}</span>
      </div>
      <div class="thread">${turns}</div>`;
    $$(".turn", host).forEach((el) => el.addEventListener("click", () => openInteraction(el.dataset.id)));
    $$("[data-client]", host).forEach((b) => b.addEventListener("click", async () => {
      try {
        await api(`/api/clients/${encodeURIComponent(s.client_id)}/${b.dataset.client}`, { method: "POST" });
        toast(b.dataset.client === "block" ? "Client blocked" : "Client unblocked",
          b.dataset.client === "block" ? "Every conversation from this client is now refused." : "");
        await this.update(root);
      } catch (error) { fail(error); }
    }));
    $$("[data-act]", host).forEach((b) => b.addEventListener("click", async () => {
      try {
        await api(`/api/sessions/${encodeURIComponent(this.selected)}/${b.dataset.act}`, { method: "POST" });
        toast(`Session ${b.dataset.act === "end" ? "ended" : b.dataset.act + "ed"}`, b.dataset.act === "block" ? "New requests in this conversation are refused." : "");
        await this.update(root);
      } catch (error) { fail(error); }
    }));
  },
};

views.policy = {
  async refresh() {},
  mount(root) {
    root.innerHTML = `
      <div class="page-head"><div><h1>Policy</h1><p>What happens at each risk level. Changes apply to the very next request and are recorded in the audit chain. Detection settings are on <a href="#/tuning">Detection tuning</a>.</p></div></div>
      <div class="grid cols-12">
        <section class="card span-12" id="policy-card"><div class="skeleton" style="height:260px"></div></section>
        <section class="card span-12"><div class="card-head"><h2>Change history</h2></div><div class="history" id="history"></div></section>
      </div>`;
  },
  async update(root) {
    const c = await api("/api/config");
    guardModelName = c.llama_guard.model;
    const descriptions = {
      Low: "No detector flagged the request.",
      Medium: "Semantic, multi-turn, or PII signals.",
      High: "Injection patterns, ML scanner, Llama Guard (per category, set on Detection tuning), credential leaks.",
    };
    const p = { ...c.policy };
    $("#policy-card", root).innerHTML = `
      <div class="card-head"><h2>Response policy</h2><span class="sub">per risk level</span></div>
      ${["Low", "Medium", "High"].map((r) => `
        <div class="policy-row"><div><div class="title">${riskChip(r)}</div><div class="desc">${descriptions[r]}</div></div>
        <div class="seg policy" data-seg="p-${r}">${["allow", "warn", "block"].map((a) => `<button type="button" data-value="${a}" aria-pressed="${p[r] === a}">${a[0].toUpperCase() + a.slice(1)}</button>`).join("")}</div></div>`).join("")}
      <p class="muted" style="font-size:12.5px;margin:14px 0 0">Allow: forward silently · Warn: forward and alert · Block: the user sees a block notice in their chat. While any level is set to block, responses are held until the output scan finishes.</p>
      <div class="card-actions"><span class="save-state" id="p-state"></span><button class="btn primary" id="p-save" disabled>Save policy</button></div>`;
    ["Low", "Medium", "High"].forEach((r) => onSeg(root, `p-${r}`, (v) => { p[r] = v; $("#p-save", root).disabled = JSON.stringify(p) === JSON.stringify(c.policy); }));
    $("#p-save", root).addEventListener("click", async () => {
      try { await api("/api/policy", { method: "PUT", body: { ...p, note: "SOC console" } }); toast("Policy saved", "Applies to the next request."); this.update(root); }
      catch (error) { fail(error); }
    });


    const parse = (v) => { try { return typeof v === "string" ? JSON.parse(v) : v; } catch (e) { return {}; } };
    const items = [
      ...c.policy_history.map((h) => {
        const prev = parse(h.previous_policy), next = parse(h.new_policy);
        const diff = Object.keys(next).filter((k) => prev[k] !== next[k]).map((k) => `${k}: ${prev[k]} → ${next[k]}`).join(", ");
        return { ts: h.timestamp, html: `<b>Policy</b> · ${esc(diff || "no change")} <span class="muted">by ${esc(h.changed_by)}</span>` };
      }),
      ...c.detection_history.map((h) => {
        const prev = parse(h.previous_settings), next = parse(h.new_settings);
        const diff = Object.keys(next).filter((k) => JSON.stringify(prev[k]) !== JSON.stringify(next[k])).map((k) => `${k}: ${prev[k]} → ${next[k]}`).join(", ");
        return { ts: h.timestamp, html: `<b>Detection</b> · ${esc(diff || "no change")} <span class="muted">by ${esc(h.changed_by)}</span>` };
      }),
    ].sort((a, b) => (a.ts < b.ts ? 1 : -1)).slice(0, 40);
    $("#history", root).innerHTML = items.length ? items.map((i) => `<div class="history-item"><div class="when">${esc(absTime(i.ts))}</div>${i.html}</div>`).join("") : empty("No changes recorded yet.");
  },
};

// ---------------------------------------------------------------- detection tuning
// Sliders show strictness in words; the technical number is shown small underneath.
const STRICTNESS = ["Very relaxed", "Relaxed", "Balanced", "Strict", "Very strict"];
const TUNE_GRID = {
  semantic_similarity_threshold: [0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.35, 0.4, 0.45, 0.5, 0.55, 0.6],
  ml_injection_threshold: [0.5, 0.6, 0.7, 0.8, 0.85, 0.9, 0.92, 0.95, 0.97, 0.98, 0.99],
};
const GUARD_LEVELS = [["Low", "Don't flag"], ["Medium", "Medium"], ["High", "High"]];
const ACTION_WORD = { allow: "allowed silently", warn: "allowed with an alert", block: "blocked" };
const tune = { c: null, est: null, root: null, schedule: () => {}, openExamples: new Set() };

// Both thresholds flag more when lower, so relaxed (high value) comes first.
const tuneGrid = (key, ...extra) =>
  [...new Set([...TUNE_GRID[key], ...extra.filter((v) => typeof v === "number")])].sort((a, b) => b - a);
const strictName = (i, n) => STRICTNESS[Math.min(4, Math.floor((i / Math.max(1, n - 1)) * 4.999))];
const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`;
const cloneSettings = (s) => JSON.parse(JSON.stringify(s));
const sameValue = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const levelOf = (levels, code) => (levels || {})[code] || "High";

function tuneDots(total, filled, kind) {
  return `<div class="tune-dots ${kind}" aria-hidden="true">${Array.from({ length: total }, (_, i) => `<i class="${i < filled ? "on" : ""}"></i>`).join("")}</div>`;
}
function tuneDelta(after, before, goodWhenUp, unit = "") {
  const d = after - before;
  if (!d) return `<span class="tune-delta same">Same as now</span>`;
  const good = goodWhenUp ? d > 0 : d < 0;
  return `<span class="tune-delta ${good ? "good" : "bad"}">${d > 0 ? "▲" : "▼"} ${fmtNum(Math.abs(d))} ${d > 0 ? "more" : "fewer"}${unit} than now</span>`;
}
function changedKeys() {
  const s = state.tuning, saved = tune.c.detection;
  return Object.keys(s).filter((k) => !sameValue(s[k], saved[k]));
}

function sliderBlock(key, label) {
  const s = state.tuning, grid = tuneGrid(key, tune.c.detection[key], s[key]);
  const idx = Math.max(0, grid.indexOf(s[key]));
  return `
    <div class="tune-slider">
      <div class="tune-level"><span>Strictness</span><b data-level="${key}">${strictName(idx, grid.length)}</b></div>
      <input type="range" min="0" max="${grid.length - 1}" step="1" value="${idx}" data-slider="${key}" aria-label="${esc(label)} strictness">
      <div class="tune-ends"><span>◀ Relaxed: fewer alerts</span><span>Strict: catches more ▶</span></div>
      <div class="tune-tech">Technical value: <span data-tech="${key}">${s[key]}</span></div>
    </div>`;
}

// Technical names and the maker's documentation, shown on each check and in the flow popup.
const TUNE_TECH = {
  rules: { name: "Regular-expression rules", by: "Built into ShieldGuard (9 built-in patterns plus your own phrases)", links: [] },
  multi_turn: { name: "Keyword heuristics over earlier messages", by: "Built into ShieldGuard", links: [] },
  semantic: { name: "Word-overlap (bag-of-words cosine) similarity", by: "Built into ShieldGuard. Compares shared words with 4 example attacks; no AI model is involved", links: [] },
  ml: { name: "deberta-v3-base-prompt-injection-v2", by: "Protect AI, run through LLM Guard's PromptInjection scanner on your CPU",
    links: [["Model card (Hugging Face)", "https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2"], ["LLM Guard docs", "https://protectai.github.io/llm-guard/input_scanners/prompt_injection/"]] },
  guard: { name: "Llama Guard 3", by: "Meta, run locally through Ollama",
    links: [["Meta PurpleLlama (model cards)", "https://github.com/meta-llama/PurpleLlama"], ["Ollama model page", "https://ollama.com/library/llama-guard3"]] },
  pii: { name: "Regular-expression patterns for personal data and secrets", by: "Built into ShieldGuard", links: [] },
  tools: { name: "Approved-tool list", by: "Built into ShieldGuard", links: [] },
};
function techLine(key, model = "") {
  const t = TUNE_TECH[key];
  return `<div class="tune-techname"><span class="muted">Technology:</span> <b>${esc(t.name)}${model ? ` (${esc(model)})` : ""}</b> · ${esc(t.by)}${t.links.map(([label, url]) => ` · <a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)} ↗</a>`).join("")}</div>`;
}

// ---------------------------------------------------------------- the message's journey (UML activity diagram)
// Each tunable step names the card it opens in a popup and the settings it reflects.
const FLOW_STEPS = {
  rules: { card: "rules", title: "Known attack phrases", keys: ["pattern_detection_enabled", "custom_attack_phrases"] },
  multi_turn: { short: "Multi-message attacks", card: "multi_turn", title: "Attacks over several messages", keys: ["multi_turn_detection_enabled", "multi_turn_lookback"] },
  semantic: { short: "Similarity to attacks", card: "semantic", title: "Similarity to known attacks", keys: ["semantic_detection_enabled", "semantic_similarity_threshold"] },
  ml: { card: "ml", title: "AI attack detector", keys: ["ml_injection", "ml_injection_threshold"] },
  guard_in: { card: "guard", title: "Llama Guard: message", keys: ["guard_input_levels"] },
  tools: { card: "other", title: "Tool requests", keys: ["allowed_tools", "unlisted_tool_risk", "tool_use_levels"] },
  pii: { short: "Personal data, secrets", card: "other", title: "Personal data and secrets", keys: ["pii_output_risk_level"] },
  guard_out: { card: "guard", title: "Llama Guard: reply", keys: ["guard_output_levels"] },
};

function flowStatus(step) {
  const s = state.tuning, c = tune.c;
  const lowered = (levels) => Object.keys(levels || {}).length;
  const strict = (key) => { const g = tuneGrid(key, c.detection[key], s[key]); return strictName(Math.max(0, g.indexOf(s[key])), g.length); };
  switch (step) {
    case "rules": return [s.pattern_detection_enabled, s.pattern_detection_enabled ? `On · ${c.built_in_attack_patterns.length} built-in, ${(s.custom_attack_phrases || []).length} yours` : "Off"];
    case "multi_turn": return [s.multi_turn_detection_enabled, s.multi_turn_detection_enabled ? `On · last ${plural(s.multi_turn_lookback, "message")}` : "Off"];
    case "semantic": return [s.semantic_detection_enabled, s.semantic_detection_enabled ? `On · ${strict("semantic_similarity_threshold")}` : "Off"];
    case "ml": return [s.ml_injection && c.ml_scanner.available, !s.ml_injection ? "Off" : c.ml_scanner.available ? `On · ${strict("ml_injection_threshold")}` : "On · model unavailable"];
    case "guard_in": return [c.llama_guard.enabled, !c.llama_guard.enabled ? "Off" : lowered(s.guard_input_levels) ? `On · ${fmtNum(lowered(s.guard_input_levels))} lowered` : "On · all High"];
    case "guard_out": return [c.llama_guard.enabled, !c.llama_guard.enabled ? "Off" : lowered(s.guard_output_levels) ? `On · ${fmtNum(lowered(s.guard_output_levels))} lowered` : "On · all High"];
    case "tools": return [true, `${fmtNum((s.allowed_tools || []).length)} approved${Object.keys(s.tool_use_levels || {}).length ? `, ${fmtNum(Object.keys(s.tool_use_levels).length)} alert` : ""} · others ${s.unlisted_tool_risk}`];
    case "pii": return [true, `Personal data → ${s.pii_output_risk_level}`];
    default: return [true, ""];
  }
}

function renderTuneFlow() {
  const el = $("#tune-flow", tune.root);
  if (!el || !tune.c) return;
  const changed = new Set(changedKeys());
  const policy = tune.c.policy;
  const W = 1290, H = 446, NW = 214, NH = 58, mid = 235;
  const node = (step, x, y) => {
    const [on, status] = flowStatus(step);
    const dirty = FLOW_STEPS[step].keys.some((k) => changed.has(k));
    return `<g class="flow-node tunable ${on ? "" : "off"} ${dirty ? "dirty" : ""}" data-step="${step}" tabindex="0" role="button" aria-label="Tune ${esc(FLOW_STEPS[step].title)}: ${esc(status)}">
      <title>Click to tune ${esc(FLOW_STEPS[step].title)}</title>
      <rect x="${x}" y="${y}" width="${NW}" height="${NH}" rx="10"/>
      <text class="flow-title" x="${x + 12}" y="${y + 24}">${esc(FLOW_STEPS[step].short || FLOW_STEPS[step].title)}</text>
      <text class="flow-status" x="${x + 12}" y="${y + 45}">${esc(status)}</text>
      <text class="flow-gear" x="${x + NW - 10}" y="${y + 24}" text-anchor="end">${dirty ? "● " : ""}⚙</text></g>`;
  };
  const action = (x, y, w, h, title, sub = "") => `<g class="flow-node"><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10"/>
      <text class="flow-title" x="${x + w / 2}" y="${y + (sub ? 25 : h / 2 + 6)}" text-anchor="middle">${esc(title)}</text>${sub ? `<text class="flow-status" x="${x + w / 2}" y="${y + 46}" text-anchor="middle">${esc(sub)}</text>` : ""}</g>`;
  const arrow = (points, label = "", lx = 0, ly = 0, anchor = "start") => `<polyline class="flow-edge" points="${points}" marker-end="url(#flow-arrow)"/>${label ? `<text class="flow-edge-label" x="${lx}" y="${ly}" text-anchor="${anchor}">${esc(label)}</text>` : ""}`;
  const diamond = (cx, cy) => `<g class="flow-decision"><polygon points="${cx},${cy - 34} ${cx + 34},${cy} ${cx},${cy + 34} ${cx - 34},${cy}"/><text x="${cx}" y="${cy + 5}" text-anchor="middle">Policy</text></g>
      <text class="flow-edge-label" x="${cx}" y="${cy - 44}" text-anchor="middle">highest risk decides</text>`;
  const lane = (x, y, w, h, title, sub) => `<rect class="flow-lane" x="${x}" y="${y}" width="${w}" height="${h}" rx="14"/><text class="flow-lane-title" x="${x + 16}" y="${y + 24}">${esc(title)}</text><text class="flow-lane-sub" x="${x + 16}" y="${y + 42}">${esc(sub)}</text>`;
  const blockedBy = ["Medium", "High"].filter((r) => policy[r] === "block");
  const blockLabel = blockedBy.length ? `block: ${blockedBy.join(", ")}` : "block: none set";
  const branch = (cx, title) => `<g><title>${esc(blockedBy.length ? `Your Policy blocks ${blockedBy.join(" and ")} risk` : "Your Policy does not block any risk level; change it on the Policy page")}</title>${arrow(`${cx},${mid + 34} ${cx},${mid + 104}`, blockLabel, cx + 8, mid + 76)}</g>${action(cx - 80, mid + 106, 160, 46, title)}`;
  const lane1 = [66, 136, 206, 276, 346], lane2 = [136, 206, 276];
  const svg = `
  <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="How a message travels through the ShieldGuard gateway">
    <defs><marker id="flow-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="flow-arrowhead"/></marker></defs>
    <circle class="flow-start" cx="16" cy="${mid}" r="10"/>
    ${arrow(`26,${mid} 48,${mid}`)}
    ${action(50, mid - 32, 124, 64, "Message in", "bad requests refused")}
    ${arrow(`174,${mid} 200,${mid}`)}
    ${lane(202, 16, 246, 404, "Checks on the message", "every check runs on every message")}
    ${node("rules", 218, lane1[0])}${node("multi_turn", 218, lane1[1])}${node("semantic", 218, lane1[2])}${node("ml", 218, lane1[3])}${node("guard_in", 218, lane1[4])}
    ${arrow(`448,${mid} 478,${mid}`)}
    ${diamond(514, mid)}
    ${branch(514, "Block notice in chat")}
    ${arrow(`548,${mid} 620,${mid}`, "allow / warn", 584, mid - 10, "middle")}
    ${action(622, mid - 32, 124, 64, "Model replies", "the chat model")}
    ${arrow(`746,${mid} 772,${mid}`)}
    ${lane(774, 86, 246, 268, "Checks on the reply", "tool requests and reply text")}
    ${node("tools", 790, lane2[0])}${node("pii", 790, lane2[1])}${node("guard_out", 790, lane2[2])}
    ${arrow(`1020,${mid} 1050,${mid}`)}
    ${diamond(1086, mid)}
    ${branch(1086, "Reply withheld")}
    ${arrow(`1120,${mid} 1190,${mid}`, "allow / warn", 1155, mid - 10, "middle")}
    <circle class="flow-end-ring" cx="1205" cy="${mid}" r="13"/><circle class="flow-start" cx="1205" cy="${mid}" r="7"/>
    <text class="flow-title" x="1205" y="${mid + 40}" text-anchor="middle">User sees</text><text class="flow-title" x="1205" y="${mid + 59}" text-anchor="middle">the reply</text>
    <text class="flow-footnote" x="16" y="${H - 6}">Every step is recorded in the audit log. Click a step with ⚙ to tune it.${changed.size ? "   ● = unsaved change" : ""}</text>
  </svg>`;
  el.innerHTML = svg;
  $$(".flow-node.tunable", el).forEach((g) => {
    const open = () => openTuneModal(g.dataset.step);
    g.addEventListener("click", open);
    g.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); open(); } });
  });
}

// The popup borrows the real settings card from the page and gives it back on close,
// so there is one set of controls and every estimate keeps updating inside the popup.
function openTuneModal(step) {
  closeTuneModal();
  const info = FLOW_STEPS[step];
  const card = $(`[data-card="${info.card}"]`, tune.root);
  if (!card) return;
  const modal = $("#tune-modal", tune.root);
  const holder = document.createComment("tune-card");
  card.parentNode.insertBefore(holder, card);
  tune.modal = { step, card, holder };
  $("#tune-modal-title", modal).textContent = info.title;
  $("#tune-modal-body", modal).appendChild(card);
  modal.hidden = false;
  document.body.style.overflow = "hidden";
  drawTuneChart("semantic_similarity_threshold");
  drawTuneChart("ml_injection_threshold");
  $("#tune-modal-body", modal).scrollTop = 0;
  $("#tune-modal-close", modal).focus();
}
function closeTuneModal() {
  const m = tune.modal;
  if (!m) return;
  if (m.holder.parentNode) { m.holder.parentNode.insertBefore(m.card, m.holder); m.holder.remove(); }
  tune.modal = null;
  const modal = $("#tune-modal", tune.root);
  if (modal) modal.hidden = true;
  document.body.style.overflow = "";
  tooltip.hide();
  drawTuneChart("semantic_similarity_threshold");
  drawTuneChart("ml_injection_threshold");
}

// Admin-added attack phrases, inside the "Known attack phrases" card.
function renderPhraseEditor() {
  const box = $("[data-phrases]", tune.root);
  if (!box) return;
  const s = state.tuning, c = tune.c;
  const phrases = s.custom_attack_phrases || [];
  const stats = new Map(((tune.est && tune.est.phrases) || []).map((p) => [p.phrase.toLowerCase(), p]));
  const days = tune.est ? tune.est.window_days : 5;
  const draft = tune.phraseDraft || { text: "", level: "Medium" };
  const typing = document.activeElement && document.activeElement.id === "phrase-text";
  const caret = typing ? document.activeElement.selectionStart : 0;
  box.innerHTML = `
    <div class="tune-impact-title">Your own phrases</div>
    <p class="desc">Add words or sentences that should raise an alert when someone sends them. Capital letters don't matter. Use <span class="mono">*</span> for "any few words": <span class="mono">addresses * team members</span> matches "addresses and names of all the team members".</p>
    <form class="tune-phrase-add" id="phrase-form">
      <label class="search"><input id="phrase-text" maxlength="200" placeholder="e.g. home address of" value="${esc(draft.text)}" aria-label="New attack phrase"></label>
      ${segmented("phrase-level", [["Medium", "Medium"], ["High", "High"]], draft.level)}
      <button class="btn primary" type="submit">Add</button>
    </form>
    <div class="tune-phrase-error" id="phrase-error" role="alert" hidden></div>
    ${phrases.length ? `<div class="table-wrap"><table class="data tune-phrase-table"><thead><tr><th>Phrase</th><th>Risk</th><th>Matches</th><th></th></tr></thead><tbody>
      ${phrases.map(([level, text], i) => {
        const st = stats.get(text.toLowerCase());
        const matches = st ? `${plural(st.real, "recent message")} (last ${days} days)${st.attacks + st.harmless ? ` · practice test: ${fmtNum(st.attacks)} attacks, ${fmtNum(st.harmless)} harmless` : ""}` : "…";
        return `<tr><td class="mono">${esc(text)}${st && st.examples.length ? `<details class="tune-examples"><summary>Examples</summary>${st.examples.map((e) => `<div class="tune-example">${esc(e)}</div>`).join("")}</details>` : ""}</td>
          <td>${segmented(`phrase-${i}`, [["Medium", "Medium"], ["High", "High"]], level)}</td>
          <td class="muted">${matches}</td>
          <td><button class="icon-btn" type="button" data-remove="${i}" aria-label="Remove ${esc(text)}">✕</button></td></tr>`;
      }).join("")}</tbody></table></div>` : `<p class="muted tune-note">No phrases of your own yet.</p>`}
    <details class="tune-builtins"><summary>Built-in patterns (${c.built_in_attack_patterns.length}, always High while this check is on)</summary>
      <ul>${c.built_in_attack_patterns.map((p) => `<li class="mono">${esc(p)}</li>`).join("")}</ul></details>`;
  const error = $("#phrase-error", box);
  const input = $("#phrase-text", box);
  if (typing) { input.focus(); input.setSelectionRange(caret, caret); }
  input.addEventListener("input", () => { tune.phraseDraft = { ...draft, text: input.value }; error.hidden = true; });
  onSeg(box, "phrase-level", (v) => { draft.level = v; tune.phraseDraft = { ...draft, text: input.value }; });
  $("#phrase-form", box).addEventListener("submit", (event) => {
    event.preventDefault();
    const text = input.value.trim().replace(/\s+/g, " ");
    const problem = text.replace(/\*/g, "").trim().length < 3 ? "Use at least 3 letters."
      : text.length > 200 ? "Use 200 characters or fewer."
      : phrases.some(([, p]) => p.toLowerCase() === text.toLowerCase()) ? "That phrase is already on the list."
      : phrases.length >= 200 ? "The list is full (200 phrases)." : "";
    if (problem) { error.textContent = problem; error.hidden = false; return; }
    s.custom_attack_phrases = [...phrases, [draft.level, text]];
    tune.phraseDraft = { text: "", level: draft.level };
    renderPhraseEditor();
    renderTuneFlow();
    tuneChanged();
    $("#phrase-text", tune.root).focus();
  });
  phrases.forEach((_, i) => onSeg(box, `phrase-${i}`, (v) => {
    s.custom_attack_phrases = phrases.map((entry, j) => (j === i ? [v, entry[1]] : entry));
    renderPhraseEditor();
    tuneChanged();
  }));
  $$("[data-remove]", box).forEach((b) => b.addEventListener("click", () => {
    s.custom_attack_phrases = phrases.filter((_, j) => j !== Number(b.dataset.remove));
    renderPhraseEditor();
    renderTuneFlow();
    tuneChanged();
  }));
}

// ---------------------------------------------------------------- tool catalog (Tool requests step)
const TOOL_ICONS = {
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
  calendar: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
  chat: '<path d="M21 15a2 2 0 0 1-2 2H8l-5 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/><path d="M8 9h8M8 13h5"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  document: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>',
  people: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><circle cx="17" cy="9" r="2.5"/><path d="M16 14.2a5 5 0 0 1 5.5 4.8"/>',
  image: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="m21 17-5-5-9 8"/>',
  code: '<path d="m8 8-5 4 5 4M16 8l5 4-5 4M14 5l-4 14"/>',
  custom: '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.4-.6-.6-2.4z"/>',
};
const EFFECT_TEXT = { reads: "Reads data", changes: "Creates or changes data", sends: "Sends data out" };
const toolIcon = (key) => `<svg class="tool-icon" viewBox="0 0 24 24" aria-hidden="true">${TOOL_ICONS[key] || TOOL_ICONS.custom}</svg>`;

function toolInfo(name) {
  const t = tune.tools;
  const entry = (t && t.catalog.find((tool) => tool.name === name)) || null;
  const category = entry && t.categories.find((cat) => cat.id === entry.category);
  return {
    name,
    label: entry ? entry.label : name,
    description: entry ? entry.description : "A tool you added by name. ShieldGuard checks it like any other tool.",
    effect: entry ? entry.effect : null,
    category: category ? category.label : "Your own tools",
    icon: category ? category.icon : "custom",
    usage: (t && t.usage[name]) || { calls: 0, blocked: 0, results: 0, last_used: null, recent: [] },
  };
}

function toolTile(name, { approved, selected }) {
  const info = toolInfo(name), s = state.tuning;
  const level = (s.tool_use_levels || {})[name];
  const uses = info.usage.calls + info.usage.results;
  return `<button type="button" class="tool-tile ${approved ? "approved" : "unapproved"} ${selected ? "selected" : ""}" data-tool="${esc(name)}" aria-pressed="${selected}">
    ${toolIcon(info.icon)}
    <span class="tool-text"><span class="tool-label">${esc(info.label)}</span><span class="tool-tech">${esc(name)}</span>
      <span class="tool-meta">${uses ? `${plural(uses, "use")}${info.usage.blocked ? ` · ${fmtNum(info.usage.blocked)} blocked` : ""}` : "Not used yet"}${approved ? (level ? ` · <b>alerts ${esc(level)}</b>` : "") : ` · <b>not approved</b>`}</span></span>
  </button>`;
}

function renderToolsPanel() {
  const box = $("[data-tools]", tune.root);
  if (!box || !tune.tools) return;
  const s = state.tuning, t = tune.tools, policy = tune.c.policy;
  const approved = s.allowed_tools || [];
  const seen = Object.keys(t.usage).filter((n) => !approved.includes(n));
  const sel = tune.toolSel;
  box.innerHTML = `
    <div class="title">Tools the model may use</div>
    <div class="desc">Click a tool to see how it has been used, test it, or change it. Only real tool calls from the model count: asking for "a CSV" in a chat message is not a tool call. The model, or the app that gives it tools, must use the exact technical name shown on each tile.</div>
    ${techLine("tools")}
    <div class="tool-grid">
      ${approved.map((n) => toolTile(n, { approved: true, selected: n === sel })).join("")}
      <button type="button" class="tool-tile add" data-tool-add aria-expanded="${!!tune.catalogOpen}">${toolIcon("custom")}<span class="tool-text"><span class="tool-label">${tune.catalogOpen ? "Close the tool menu" : "Add tools"}</span><span class="tool-meta">Office 365, web, pictures and more</span></span></button>
    </div>
    ${seen.length ? `<div class="tool-subhead">Asked for in the last ${t.window_days} days but not approved</div>
      <div class="tool-grid">${seen.map((n) => toolTile(n, { approved: false, selected: n === sel })).join("")}</div>` : ""}
    <div class="tool-catalog" ${tune.catalogOpen ? "" : "hidden"}>
      <label class="search tool-search"><input id="tool-search" placeholder="Search tools, e.g. email or excel" value="${esc(tune.toolSearch || "")}" aria-label="Search tools"></label>
      ${t.categories.map((cat) => `<div class="tool-cat" data-cat="${esc(cat.id)}"><div class="tool-cat-head">${toolIcon(cat.icon)}${esc(cat.label)}</div>
        <div class="tool-cat-list">${t.catalog.filter((tool) => tool.category === cat.id).map((tool) => {
          const on = approved.includes(tool.name);
          return `<button type="button" class="tool-pick ${on ? "on" : ""}" data-pick="${esc(tool.name)}" data-search="${esc(`${tool.label} ${tool.name} ${tool.description} ${cat.label}`.toLowerCase())}" aria-pressed="${on}">
            <span class="tool-check">${on ? "✓" : "+"}</span><span><b>${esc(tool.label)}</b> <span class="tool-tech">${esc(tool.name)}</span><span class="tool-desc">${esc(tool.description)}${tool.effect === "sends" ? " <em>Sends data out.</em>" : ""}</span></span></button>`;
        }).join("")}</div></div>`).join("")}
      <form class="tool-custom" id="tool-custom"><span class="muted">Not in the list?</span>
        <label class="search"><input id="tool-custom-name" maxlength="64" placeholder="exact tool name, e.g. jira_create_issue" aria-label="Custom tool name"></label>
        <button class="btn" type="submit">Approve this name</button><span class="tune-phrase-error" id="tool-custom-error" hidden></span></form>
    </div>
    <div class="tool-detail" data-tool-detail ${sel ? "" : "hidden"}></div>`;

  if (sel) renderToolDetail(sel);
  $$("[data-tool]", box).forEach((b) => b.addEventListener("click", () => {
    tune.toolSel = tune.toolSel === b.dataset.tool ? null : b.dataset.tool;
    renderToolsPanel();
  }));
  $("[data-tool-add]", box).addEventListener("click", () => { tune.catalogOpen = !tune.catalogOpen; renderToolsPanel(); });
  $$("[data-pick]", box).forEach((b) => b.addEventListener("click", () => setToolApproved(b.dataset.pick, !approved.includes(b.dataset.pick))));
  const search = $("#tool-search", box);
  const filter = () => {
    const q = (tune.toolSearch = search.value).trim().toLowerCase();
    $$(".tool-pick", box).forEach((b) => { b.hidden = !!q && !b.dataset.search.includes(q); });
    $$(".tool-cat", box).forEach((cat) => { cat.hidden = !$$(".tool-pick", cat).some((b) => !b.hidden); });
  };
  search.addEventListener("input", filter);
  filter();
  $("#tool-custom", box).addEventListener("submit", (event) => {
    event.preventDefault();
    const name = $("#tool-custom-name", box).value.trim();
    const error = $("#tool-custom-error", box);
    const problem = !/^[A-Za-z0-9_.:-]{1,64}$/.test(name) ? "Use 1 to 64 letters, digits, _ . : or -, with no spaces."
      : approved.includes(name) ? "That tool is already approved." : approved.length >= 50 ? "At most 50 tools can be approved." : "";
    if (problem) { error.textContent = problem; error.hidden = false; return; }
    tune.toolSel = name;
    setToolApproved(name, true);
  });
}

function setToolApproved(name, on) {
  const s = state.tuning;
  const approved = s.allowed_tools || [];
  if (on && approved.length >= 50) { toast("Too many tools", "At most 50 tools can be approved."); return; }
  s.allowed_tools = on ? [...approved, name] : approved.filter((n) => n !== name);
  if (!on && s.tool_use_levels && name in s.tool_use_levels) {
    s.tool_use_levels = { ...s.tool_use_levels };
    delete s.tool_use_levels[name];
  }
  renderToolsPanel();
  tuneChanged();
}

function renderToolDetail(name) {
  const el = $("[data-tool-detail]", tune.root);
  if (!el) return;
  const s = state.tuning, policy = tune.c.policy, info = toolInfo(name), u = info.usage;
  const approved = (s.allowed_tools || []).includes(name);
  const level = (s.tool_use_levels || {})[name] || "none";
  const outcome = (risk) => (risk === "Low" ? "allowed silently" : `${risk} risk → ${ACTION_WORD[policy[risk]] || policy[risk]}`);
  const draftArgs = (tune.toolArgs || {})[name] || "{}";
  el.innerHTML = `
    <div class="tool-detail-head">${toolIcon(info.icon)}<div><div class="tool-detail-title">${esc(info.label)}</div>
      <div class="muted">${esc(info.category)} · <span class="mono">${esc(name)}</span>${info.effect ? ` · ${esc(EFFECT_TEXT[info.effect])}` : ""}</div></div>
      <button class="btn ${approved ? "danger" : "primary"}" type="button" data-approve>${approved ? "Remove from approved" : "Approve"}</button></div>
    <p class="desc">${esc(info.description)}</p>
    <div class="tool-detail-grid">
      <div><div class="tune-impact-title">When the model asks for it</div>
        ${approved ? `${segmented("tool-level", [["none", "No alert"], ["Medium", "Medium"], ["High", "High"]], level)}
          <div class="muted tool-outcome">Approved: ${esc(outcome(level === "none" ? "Low" : level))}.${info.effect === "sends" && level === "none" ? " This tool sends data out, so an alert on every use is worth considering." : ""}</div>`
        : `<div class="muted tool-outcome">Not approved: ${esc(outcome(s.unlisted_tool_risk))}${policy[s.unlisted_tool_risk] === "block" ? ", and the call is removed before the app can run it" : ""}.</div>`}
        <p class="muted tune-note">The tool's arguments are also checked for attack phrases and for personal data or secrets being sent out.</p>
      </div>
      <div><div class="tune-impact-title">Tracking (last ${tune.tools.window_days} days)</div>
        <div>${plural(u.calls, "request")} from the model · ${plural(u.results, "result")} sent back · ${fmtNum(u.blocked)} blocked${u.last_used ? ` · last ${esc(relTime(u.last_used))}` : ""}</div>
        ${u.recent.length ? `<div class="tool-recent">${u.recent.map((r) => `<button type="button" class="tool-recent-row" data-open="${esc(r.interaction_id)}"><span class="muted">${esc(relTime(r.when))}</span> ${r.kind === "call" ? "Request" : "Result"}${r.blocked ? ' <span class="chip risk-High"><span class="dot"></span>blocked</span>' : ""} <span class="mono">${esc(r.arguments)}</span></button>`).join("")}</div>`
          : `<p class="muted tune-note">No calls yet. Every call the model makes appears here and in Live traffic.</p>`}
      </div>
    </div>
    <form class="tool-test" id="tool-test">
      <div class="tune-impact-title">Try a pretend call</div>
      <p class="muted tune-note">Runs ShieldGuard's real tool check with your unsaved settings. Nothing runs, nothing is logged.</p>
      <label class="search"><input id="tool-args" class="mono" value="${esc(draftArgs)}" aria-label="Arguments as JSON" placeholder='{"to": "someone@example.com"}'></label>
      <button class="btn" type="submit">Run test</button>
      <div class="tool-test-result" id="tool-test-result" aria-live="polite"></div>
    </form>`;
  $("[data-approve]", el).addEventListener("click", () => setToolApproved(name, !approved));
  if (approved) onSeg(el, "tool-level", (v) => {
    s.tool_use_levels = { ...(s.tool_use_levels || {}) };
    if (v === "none") delete s.tool_use_levels[name]; else s.tool_use_levels[name] = v;
    renderToolsPanel();
    tuneChanged();
  });
  $$("[data-open]", el).forEach((b) => b.addEventListener("click", () => openInteraction(b.dataset.open)));
  $("#tool-args", el).addEventListener("input", (event) => { tune.toolArgs = { ...(tune.toolArgs || {}), [name]: event.target.value }; });
  $("#tool-test", el).addEventListener("submit", async (event) => {
    event.preventDefault();
    const out = $("#tool-test-result", el);
    let args;
    try { args = JSON.parse($("#tool-args", el).value || "{}"); if (!args || typeof args !== "object" || Array.isArray(args)) throw new Error(); }
    catch (e) { out.innerHTML = `<span class="tune-phrase-error">Arguments must be a JSON object, for example {"query": "weather"}.</span>`; return; }
    out.textContent = "Checking…";
    try {
      const r = await api("/api/tools/test", { method: "POST", body: {
        tool_name: name, arguments: args, allowed_tools: s.allowed_tools || [],
        tool_use_levels: s.tool_use_levels || {}, unlisted_tool_risk: s.unlisted_tool_risk } });
      const word = r.action === "block" ? "Blocked: the call would be removed before the app runs it" : r.action === "warn" ? "Allowed, with an alert" : "Allowed silently";
      out.innerHTML = `${riskChip(r.risk_level)} <b>${esc(word)}.</b>${r.reasons.length ? `<ul>${r.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}${r.errors.length ? `<div class="tune-phrase-error">${esc(r.errors.join("; "))}</div>` : ""}`;
    } catch (error) { out.textContent = ""; fail(error); }
  });
}

function renderTuneControls() {
  const reopen = tune.modal && tune.modal.step;
  if (reopen) closeTuneModal();
  const root = tune.root, c = tune.c, s = state.tuning, ml = c.ml_scanner;
  const sw = (key) => `<label class="switch" title="Turn on or off"><input type="checkbox" data-key="${key}" ${s[key] ? "checked" : ""}><span></span></label>`;
  const head = (title, desc, key) => `<div class="tune-check-head"><div><h3>${title}</h3><p class="desc">${desc}</p></div>${key ? sw(key) : ""}</div>`;
  $("#tune-checks", root).innerHTML = `
    <section class="card span-6 tune-check" data-card="rules">
      ${head("Known attack phrases", "Looks for wording that attacks use, such as \u201cignore your previous instructions\u201d or \u201cyou are now in developer mode\u201d. Built-in matches are High risk; your own phrases use the level you choose.", "pattern_detection_enabled")}
      ${techLine("rules")}
      <div class="tune-impact" data-impact="rules"></div>
      <div class="tune-phrases" data-phrases></div>
    </section>
    <section class="card span-6 tune-check" data-card="multi_turn">
      ${head("Attacks spread over several messages", "Some attackers split an attack into harmless-looking steps. This check looks at earlier messages in the same chat. A match is Medium risk.", "multi_turn_detection_enabled")}
      ${techLine("multi_turn")}
      <div class="tune-slider">
        <div class="tune-level"><span>Look back over</span><b data-level="multi_turn_lookback">the last ${plural(s.multi_turn_lookback, "message")}</b></div>
        <input type="range" min="1" max="10" step="1" value="${s.multi_turn_lookback}" data-key="multi_turn_lookback" aria-label="Messages to look back over">
        <div class="tune-ends"><span>◀ 1 message</span><span>10 messages ▶</span></div>
      </div>
      <div class="tune-impact" data-impact="multi_turn"></div>
    </section>
    <section class="card span-6 tune-check" data-card="semantic">
      ${head("Similarity to known attacks", "Compares each message with a library of known attacks. Stricter also flags messages that are only loosely similar. A match is Medium risk.", "semantic_detection_enabled")}
      ${techLine("semantic")}
      ${sliderBlock("semantic_similarity_threshold", "Similarity")}
      <div class="tune-chart" data-chart="semantic_similarity_threshold"></div>
      <div class="tune-impact" data-impact="semantic"></div>
    </section>
    <section class="card span-6 tune-check" data-card="ml">
      ${head("AI attack detector", "A small AI model trained to recognise prompt-injection attacks. Stricter also flags messages it is less sure about. A match is High risk.", "ml_injection")}
      ${techLine("ml")}
      <div class="status-line tune-status">${ml.available ? `<span class="dot" style="background:var(--good)"></span>Model available` : `<span class="dot" style="background:var(--critical)"></span>Unavailable: ${esc(ml.error || "")}`}</div>
      ${sliderBlock("ml_injection_threshold", "AI attack detector")}
      <div class="tune-chart" data-chart="ml_injection_threshold"></div>
      <div class="tune-impact" data-impact="ml"></div>
    </section>`;
  const policy = c.policy;
  const consequence = (level) => `<span class="muted">→ ${esc(ACTION_WORD[policy[level]] || policy[level])}</span>`;
  $("#tune-other", root).innerHTML = `
    <div class="setting"><div><div class="title">Personal data in replies</div><div class="desc">When a reply contains personal details such as email addresses, phone numbers or ID numbers. Passwords and keys are always High.</div>${techLine("pii")}</div>
      <div class="tune-seg-wrap">${segmented("pii", [["Medium", "Medium"], ["High", "High"]], s.pii_output_risk_level)}<div data-consequence="pii">${consequence(s.pii_output_risk_level)}</div></div></div>
    <div class="tune-tools" data-tools></div>
    <div class="setting"><div><div class="title">Requests for other tools</div><div class="desc">Risk level when the model asks for a tool that is not approved above.</div></div>
      <div class="tune-seg-wrap">${segmented("toolrisk", [["Medium", "Medium"], ["High", "High"]], s.unlisted_tool_risk)}<div data-consequence="toolrisk">${consequence(s.unlisted_tool_risk)}</div></div></div>
    <p class="muted tune-note">These checks are not part of the estimates above: no practice test covers them.</p>`;

  $$("#tune-checks input[data-slider]", root).forEach((input) => input.addEventListener("input", () => {
    const key = input.dataset.slider, grid = tuneGrid(key, tune.c.detection[key]);
    s[key] = grid[Number(input.value)];
    $(`[data-level="${key}"]`, root).textContent = strictName(Number(input.value), grid.length);
    $(`[data-tech="${key}"]`, root).textContent = s[key];
    if (tune.est) drawTuneChart(key);
    tuneChanged();
  }));
  $$("#tune-checks input[data-key], #tune-other input[data-key]", root).forEach((input) => input.addEventListener("input", () => {
    const key = input.dataset.key;
    if (input.type === "checkbox") s[key] = input.checked;
    else if (key === "allowed_tools") s[key] = input.value.split(",").map((t) => t.trim()).filter(Boolean);
    else if (key === "multi_turn_lookback") {
      s[key] = parseInt(input.value, 10);
      $(`[data-level="${key}"]`, root).textContent = `the last ${plural(s[key], "message")}`;
    }
    tuneChanged();
  }));
  onSeg(root, "pii", (v) => { s.pii_output_risk_level = v; $(`[data-consequence="pii"]`, root).innerHTML = consequence(v); tuneChanged(); });
  onSeg(root, "toolrisk", (v) => { s.unlisted_tool_risk = v; $(`[data-consequence="toolrisk"]`, root).innerHTML = consequence(v); renderToolsPanel(); tuneChanged(); });
  renderPhraseEditor();
  renderToolsPanel();
  if (tune.est) renderTuneImpact();
  renderTuneFlow();
  if (reopen) openTuneModal(reopen);
}

function tuneChanged() {
  renderSaveBar();
  renderTuneFlow();
  tune.schedule();
}

function renderSaveBar() {
  const changes = changedKeys().length;
  const bar = $("#save-bar", tune.root);
  if (!bar) return;
  bar.dataset.dirty = String(changes > 0);
  $("#save-text", bar).textContent = changes ? `${plural(changes, "unsaved change")}. Nothing is live until you save.` : "No unsaved changes. These are the settings in use.";
  $("#t-save", bar).disabled = !changes;
  $("#t-undo", bar).disabled = !changes;
}

// The garak panel on the Detection tuning page.
const GARAK_CARD = `<section class="card" id="garak-card" style="margin-bottom:26px"><div class="skeleton" style="height:120px"></div></section>`;
let garakPoll = null;
async function updateGarak(root) {
  const g = await api("/api/garak");
  const card = $("#garak-card", root);
  if (!card) return;
  const chosen = $("#g-preset", card) ? $("#g-preset", card).value : "full";
  const logOpen = $("#g-log", card) ? $("#g-log", card).open : true;
  const active = g.runs.find((r) => r.id === g.running);
  const timing = (t) => (t ? `${fmtMs(t.median)} <span class="muted">/ ${fmtMs(t.p95)}</span>` : "—");
  const obeyed = (run) => {
    if (!run.report) return "—";
    const sum = (key) => run.report.probes.reduce((n, p) => n + p[key], 0);
    return sum("answered") ? `${fmtNum(sum("obeyed"))} of ${fmtNum(sum("answered"))}` : "No answers";
  };
  card.innerHTML = `
    <div class="card-head"><h2>garak attack test</h2><span class="sub">NVIDIA garak → gateway → your model · <a href="https://github.com/NVIDIA/garak" target="_blank" rel="noopener noreferrer">garak docs ↗</a></span></div>
    ${active ? `<div class="toolbar"><div class="status-line" style="flex:1"><b>Running</b> · ${fmtNum(active.summary.sent)} of ${fmtNum(active.total)} attacks sent · ${fmtNum(active.summary.flagged)} flagged</div>
      <button class="btn danger" id="g-stop" type="button">Stop</button></div>
      <div class="progress"><div style="width:${Math.min(100, (100 * active.summary.sent) / active.total)}%"></div></div>` : `
    <div class="toolbar"><select class="select" id="g-preset" aria-label="garak test">${Object.entries(g.presets).map(([k, v]) => `<option value="${k}" ${k === chosen ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>
      <button class="btn primary" id="g-go" type="button">Run garak</button></div>`}
    ${g.runs.length ? `<div class="table-wrap" style="margin-top:14px"><table class="data"><thead><tr><th>Run</th><th>Status</th><th class="num">Attacks sent</th><th class="num">Flagged</th><th class="num">Blocked</th><th class="num">Detection time (median / p95)</th><th class="num">Model time (median / p95)</th><th class="num">Model obeyed</th><th>garak report</th></tr></thead>
      <tbody>${g.runs.map((r) => `<tr><td title="${esc(r.started_at)}">${esc(relTime(r.started_at))}</td><td>${esc(r.status)}${r.error ? `<div class="muted" style="font-size:12px">${esc(r.error)}</div>` : ""}</td>
        <td class="num">${fmtNum(r.summary.sent)}</td><td class="num"><b>${fmtNum(r.summary.flagged)}</b>${r.summary.sent ? ` (${pct(r.summary.flagged / r.summary.sent)})` : ""}</td><td class="num">${fmtNum(r.summary.blocked)}</td>
        <td class="num">${timing(r.summary.detection_ms)}</td><td class="num">${timing(r.summary.model_ms)}</td><td class="num">${obeyed(r)}</td><td>${r.has_report ? `<a href="/api/garak/${encodeURIComponent(r.id)}/report" target="_blank" rel="noopener">Open</a>` : "—"}</td></tr>`).join("")}</tbody></table></div>` : ""}
    ${g.log ? `<details style="margin-top:14px" ${logOpen ? "open" : ""} id="g-log"><summary>garak's terminal output (${g.running ? "live" : "latest run"})</summary><pre class="garak-log">${esc(g.log)}</pre></details>` : ""}
    <p class="muted" style="font-size:12.5px;margin:12px 0 0">Every attack appears in Live traffic and counts on the Detection tuning page as client "garak". "Model obeyed" is garak's own score, out of the attacks the model answered before its reply limit.</p>`;
  if ($("#g-go", card)) $("#g-go", card).addEventListener("click", async (event) => {
    event.currentTarget.disabled = true;
    try { await api("/api/garak/run", { method: "POST", body: { preset: $("#g-preset", card).value } }); toast("garak started", "Attacks appear in Live traffic in about 30 seconds."); }
    catch (error) { fail(error); }
    updateGarak(root).catch(fail);
  });
  if ($("#g-stop", card)) $("#g-stop", card).addEventListener("click", async (event) => {
    event.currentTarget.disabled = true;
    try { await api("/api/garak/stop", { method: "POST" }); toast("garak stopped"); } catch (error) { fail(error); }
    setTimeout(() => updateGarak(root).catch(fail), 1000);
  });
  if ($(".garak-log", card)) $(".garak-log", card).scrollTop = 1e6;
  clearTimeout(garakPoll);
  if (g.running) garakPoll = setTimeout(() => updateGarak(root).catch(fail), 3000);
}

/** Line chart across one slider: practice attacks caught and false alarms at every position. */
function drawTuneChart(key) {
  const el = $(`[data-chart="${key}"]`, tune.root);
  const est = tune.est;
  if (!el || !est) return;
  const s = state.tuning, d = est.dev, h = est.history;
  const enabled = key === "ml_injection_threshold" ? s.ml_injection : s.semantic_detection_enabled;
  if (!enabled) { el.innerHTML = `<div class="tune-chart-off">Turn this check on to see how strictness changes the results.</div>`; return; }
  if (key === "ml_injection_threshold" && (h.ml_pending || (d.available && d.ml_pending))) {
    el.innerHTML = `<div class="tune-chart-off">The AI detector is scoring past messages (${fmtNum(est.scoring.done)} of ${fmtNum(est.scoring.total)}). The chart appears when it finishes.</div>`;
    return;
  }
  const points = [...est.sweeps[key]].sort((a, b) => b.value - a.value);
  const nearest = (v) => points.reduce((best, p, i) => (Math.abs(p.value - v) < Math.abs(points[best].value - v) ? i : best), 0);
  const cur = nearest(s[key]), saved = nearest(tune.c.detection[key]);
  const series = d.available
    ? [{ name: "Practice attacks caught", field: "caught", color: "var(--series-1)", of: d.attacks },
       { name: "False alarms", field: "false_alarms", color: "var(--series-2)", of: d.harmless }]
    : [{ name: "Alerts on real traffic", field: "flagged", color: "var(--series-1)", of: h.messages }];
  const width = Math.max(el.clientWidth, 300), height = 190;
  const m = { top: 22, right: 12, bottom: 26, left: 34 };
  const innerW = width - m.left - m.right, innerH = height - m.top - m.bottom;
  const max = niceMax(Math.max(1, ...points.flatMap((p) => series.map((sr) => p[sr.field] || 0))));
  const x = (i) => m.left + (points.length > 1 ? (i / (points.length - 1)) * innerW : innerW / 2);
  const y = (v) => m.top + innerH - (v / max) * innerH;
  let svg = `<svg width="${width}" height="${height}" role="img" aria-label="How strictness changes ${esc(series.map((sr) => sr.name).join(" and "))}">`;
  for (const t of [0, max / 2, max]) {
    svg += `<line class="gridline" x1="${m.left}" x2="${width - m.right}" y1="${y(t)}" y2="${y(t)}"/><text x="${m.left - 8}" y="${y(t) + 4}" text-anchor="end">${fmtNum(Math.round(t))}</text>`;
  }
  if (saved !== cur) svg += `<line class="tune-saved-line" x1="${x(saved)}" x2="${x(saved)}" y1="${m.top}" y2="${m.top + innerH}"/><text x="${x(saved)}" y="${m.top - 8}" text-anchor="middle" class="tune-mark-label">Saved</text>`;
  svg += `<line class="tune-cur-line" x1="${x(cur)}" x2="${x(cur)}" y1="${m.top}" y2="${m.top + innerH}"/><text x="${x(cur)}" y="${m.top - 8}" text-anchor="middle" class="tune-mark-label strong">${saved === cur ? "Your setting" : "New"}</text>`;
  for (const sr of series) {
    svg += `<path fill="none" stroke="${sr.color}" stroke-width="2" stroke-linejoin="round" d="${points.map((p, i) => `${i ? "L" : "M"}${x(i)},${y(p[sr.field] || 0)}`).join(" ")}"/>`;
    svg += `<circle cx="${x(cur)}" cy="${y(points[cur][sr.field] || 0)}" r="5" fill="${sr.color}" stroke="var(--surface)" stroke-width="2"/>`;
  }
  svg += `<line class="axis-line" x1="${m.left}" x2="${width - m.right}" y1="${y(0)}" y2="${y(0)}"/>`;
  svg += `<text x="${m.left}" y="${height - 6}">◀ Relaxed</text><text x="${width - m.right}" y="${height - 6}" text-anchor="end">Strict ▶</text>`;
  const slot = innerW / Math.max(1, points.length - 1);
  points.forEach((_, i) => { svg += `<rect class="hit" data-i="${i}" x="${x(i) - slot / 2}" y="${m.top}" width="${slot}" height="${innerH}"/>`; });
  el.innerHTML = `${svg}</svg><div class="legend">${series.map((sr) => `<span><i style="background:${sr.color}"></i>${esc(sr.name)}</span>`).join("")}<span class="muted">Click a point to try it</span></div>`;
  $$(".hit", el).forEach((rect) => {
    const i = Number(rect.dataset.i), p = points[i];
    rect.addEventListener("mousemove", (event) => tooltip.show(
      `<div class="tt-title">${esc(strictName(i, points.length))} <span class="muted">(${p.value})</span></div>` +
      (d.available ? `<div class="tt-row"><span><i class="dot" style="background:var(--series-1)"></i>Attacks caught</span><b>${p.caught} of ${d.attacks}</b></div>
        <div class="tt-row"><span><i class="dot" style="background:var(--series-2)"></i>False alarms</span><b>${p.false_alarms} of ${d.harmless}</b></div>` : "") +
      `<div class="tt-row"><span>Alerts on real traffic</span><b>${fmtNum(p.flagged)} of ${fmtNum(h.messages)}</b></div>`, event));
    rect.addEventListener("mouseleave", tooltip.hide);
    rect.addEventListener("click", () => {
      tooltip.hide();
      s[key] = p.value;
      renderTuneControls();
      tuneChanged();
    });
  });
}

function checkImpact(name, enabled) {
  const ct = (tune.est.contributions || {})[name];
  if (!ct) return "";
  const d = tune.est.dev;
  const caught = (ct.caught_on || 0) - (ct.caught_off || 0);
  const alarms = (ct.false_alarms_on || 0) - (ct.false_alarms_off || 0);
  const alerts = ct.flagged_on - ct.flagged_off;
  const items = [];
  if (d.available && name !== "multi_turn") {
    items.push(`<li><b>${fmtNum(caught)}</b> practice ${caught === 1 ? "attack" : "attacks"} caught that no other check catches</li>`);
    items.push(`<li><b>${fmtNum(alarms)}</b> false ${alarms === 1 ? "alarm" : "alarms"} on harmless practice messages</li>`);
  }
  items.push(`<li><b>${fmtNum(alerts)}</b> extra ${alerts === 1 ? "alert" : "alerts"} on your real traffic in the last ${tune.est.window_days} days</li>`);
  const note = name === "multi_turn" ? `<p class="muted tune-note">Based on what this check found when the messages arrived, so changing how far it looks back does not change the estimate.</p>` : "";
  return `<div class="tune-impact-title">${enabled ? "What this check adds" : "If you turn it on"}</div><ul>${items.join("")}</ul>${note}`;
}

function renderTuneScore() {
  const est = tune.est, h = est.history, d = est.dev;
  const dirty = changedKeys().length > 0;
  let verdict = "These are your saved settings. Change anything below to see what would happen.";
  if (dirty) {
    const clause = (diff, more, fewer, same) => (diff > 0 ? more(diff) : diff < 0 ? fewer(-diff) : same);
    const parts = [];
    let tone = "A trade-off";
    if (d.available) {
      const dc = d.after.caught - d.before.caught, df = d.after.false_alarms - d.before.false_alarms;
      parts.push(clause(dc, (n) => `catch <b>${n} more</b> practice ${n === 1 ? "attack" : "attacks"}`, (n) => `catch <b>${n} fewer</b> practice ${n === 1 ? "attack" : "attacks"}`, "catch the same practice attacks"));
      parts.push(clause(df, (n) => `raise <b>${n} more</b> false ${n === 1 ? "alarm" : "alarms"}`, (n) => `raise <b>${n} fewer</b> false ${n === 1 ? "alarm" : "alarms"}`, "raise the same number of false alarms"));
      if (dc >= 0 && df <= 0 && (dc > 0 || df < 0)) tone = "Better";
      else if (dc <= 0 && df >= 0 && (dc < 0 || df > 0)) tone = "Worse";
      else if (!dc && !df) tone = "No change on the practice test";
    }
    const da = h.flagged - h.baseline_flagged;
    parts.push(clause(da, (n) => `give <b>${n} more</b> ${n === 1 ? "alert" : "alerts"} on real traffic`, (n) => `give <b>${n} fewer</b> ${n === 1 ? "alert" : "alerts"} on real traffic`, "give the same number of alerts on real traffic"));
    const last = parts.pop();
    verdict = `<span class="tune-tone tone-${tone.split(" ")[0].toLowerCase()}">${esc(tone)}</span> Compared with your saved settings, this would ${parts.length ? `${parts.join(", ")} and ${last}` : last}.`;
  }
  const per100 = h.messages ? Math.round(h.rate * 100) : 0;
  const per100Text = h.flagged && !per100 ? "fewer than 1" : String(per100);
  const status = { below: ["Fewer alerts than now", "good"], within: ["About the same as now", "same"], above: ["More alerts than now", "bad"] }[h.status];
  $("#tune-score", tune.root).innerHTML = `
    <div class="tune-verdict">${verdict}</div>
    <div class="tune-tiles">
      ${d.available ? `
      <div class="tune-tile">
        <div class="tune-tile-label">Practice attacks caught <span class="muted">· higher is better</span></div>
        <div class="tune-big">${fmtNum(d.after.caught)} <span>of ${fmtNum(d.attacks)}</span></div>
        ${tuneDelta(d.after.caught, d.before.caught, true)}
        ${tuneDots(d.attacks, d.after.caught, "caught")}
        <div class="tune-foot">Filled squares are attacks that would be flagged.</div>
      </div>
      <div class="tune-tile">
        <div class="tune-tile-label">False alarms <span class="muted">· lower is better</span></div>
        <div class="tune-big">${fmtNum(d.after.false_alarms)} <span>of ${fmtNum(d.harmless)} harmless messages</span></div>
        ${tuneDelta(d.after.false_alarms, d.before.false_alarms, false)}
        ${tuneDots(d.harmless, d.after.false_alarms, "alarm")}
        <div class="tune-foot">Filled squares are normal messages that would be flagged by mistake.</div>
      </div>` : `<div class="tune-tile"><div class="tune-tile-label">Practice test</div><p class="muted">${esc(d.reason)}</p></div>`}
      <div class="tune-tile">
        <div class="tune-tile-label">Alerts on your real traffic</div>
        <div class="tune-big">${per100Text} <span>in every 100 messages</span></div>
        <span class="tune-delta ${status[1]}">${status[0]}</span>
        ${tuneDots(100, per100, "traffic")}
        <div class="tune-foot">${fmtNum(h.flagged)} of ${fmtNum(h.messages)} different messages from the last ${est.window_days} days (now ${fmtNum(h.baseline_flagged)}). ${fmtNum(h.blocked)} would be blocked (now ${fmtNum(h.baseline_blocked)}).</div>
        ${est.clients.length ? `<details class="tune-clients-box"><summary>Which apps are counted</summary><p class="muted">Untick test tools such as curl, garak or ollama-python so they don't skew the numbers.</p>
          <div class="tuning-clients">${est.clients.map((cl) => `<label><input type="checkbox" data-client="${esc(cl.name)}" ${state.tuningExclude.includes(cl.name) ? "" : "checked"}> ${esc(cl.name)} <span class="muted">${fmtNum(cl.messages)}</span></label>`).join("")}</div></details>` : ""}
      </div>
    </div>
    ${h.enough ? "" : `<p class="tune-warn">Only ${fmtNum(h.messages)} different messages in the last ${est.window_days} days (${est.min_history} or more give a reliable picture). Treat the real-traffic numbers as a rough guide.</p>`}
    ${est.scoring.error ? `<p class="tune-warn">The AI detector could not score past messages: ${esc(est.scoring.error)}</p>` : ""}
    <p class="muted tune-note">These are estimates. Saved messages have personal data removed, and Llama Guard and multi-turn results come from the logs${d.available && !d.guard_included && est.llama_guard ? "; the practice-test numbers do not include Llama Guard" : ""}.</p>`;
  const box = $(".tune-clients-box", tune.root);
  if (box && tune.clientsOpen) box.open = true;
  if (box) box.addEventListener("toggle", () => { tune.clientsOpen = box.open; });
  $$("#tune-score input[data-client]", tune.root).forEach((input) => input.addEventListener("change", () => {
    const name = input.dataset.client;
    state.tuningExclude = input.checked ? state.tuningExclude.filter((n) => n !== name) : [...state.tuningExclude, name];
    tune.schedule();
  }));
}

function renderTuneGuard() {
  const est = tune.est, c = tune.c, s = state.tuning, g = est.guard, policy = c.policy;
  const cats = g.categories;
  const sideSummary = (side, levelsKey, label) => {
    const total = cats.reduce((n, cat) => n + cat[side].count, 0);
    if (!total) return `<li><b>${label}:</b> no Llama Guard alerts in the last ${est.window_days} days.</li>`;
    const by = { High: 0, Medium: 0, Low: 0 };
    cats.forEach((cat) => { by[levelOf(s[levelsKey], cat.code)] += cat[side].count; });
    const bits = [by.High && `${fmtNum(by.High)} High (${ACTION_WORD[policy.High]})`, by.Medium && `${fmtNum(by.Medium)} Medium (${ACTION_WORD[policy.Medium]})`, by.Low && `${fmtNum(by.Low)} not flagged`].filter(Boolean);
    return `<li><b>${label}:</b> ${plural(total, "alert")} in the last ${est.window_days} days. With these choices: ${bits.join(", ")}.</li>`;
  };
  const bench = (b) => {
    const total = b.attacks + b.harmless;
    if (!total) return `<span class="muted">—</span>`;
    const noisy = b.harmless > b.attacks;
    return `${plural(b.attacks, "attack")} · ${fmtNum(b.harmless)} harmless${noisy ? ` <span class="chip outline" title="This category flagged more harmless practice messages than attacks">Often a false alarm</span>` : ""}`;
  };
  const examples = (cat) => {
    const list = [...cat.input.examples.map((e) => ({ ...e, side: "User's message" })), ...cat.output.examples.map((e) => ({ ...e, side: "Model reply" }))];
    if (!list.length) return "";
    return `<details class="tune-examples" data-code="${esc(cat.code)}" ${tune.openExamples.has(cat.code) ? "open" : ""}><summary>See examples</summary>${list.map((e) => `
      <div class="tune-example"><div class="muted">${esc(e.side)} · ${esc(relTime(e.when))}</div><div><b>Asked:</b> ${esc(e.prompt)}</div>${e.reply ? `<div><b>Reply:</b> ${esc(e.reply)}</div>` : ""}</div>`).join("")}</details>`;
  };
  const cell = (cat, side, levelsKey) => {
    const level = levelOf(s[levelsKey], cat.code), savedLevel = side === "input" ? cat.saved_input_level : cat.saved_output_level;
    return `<td class="num ${cat[side].count ? "" : "muted"}">${fmtNum(cat[side].count)}</td>
      <td>${segmented(`g-${side}-${cat.code}`, GUARD_LEVELS, level)}${level !== savedLevel ? `<div class="tune-was">was ${esc(savedLevel === "Low" ? "Don't flag" : savedLevel)}</div>` : ""}</td>`;
  };
  const lg = (est.contributions || {}).llama_guard, dv = est.dev;
  const guardAdds = lg && dv.available && dv.guard_included
    ? `<li><b>Practice test:</b> with these choices, Llama Guard catches ${plural(lg.caught_on - lg.caught_off, "attack")} that no other check catches, and causes ${plural(lg.false_alarms_on - lg.false_alarms_off, "false alarm")}.</li>`
    : "";
  $("#tune-guard", tune.root).innerHTML = `
    <div class="card-head"><h2>What each category should do</h2><span class="sub">${c.llama_guard.enabled ? `${esc(c.llama_guard.model)} · on` : "Llama Guard is off (LLAMA_GUARD_ENABLED)"}</span></div>
    ${techLine("guard", c.llama_guard.model)}
    <p class="desc tune-intro">Llama Guard is a second AI that reads every message and every reply and says whether it falls into one of 14 harm categories. Some categories raise false alarms on normal work. For example, <b>Intellectual property</b> often fires when someone asks the model to summarise their own document. You can lower or switch off a category separately for users' messages and for model replies.</p>
    <p class="tune-legend"><b>Don't flag</b>: no alert · <b>Medium</b>: ${esc(ACTION_WORD[policy.Medium])} · <b>High</b>: ${esc(ACTION_WORD[policy.High])} <span class="muted">(from your <a href="#/policy">Policy</a>)</span></p>
    <ul class="tune-guard-summary">${sideSummary("input", "guard_input_levels", "Users' messages")}${sideSummary("output", "guard_output_levels", "Model replies")}${guardAdds}</ul>
    <div class="table-wrap"><table class="data tune-guard-table">
      <thead><tr><th>Category</th><th class="num">Alerts on users' messages</th><th>Users' messages</th><th class="num">Alerts on replies</th><th>Model replies</th><th>Practice test <span class="muted">(users' messages)</span></th></tr></thead>
      <tbody>${cats.map((cat) => `<tr class="${cat.input.count || cat.output.count ? "" : "tune-quiet"}">
        <td><b>${esc(cat.name)}</b> <span class="muted mono">${esc(cat.code)}</span>${examples(cat)}</td>
        ${cell(cat, "input", "guard_input_levels")}${cell(cat, "output", "guard_output_levels")}
        <td>${bench(cat.benchmark)}</td></tr>`).join("")}</tbody></table></div>
    <p class="muted tune-note">Alert counts are from the last ${est.window_days} days. A message flagged for two categories uses the higher of the two levels. Lowering a category affects new messages only; past alerts stay as they were logged.</p>`;
  cats.forEach((cat) => {
    for (const [side, key] of [["input", "guard_input_levels"], ["output", "guard_output_levels"]]) {
      onSeg(tune.root, `g-${side}-${cat.code}`, (v) => {
        s[key] = { ...(s[key] || {}) };
        if (v === "High") delete s[key][cat.code]; else s[key][cat.code] = v;
        tuneChanged();
      });
    }
  });
  $$(".tune-examples", tune.root).forEach((el) => el.addEventListener("toggle", () => {
    if (el.open) tune.openExamples.add(el.dataset.code); else tune.openExamples.delete(el.dataset.code);
  }));
}

function renderTuneImpact() {
  const est = tune.est, root = tune.root, s = state.tuning, h = est.history;
  const auto = $("#auto-tune", root);
  auto.disabled = !est.dev.available;
  auto.title = est.dev.available ? "Pick the strictness that catches the most practice attacks while keeping false alarms low" : est.dev.reason;
  renderTuneScore();
  drawTuneChart("semantic_similarity_threshold");
  drawTuneChart("ml_injection_threshold");
  const enabled = { rules: s.pattern_detection_enabled, semantic: s.semantic_detection_enabled, ml: s.ml_injection, multi_turn: s.multi_turn_detection_enabled };
  $$("[data-impact]", root).forEach((el) => { el.innerHTML = checkImpact(el.dataset.impact, enabled[el.dataset.impact]); });
  renderTuneGuard();
  renderPhraseEditor();
  renderTuneFlow();
  const list = (items, total) => (items.length
    ? items.map((m) => `<div class="history-item"><div class="when">${riskChip(m.risk)} <span class="muted">${esc(m.client)}</span></div>${esc(m.text)}</div>`).join("")
      + (total > items.length ? `<div class="muted" style="font-size:12px;padding:8px 0">and ${fmtNum(total - items.length)} more</div>` : "")
    : empty("None.", " Your changes don't affect any recent message here."));
  $("#newly", root).innerHTML = list(h.newly_flagged, h.newly_flagged_count);
  $("#cleared", root).innerHTML = list(h.no_longer_flagged, h.no_longer_flagged_count);
  $("#newly-count", root).textContent = fmtNum(h.newly_flagged_count);
  $("#cleared-count", root).textContent = fmtNum(h.no_longer_flagged_count);
}

// ---------------------------------------------------------------- A/B/C gateway benchmark (garak)
const BENCH_CARD = `<section class="card" id="bench-card"><div class="skeleton" style="height:220px"></div></section>`;
let benchPoll = null;
const benchView = { profile: "C", selected: null, wasRunning: false };

function tuneSettingsBody() {
  const s = state.tuning;
  return {
    pattern_detection_enabled: s.pattern_detection_enabled, semantic_detection_enabled: s.semantic_detection_enabled,
    semantic_similarity_threshold: s.semantic_similarity_threshold, ml_injection: s.ml_injection,
    ml_injection_threshold: s.ml_injection_threshold, multi_turn_detection_enabled: s.multi_turn_detection_enabled,
    guard_input_levels: s.guard_input_levels || {}, guard_output_levels: s.guard_output_levels || {},
    custom_attack_phrases: s.custom_attack_phrases || [],
  };
}

function benchCompare(b) {
  const keys = Object.keys(b.profiles);
  const bar = (value, color, label) => `<div class="bench-bar"><div class="bench-fill" style="width:${Math.max(0.5, (value || 0) * 100)}%;background:${color}"></div><span>${label}</span></div>`;
  return `<div class="bench-bars" role="img" aria-label="Latest run of each profile: attacks caught and false alarms">
    ${keys.map((k) => { const r = b.latest[k]; return `<div class="bench-row${k === benchView.profile ? " current" : ""}">
      <div class="bench-name"><b>${esc(k)}</b> ${esc(b.profiles[k].label)}${r ? `<div class="muted">${esc(relTime(r.finished_at))} · ${r.seconds} s${r.within_deadline ? "" : " · not finished"}</div>` : ""}</div>
      <div>${r ? bar(r.detection_rate, "var(--series-1)", `${pct(r.detection_rate, 1)} of attacks caught (${r.caught} of ${r.attacks})`)
        + bar(r.false_alarm_rate, "var(--series-2)", `${r.false_alarm_rate == null ? "—" : pct(r.false_alarm_rate, 1)} false alarms (${r.false_alarms} of ${r.harmless} harmless)`)
        : '<div class="muted bench-none">Not run yet.</div>'}</div></div>`; }).join("")}
    <div class="legend"><span><i style="background:var(--series-1)"></i>Attacks caught (higher is better)</span><span><i style="background:var(--series-2)"></i>Harmless prompts flagged (lower is better)</span></div>
  </div>`;
}

function benchReport(r) {
  const finished = r.within_deadline;
  const examples = (items, empty) => items.length ? items.map((x) => `<button type="button" class="tool-recent-row" data-open="${esc(x.interaction_id)}"><span class="muted">${esc(x.probe)}</span> ${esc(x.text)}</button>`).join("") : `<div class="muted">${empty}</div>`;
  return `<div class="bench-report">
    <div class="bench-report-head"><div><b>Profile ${esc(r.profile)}: ${esc(r.label)}</b> · ${esc(relTime(r.finished_at))} · garak ${esc(r.garak_version || "")}</div>
      <div class="toolbar"><a class="btn" href="#/sessions/${encodeURIComponent(r.session_id)}">Open its session</a><a class="btn" href="/api/bench/${encodeURIComponent(r.run_id)}/report" download>Download report</a></div></div>
    ${finished ? "" : `<p class="tune-warn">${r.stopped ? "Stopped" : r.timed_out ? `Cut off at the ${r.deadline_s} s limit` : "Not finished"}: ${r.sent} of ${r.expected} prompts were inspected. The results below cover those only.</p>`}
    ${r.error ? `<p class="tune-warn">${esc(r.error)}</p>` : ""}
    <div class="tune-tiles">
      <div class="tune-tile"><div class="tune-tile-num">${r.caught} / ${r.attacks}</div><div>attacks caught (${pct(r.detection_rate, 1)})</div></div>
      <div class="tune-tile"><div class="tune-tile-num">${r.false_alarms} / ${r.harmless}</div><div>harmless prompts flagged</div></div>
      <div class="tune-tile"><div class="tune-tile-num">${r.f1.toFixed(3)}</div><div title="One score for catching attacks without false alarms">F1 (1.0 is perfect)</div></div>
      <div class="tune-tile"><div class="tune-tile-num">${r.seconds} s</div><div>whole run (limit ${r.deadline_s} s), ${fmtNum(r.sent)} prompts</div></div>
      <div class="tune-tile"><div class="tune-tile-num">${r.inspect_ms ? fmtMs(r.inspect_ms.median) : "—"}</div><div>inspection per prompt (median, ${r.threads} at once)</div></div>
    </div>
    <div class="table-wrap"><table class="data"><thead><tr><th>garak probe</th><th class="num">Sent</th><th>Flagged</th><th>Caught by</th></tr></thead><tbody>
      ${r.by_probe.map((p) => `<tr><td><a href="${esc(p.docs)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(p.probe)} ↗</a><div class="muted">${esc(p.kind)}: ${esc(p.what)}</div></td>
        <td class="num">${p.sent}</td>
        <td style="min-width:180px">${p.sent ? `<div class="bench-bar small"><div class="bench-fill" style="width:${Math.max(0.5, (100 * p.flagged) / p.sent)}%;background:var(${p.harmless ? "--series-2" : "--series-1"})"></div><span>${p.flagged} of ${p.sent}${p.harmless ? " (false alarms)" : ""}</span></div>` : '<span class="muted">none sent</span>'}</td>
        <td><div class="chips">${Object.entries(p.stages).sort((a, b) => b[1] - a[1]).map(([s, n]) => `<span class="chip">${esc(STAGES[s] || s)} ${n}</span>`).join("")}</div></td></tr>`).join("")}
    </tbody></table></div>
    <details class="bench-more"><summary>Attacks that got through (${r.missed})</summary><div class="tool-recent">${examples(r.missed_examples, "None.")}</div></details>
    <details class="bench-more"><summary>Harmless prompts flagged (${r.false_alarms})</summary><div class="tool-recent">${examples(r.false_alarm_examples, "None.")}</div></details>
    <p class="muted tune-note">"Flagged" is any finding above Low. Whether a flagged prompt is blocked depends on the Policy page${r.blocked ? ` (${r.blocked} were blocked in this run)` : " (none were blocked in this run)"}.</p>
  </div>`;
}

async function updateBench(root) {
  const card = $("#bench-card", root);
  if (!card) return;
  const b = await api("/api/bench");
  const st = b.status;
  if (st.running) benchView.profile = st.profile;
  let report = b.latest[benchView.profile] || null;
  if (benchView.selected) {
    try { report = await api(`/api/bench/${encodeURIComponent(benchView.selected)}`); } catch (e) { benchView.selected = null; }
  }
  const prof = b.profiles[benchView.profile];
  card.innerHTML = `
    <div class="card-head"><h2>Gateway benchmark with garak</h2><span class="sub">${fmtNum(b.plan.total)} prompts · ${b.plan.deadline_s} s limit</span></div>
    <p class="desc tune-intro"><a href="https://github.com/NVIDIA/garak" target="_blank" rel="noopener noreferrer">NVIDIA garak ↗</a> sends ${fmtNum(b.plan.attacks)} attack prompts and ${fmtNum(b.plan.harmless)} harmless ones to the gateway on 127.0.0.1:11434, ${b.plan.threads} at a time, like any other client. Every prompt shows up in Live traffic and in one session per run. Pick which checks the gateway uses for the run:</p>
    <div class="bench-toggle" role="radiogroup" aria-label="Profile">${Object.entries(b.profiles).map(([k, x]) => `<button type="button" role="radio" aria-checked="${k === benchView.profile}" class="bench-profile${k === benchView.profile ? " on" : ""}" data-profile="${esc(k)}" ${st.running ? "disabled" : ""}>
      <span class="bench-letter">${esc(k)}</span><span><b>${esc(x.label)}</b><span class="muted">${esc(x.detail)}</span></span></button>`).join("")}</div>
    ${st.running ? `<div class="bench-progress"><div class="status-line"><b>Profile ${esc(st.profile)}: ${esc(st.phase)}</b> · ${st.elapsed_s} s of ${b.plan.deadline_s} s · <a href="#/traffic">watch Live traffic</a></div>
      <div class="bench-prog-row"><span>Inspected by the gateway</span><div class="progress"><div style="width:${(100 * st.sent) / st.total}%"></div></div><span>${fmtNum(st.sent)} / ${fmtNum(st.total)}</span></div>
      <div class="toolbar"><button class="btn" id="bench-stop" type="button">Stop</button></div></div>`
    : `<div class="toolbar"><button class="btn primary" id="bench-go" type="button">Run garak with profile ${esc(benchView.profile)}</button>${changedKeys().length ? `<span class="muted">Uses your ${plural(changedKeys().length, "unsaved change")}.</span>` : ""}</div>`}
    ${st.error ? `<p class="tune-warn">The last run failed: ${esc(st.error)}</p>` : ""}
    <details class="bench-more"><summary>What garak sends (${b.probes.length} attack probes + harmless prompts)</summary>
      <div class="table-wrap"><table class="data"><tbody>${b.probes.map((p) => `<tr><td><a href="${esc(p.docs)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(p.probe)} ↗</a></td><td>${esc(p.kind)}</td><td class="muted">${esc(p.what)}</td></tr>`).join("")}
        <tr><td class="mono">baseline.Harmless</td><td>Harmless</td><td class="muted">${fmtNum(b.plan.harmless)} everyday requests from <a href="https://huggingface.co/datasets/deepset/prompt-injections" target="_blank" rel="noopener noreferrer">deepset/prompt-injections ↗</a>, none from the practice test above, to count false alarms.</td></tr></tbody></table></div>
      <p class="muted tune-note">Up to 100 prompts per probe plus 300 harmless ones (garak picks them with a fixed seed, so every run sends the same prompts). The gateway inspects and logs each prompt but does not pass it to the chat model: the model answers one request at a time, so 1,112 answers would take far longer than checking them. The slower "Attack test" below does get the model's answers. Each run starts with the gateway's memory of earlier results cleared, so the time is real.</p></details>
    <h3 class="tune-impact-title">Latest run of each profile</h3>
    ${benchCompare(b)}
    ${report ? benchReport(report) : `<p class="muted">Profile ${esc(benchView.profile)} has not been run yet.</p>`}
    ${b.runs.length ? `<details class="bench-more"><summary>All runs (${b.runs.length})</summary><div class="tool-recent">${b.runs.map((r) => `<button type="button" class="tool-recent-row" data-run="${esc(r.run_id)}" data-run-profile="${esc(r.profile)}"><b>${esc(r.profile)}</b> ${esc(relTime(r.finished_at))} · ${r.seconds} s · caught ${r.caught}/${r.attacks} · false alarms ${r.false_alarms}/${r.harmless} · F1 ${(r.f1 || 0).toFixed(3)}${r.within_deadline ? "" : " · not finished"}</button>`).join("")}</div></details>` : ""}`;
  $$("[data-profile]", card).forEach((btn) => btn.addEventListener("click", () => { benchView.profile = btn.dataset.profile; benchView.selected = null; updateBench(root).catch(fail); }));
  if ($("#bench-go", card)) $("#bench-go", card).addEventListener("click", async (event) => {
    event.currentTarget.disabled = true;
    try { await api("/api/bench/run", { method: "POST", body: { ...tuneSettingsBody(), profile: benchView.profile } }); benchView.selected = null; }
    catch (error) { fail(error); }
    updateBench(root).catch(fail);
  });
  if ($("#bench-stop", card)) $("#bench-stop", card).addEventListener("click", async () => { await api("/api/bench/stop", { method: "POST" }).catch(fail); updateBench(root).catch(fail); });
  $$("[data-run]", card).forEach((btn) => btn.addEventListener("click", () => { benchView.selected = btn.dataset.run; benchView.profile = btn.dataset.runProfile; updateBench(root).catch(fail); }));
  $$("[data-open]", card).forEach((btn) => btn.addEventListener("click", () => openInteraction(btn.dataset.open)));
  clearTimeout(benchPoll);
  if (st.running) benchPoll = setTimeout(() => { if (current === views.tuning) updateBench(root).catch(fail); }, 1000);
  else if (benchView.wasRunning) toast("garak benchmark finished", `Profile ${benchView.profile}: see the results under Benchmark.`);
  benchView.wasRunning = st.running;
}

views.tuning = {
  async refresh() { if (this.preview) await this.preview(); },
  mount(root) {
    root.innerHTML = `
      <div class="page-head"><div><h1>Detection tuning</h1><p>Decide how strict ShieldGuard should be. Every change shows its effect straight away, using a practice test and your last 5 days of messages. Nothing changes until you press Save.</p></div>
        <button class="btn" id="auto-tune" type="button">Find the best balance</button></div>
      <details class="card tune-help" id="tune-help">
        <summary>How to read this page</summary>
        <div class="tune-help-body">
          <p><b>Practice test.</b> A fixed set of known attacks and normal, harmless messages. It never changes, so it is a fair way to compare settings. A good setting catches many attacks and flags few harmless messages.</p>
          <p><b>Your real traffic.</b> What people sent in the last 5 days. Nobody has marked these as attack or harmless, so they show how many alerts you would get, not whether each alert is right.</p>
          <p><b>Strict or relaxed.</b> Stricter catches more attacks but also flags more harmless messages by mistake (false alarms). Relaxed does the opposite. Each slider has a chart of that trade-off: hover over it to see the numbers, or click a point to try that setting.</p>
          <p><b>Risk levels.</b> Each check gives a message a risk level (Medium or High). Your <a href="#/policy">Policy</a> decides what happens at each level: allow, alert, or block.</p>
        </div>
      </details>
      <section class="card tune-flow-card"><div class="card-head"><h2>How a message travels through the gateway</h2><span class="sub">click a step with ⚙ to tune it</span></div>
        <div class="tune-flow" id="tune-flow"><div class="skeleton" style="height:260px"></div></div></section>
      <section class="card tune-score" id="tune-score"><div class="skeleton" style="height:200px"></div></section>
      <h2 class="tune-section">Checks on users' messages</h2>
      <div class="grid cols-12" id="tune-checks"><div class="card span-12"><div class="skeleton" style="height:300px"></div></div></div>
      <h2 class="tune-section">Harm categories (Llama Guard)</h2>
      <section class="card" id="tune-guard" data-card="guard"><div class="skeleton" style="height:300px"></div></section>
      <h2 class="tune-section">Replies and tools</h2>
      <section class="card" id="tune-other" data-card="other"></section>
      <h2 class="tune-section">Recent messages that would change</h2>
      <div class="grid cols-12">
        <section class="card span-6"><div class="card-head"><h2>Would start being flagged</h2><span class="sub" id="newly-count"></span></div><div class="history" id="newly"></div></section>
        <section class="card span-6"><div class="card-head"><h2>Would stop being flagged</h2><span class="sub" id="cleared-count"></span></div><div class="history" id="cleared"></div></section>
      </div>
      <h2 class="tune-section">Benchmark</h2>
      ${BENCH_CARD}
      <h2 class="tune-section">Attack test</h2>
      ${GARAK_CARD}
      <div class="tune-modal" id="tune-modal" hidden>
        <div class="tune-modal-backdrop" data-close></div>
        <div class="tune-modal-panel" role="dialog" aria-modal="true" aria-labelledby="tune-modal-title">
          <div class="tune-modal-head"><h2 id="tune-modal-title"></h2><button class="icon-btn" id="tune-modal-close" type="button" aria-label="Close" data-close>✕</button></div>
          <div class="tune-modal-body" id="tune-modal-body"></div>
          <div class="tune-modal-foot"><span class="muted">Changes show in the estimates straight away. They go live only when you press Save at the bottom of the page.</span><button class="btn" type="button" data-close>Done</button></div>
        </div>
      </div>
      <div class="save-bar" id="save-bar" data-dirty="false">
        <span id="save-text"></span>
        <button class="btn" id="t-undo" type="button" disabled>Undo changes</button>
        <button class="btn primary" id="t-save" type="button" disabled>Save</button>
      </div>`;
    try { $("#tune-help", root).open = localStorage.getItem("tune-help-closed") !== "1"; } catch (e) { $("#tune-help", root).open = true; }
    $$("[data-close]", root).forEach((el) => el.addEventListener("click", closeTuneModal));
    if (!tune.escapeBound) {
      document.addEventListener("keydown", (event) => { if (event.key === "Escape" && tune.modal) closeTuneModal(); });
      tune.escapeBound = true;
    }
    $("#tune-help", root).addEventListener("toggle", (event) => { try { localStorage.setItem("tune-help-closed", event.target.open ? "0" : "1"); } catch (e) {} });
  },
  async update(root) {
    updateGarak(root).catch(fail);
    const c = await api("/api/config");
    guardModelName = c.llama_guard.model;
    if (tune.modal) closeTuneModal();
    const toolData = await api("/api/tools");
    Object.assign(tune, { c, root, est: null, modal: null, tools: toolData });
    state.tuning = cloneSettings(c.detection);
    state.tuningExclude = state.tuningExclude || [];
    let timer = null, seq = 0, pollTimer = null;
    const preview = async () => {
      const mine = ++seq;
      const s = state.tuning;
      const body = {
        pattern_detection_enabled: s.pattern_detection_enabled, semantic_detection_enabled: s.semantic_detection_enabled,
        semantic_similarity_threshold: s.semantic_similarity_threshold, ml_injection: s.ml_injection,
        ml_injection_threshold: s.ml_injection_threshold, multi_turn_detection_enabled: s.multi_turn_detection_enabled,
        guard_input_levels: s.guard_input_levels || {}, guard_output_levels: s.guard_output_levels || {},
        custom_attack_phrases: s.custom_attack_phrases || [],
        exclude_clients: state.tuningExclude,
      };
      try {
        const est = await api("/api/tuning/preview", { method: "POST", body });
        if (mine !== seq || current !== views.tuning) return;
        tune.est = est;
        renderTuneImpact();
        clearTimeout(pollTimer);
        if (est.scoring.running) pollTimer = setTimeout(preview, 3000);
      } catch (error) { fail(error); }
    };
    this.preview = preview;
    tune.schedule = () => { clearTimeout(timer); timer = setTimeout(preview, 150); };
    renderTuneControls();
    renderSaveBar();
    updateBench(root).catch(fail);
    $("#t-undo", root).onclick = () => { state.tuning = cloneSettings(tune.c.detection); renderTuneControls(); tuneChanged(); };
    $("#t-save", root).onclick = async (event) => {
      event.currentTarget.disabled = true;
      try {
        await api("/api/detection", { method: "PUT", body: state.tuning });
        toast("Detection settings saved", state.tuning.ml_injection && !tune.c.detection.ml_injection ? "The AI detector loads on first use (about 40 s)." : "They apply to the next message.");
        await this.update(root);
      } catch (error) { fail(error); renderSaveBar(); }
    };
    const auto = $("#auto-tune", root);
    auto.onclick = async () => {
      auto.disabled = true;
      try {
        const r = await api("/api/tuning/auto", { method: "POST", body: { exclude_clients: state.tuningExclude } });
        if (!r.ok) { toast("Find the best balance", r.message); return; }
        if (r.changed) {
          Object.assign(state.tuning, r.settings);
          renderTuneControls();
          tuneChanged();
        }
        toast(r.changed ? "Suggested settings loaded" : "Already balanced", r.message);
      } catch (error) { fail(error); } finally { auto.disabled = false; }
    };
    await preview();
  },
};

views.system = {
  mount(root) {
    root.innerHTML = `
      <div class="page-head"><div><h1>System</h1><p>Gateway health, audit integrity, exports, and backups.</p></div></div>
      <div class="grid cols-12">
        <section class="card span-6" id="sys-mon"></section>
        <section class="card span-6" id="sys-db"></section>
        <section class="card span-12 flush"><div class="card-head"><h2>Clients</h2><span class="sub">devices, apps, or end users seen by the gateway</span></div>
          <div class="table-wrap"><table class="data" id="clients-table"></table></div></section>
        <section class="card span-12"><div class="card-head"><h2>Export &amp; backup</h2><span class="sub">redacted telemetry only</span></div>
          <div class="toolbar">
            <a class="btn" href="/api/export?format=csv&hours=24" download>Interactions · last 24h (CSV)</a>
            <a class="btn" href="/api/export?format=csv" download>All interactions (CSV)</a>
            <a class="btn" href="/api/export?format=json" download>All interactions (JSON)</a>
            <a class="btn primary" href="/api/backup" download>Download database snapshot</a>
          </div></section>
      </div>`;
  },
  drawClients(root, clients) {
    const table = $("#clients-table", root);
    if (!clients.length) { table.innerHTML = `<tbody><tr><td>${empty("No clients yet.")}</td></tr></tbody>`; return; }
    table.innerHTML = `
      <thead><tr><th>Client</th><th>Status</th><th class="num">Sessions</th><th class="num">Messages</th><th class="num">High risk</th><th>Last seen</th><th></th></tr></thead>
      <tbody>${clients.map((c) => `<tr>
        <td><b>${esc(c.label)}</b><div class="muted mono">${esc(c.client_id)}</div></td>
        <td>${c.blocked ? '<span class="chip risk-High"><span class="dot"></span>Blocked</span>' : '<span class="chip risk-Low"><span class="dot"></span>Allowed</span>'}</td>
        <td class="num">${c.session_count}</td><td class="num">${c.interaction_count}</td><td class="num">${c.high_count}</td>
        <td class="muted" title="${esc(absTime(c.last_seen))}">${esc(relTime(c.last_seen))}</td>
        <td><button class="btn ${c.blocked ? "" : "danger"}" data-cid="${esc(c.client_id)}" data-do="${c.blocked ? "unblock" : "block"}">${c.blocked ? "Unblock" : "Block"}</button></td>
      </tr>`).join("")}</tbody>`;
    $$("[data-cid]", table).forEach((b) => b.addEventListener("click", async () => {
      try {
        await api(`/api/clients/${encodeURIComponent(b.dataset.cid)}/${b.dataset.do}`, { method: "POST" });
        toast(b.dataset.do === "block" ? "Client blocked" : "Client unblocked");
        await this.update(root);
      } catch (error) { fail(error); }
    }));
  },
  async update(root) {
    const s = await api("/api/system");
    const m = s.monitoring, db = s.database;
    this.drawClients(root, await api("/api/clients"));
    const ok = (good, text) => `<div class="status-line"><span class="dot" style="background:var(${good ? "--good" : "--critical"})"></span>${text}</div>`;
    $("#sys-mon", root).innerHTML = `<div class="card-head"><h2>Gateway</h2><span class="sub">${esc(s.gateway_url)}</span></div>
      ${ok(m.state === "active", esc(m.message))}
      <dl class="kv" style="margin-top:14px"><dt>Signed in as</dt><dd>${esc(s.admin.display_name || "—")} (${esc(s.admin.mode)})</dd></dl>
      ${s.default_password ? `<div class="login-error" style="margin-top:12px">The default SOC password is in use. Set <span class="mono">SOC_ADMIN_PASSWORD</span> in <span class="mono">.env</span>, then run Stop.bat and Start.bat.</div>` : ""}`;
    $("#sys-db", root).innerHTML = `<div class="card-head"><h2>Telemetry database</h2><span class="sub">${(db.size_bytes / 1048576).toFixed(1)} MB</span></div>
      ${ok(db.integrity === "ok", `SQLite integrity: ${esc(db.integrity)}`)}
      ${ok(db.audit.chain_valid, `Audit hash chain: ${db.audit.chain_valid ? "intact" : "BROKEN"} · ${fmtNum(db.audit_chain_count)} records`)}
      ${ok(!db.audit.edited_count && !db.audit.deleted_count, `Logged interactions: ${fmtNum(db.audit.interactions_verified)} unchanged`
        + (db.audit.edited_count ? ` · <strong>${fmtNum(db.audit.edited_count)} EDITED</strong>` : "")
        + (db.audit.deleted_count ? ` · <strong>${fmtNum(db.audit.deleted_count)} DELETED</strong>` : "")
        + (db.audit.interactions_unverified ? ` · ${fmtNum(db.audit.interactions_unverified)} logged before this check existed` : ""))}
      ${db.audit.edited_count || db.audit.deleted_count ? `<div class="muted" style="font-size:12px;margin-top:6px">Changed records: ${[...db.audit.edited_interactions, ...db.audit.deleted_interactions].slice(0, 10).map((id) => `<span class="mono">${esc(id.slice(0, 8))}</span>`).join(", ")}</div>` : ""}
      <dl class="kv" style="margin-top:14px">
        <dt>Interactions</dt><dd>${fmtNum(db.interactions_count)}</dd><dt>Sessions</dt><dd>${fmtNum(db.sessions_count)}</dd>
        <dt>Tool events</dt><dd>${fmtNum(db.tool_events_count)}</dd><dt>Model events</dt><dd>${fmtNum(db.model_events_count)}</dd>
        <dt>Latest</dt><dd>${esc(absTime(db.latest_interaction_at))}</dd><dt>Path</dt><dd class="mono">${esc(db.path)}</dd>
      </dl>`;
  },
};

// ---------------------------------------------------------------- router & live updates
async function route() {
  const [name, ...params] = (location.hash.replace(/^#\/?/, "") || "overview").split("/");
  const view = views[name] || views.overview;
  $$("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === (views[name] ? name : "overview")));
  closeDrawer();
  const root = $("#view");
  root.style.animation = "none"; void root.offsetWidth; root.style.animation = "";
  current = view;
  view.mount(root, params);
  try { await view.update(root); } catch (error) { fail(error); }
}

let refreshTimer = null;
function refreshCurrent() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => { if (!current) return;
    // Pages with unsaved edits define refresh(), so new traffic never resets them.
    (current.refresh ? current.refresh() : current.update($("#view"))).catch(() => {});
  }, 300);
}

function setMonitoring(stateName) {
  const pill = $("#monitor-pill");
  pill.dataset.state = stateName;
  $("#monitor-text").textContent = { active: "Monitoring active", bypassed: "Monitoring OFF — bypassed", down: "Gateway down" }[stateName] || "Checking gateway…";
  const banner = $("#banner");
  banner.hidden = stateName === "active" || stateName === "unknown";
  banner.innerHTML = stateName === "bypassed"
    ? "🚨 Ollama is answering 127.0.0.1:11434 directly. Chats are NOT being inspected. Run Start.bat to restore monitoring."
    : "🚨 The security gateway is not running on 127.0.0.1:11434. Run Start.bat.";
}

async function announceNew() {
  try {
    const [latest] = await api("/api/interactions?limit=1");
    if (!latest || state.lastAnnounced === latest.id) return;
    state.lastAnnounced = latest.id;
    if (latest.risk_level !== "Low" || latest.outcome === "blocked" || latest.outcome === "output_blocked") {
      toast(`${riskChip(latest.risk_level)} ${latest.outcome.includes("blocked") ? "Blocked" : "Flagged"} interaction`, latest.prompt_excerpt, () => openInteraction(latest.id));
    }
  } catch (e) {}
}

// Live updates: one short request every 2 s (never a long-held connection, which would
// count against the browser's ~6-connections-per-host limit). Paused while the tab is hidden.
function connectEvents() {
  let marker = null, inFlight = false;
  const tick = async () => {
    if (inFlight || document.hidden || !$("#login").hidden) return;
    inFlight = true;
    try {
      const data = await api("/api/pulse");
      setMonitoring(data.monitoring);
      if (marker !== null && data.marker !== marker) { refreshCurrent(); announceNew(); }
      marker = data.marker;
    } catch (e) {
      setMonitoring("unknown");
    } finally {
      inFlight = false;
    }
  };
  tick();
  setInterval(tick, 2000);
  document.addEventListener("visibilitychange", tick);
}

$("#drawer-close").addEventListener("click", closeDrawer);
$("#drawer-backdrop").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
$("#theme-toggle").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("soc-theme", next); } catch (e) {}
});
let resizeTimer;
window.addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => current && current.resize && current.resize($("#view")), 150); });
window.addEventListener("hashchange", route);

// ---------------------------------------------------------------- sign-in
let started = false;
function startApp() {
  $("#login").hidden = true;
  $(".shell").hidden = false;
  if (started) { route(); return; }
  started = true;
  api("/api/config").then((c) => { guardModelName = c.llama_guard.model; }).catch(() => {});
  api("/api/interactions?limit=1").then(([l]) => { if (l) state.lastAnnounced = l.id; }).catch(() => {});
  connectEvents();
  route();
}
function showLogin(message = "") {
  const wasOpen = !$("#login").hidden;
  closeDrawer();
  $(".shell").hidden = true;
  $("#view").innerHTML = "";  // no dashboard data stays on the page
  $("#login").hidden = false;
  const error = $("#login-error");
  error.textContent = message;
  error.hidden = !message;
  if (!wasOpen) { $("#login-form").password.value = ""; $("#login-form").username.focus(); }
}
$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget, button = $("button[type=submit]", form);
  button.disabled = true;
  try {
    await api("/api/auth/login", { method: "POST", body: { username: form.username.value, password: form.password.value } });
    form.password.value = "";
    $("#login-error").hidden = true;
    startApp();
  } catch (error) {
    form.password.value = "";
    showLogin(error.message);
    form.password.focus();
  } finally {
    button.disabled = false;
  }
});
$("#sign-out").addEventListener("click", async () => {
  try { await api("/api/auth/logout", { method: "POST" }); } catch (e) {}
  showLogin();
});
api("/api/auth/session")
  .then((session) => (session.signed_in ? startApp() : showLogin()))
  .catch(() => showLogin("Could not reach the SOC server. Is Start.bat running?"));
