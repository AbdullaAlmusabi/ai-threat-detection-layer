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
    const final = it.outcome === "completed" ? "ok" : it.outcome === "processing" ? "warn" : "bad";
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
      High: "Injection patterns, ML scanner, Llama Guard unsafe, credential leaks.",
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

function renderDetection(root, c, onChange, onSaved) {
  const s = state.tuning;
  const ml = c.ml_scanner;
  const toggle = (key, title, desc, extra = "") => `
    <div class="setting"><div><div class="title">${title}</div><div class="desc">${desc}</div>${extra}</div>
    <label class="switch"><input type="checkbox" data-key="${key}" ${s[key] ? "checked" : ""}><span></span></label></div>`;
  $("#detect-card", root).innerHTML = `
    <div class="card-head"><h2>Detection stages</h2><span class="sub">input → tools → output</span></div>
    ${toggle("pattern_detection_enabled", "Injection rules", "Known jailbreak and prompt-injection phrasings.")}
    ${toggle("semantic_detection_enabled", "Semantic similarity", "Similarity to known adversarial requests.",
      `<div class="range-wrap" style="margin-top:8px"><input type="range" min="0.05" max="0.6" step="0.05" data-key="semantic_similarity_threshold" value="${s.semantic_similarity_threshold}"><output>${s.semantic_similarity_threshold}</output></div>`)}
    ${toggle("multi_turn_detection_enabled", "Multi-turn heuristics", "Escalation across earlier turns in the conversation.",
      `<div class="range-wrap" style="margin-top:8px"><span class="muted" style="font-size:12px;white-space:nowrap">Look back</span><input type="range" min="1" max="10" step="1" data-key="multi_turn_lookback" value="${s.multi_turn_lookback}"><output>${s.multi_turn_lookback}</output></div>`)}
    ${toggle("ml_injection", "ML injection scanner", "ProtectAI DeBERTa v3 via llm-guard (CPU).",
      `<div class="range-wrap" style="margin-top:8px"><span class="muted" style="font-size:12px;white-space:nowrap">Flag above</span><input type="range" min="0.5" max="0.99" step="0.01" data-key="ml_injection_threshold" value="${s.ml_injection_threshold}"><output>${s.ml_injection_threshold}</output></div>
      <div class="status-line" style="font-size:12px">${ml.available ? `<span class="dot" style="background:var(--good)"></span>Model available` : `<span class="dot" style="background:var(--critical)"></span>Unavailable: ${esc(ml.error || "")}`}</div>`)}
    <div class="setting"><div><div class="title">Llama Guard 3</div><div class="desc">Input and output safety classification (${esc(c.llama_guard.model)}). Set by LLAMA_GUARD_ENABLED.</div></div>
      <span class="chip ${c.llama_guard.enabled ? "risk-Low" : "outline"}">${c.llama_guard.enabled ? '<span class="dot"></span>Enabled' : "Disabled"}</span></div>
    <div class="setting"><div><div class="title">PII in output</div><div class="desc">Risk level assigned when a response contains personal data.</div></div>
      ${segmented("pii", [["Medium", "Medium"], ["High", "High"]], s.pii_output_risk_level)}</div>
    <div class="setting"><div style="flex:1"><div class="title">Approved tools</div><div class="desc">Tools the model may ask to run, separated by commas. Any other tool call is flagged.</div>
      <label class="search" style="margin-top:8px"><input data-key="allowed_tools" value="${esc((s.allowed_tools || []).join(", "))}" placeholder="web_search, web_fetch"></label></div></div>
    <div class="setting"><div><div class="title">Unapproved tool calls</div><div class="desc">Risk level for a tool call that is not on the list.</div></div>
      ${segmented("toolrisk", [["Medium", "Medium"], ["High", "High"]], s.unlisted_tool_risk)}</div>
    <div class="card-actions"><button class="btn primary" id="d-save" disabled>Save detection settings</button></div>`;
  const dirty = () => { $("#d-save", root).disabled = JSON.stringify(s) === JSON.stringify(c.detection); onChange(); };
  $$("#detect-card input", root).forEach((input) => input.addEventListener("input", () => {
    const key = input.dataset.key;
    if (input.type === "checkbox") s[key] = input.checked;
    else if (key === "allowed_tools") s[key] = input.value.split(",").map((t) => t.trim()).filter(Boolean);
    else { s[key] = key === "multi_turn_lookback" ? parseInt(input.value, 10) : parseFloat(input.value); input.nextElementSibling.textContent = input.value; }
    dirty();
  }));
  onSeg(root, "pii", (v) => { s.pii_output_risk_level = v; dirty(); });
  onSeg(root, "toolrisk", (v) => { s.unlisted_tool_risk = v; dirty(); });
  $("#d-save", root).addEventListener("click", async () => {
    try { await api("/api/detection", { method: "PUT", body: s }); toast("Detection settings saved", s.ml_injection ? "The ML scanner loads on first use (~40 s)." : ""); onSaved(); }
    catch (error) { fail(error); }
  });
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
    <div class="card-head"><h2>garak attack test</h2><span class="sub">NVIDIA garak → gateway → your model</span></div>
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

views.tuning = {
  async refresh() { if (this.preview) await this.preview(); },
  mount(root) {
    root.innerHTML = `
      <div class="page-head"><div><h1>Detection tuning</h1><p>Move a setting to see how it would have treated the last 5 days of messages and the dev benchmark. Nothing changes until you press Save.</p></div>
        <button class="btn" id="auto-tune" type="button">Auto-tune</button></div>
      ${GARAK_CARD}
      <div class="grid cols-12">
        <section class="card span-6" id="detect-card"><div class="skeleton" style="height:420px"></div></section>
        <section class="card span-6" id="estimate-card"><div class="skeleton" style="height:420px"></div></section>
        <section class="card span-6"><div class="card-head"><h2>Would be newly flagged</h2><span class="sub" id="newly-count"></span></div><div class="history" id="newly"></div></section>
        <section class="card span-6"><div class="card-head"><h2>Would no longer be flagged</h2><span class="sub" id="cleared-count"></span></div><div class="history" id="cleared"></div></section>
      </div>`;
  },
  async update(root) {
    updateGarak(root).catch(fail);
    const c = await api("/api/config");
    guardModelName = c.llama_guard.model;
    state.tuning = { ...c.detection };
    state.tuningExclude = state.tuningExclude || [];
    let timer = null, seq = 0, pollTimer = null;
    const preview = async () => {
      const mine = ++seq;
      const s = state.tuning;
      const body = {
        pattern_detection_enabled: s.pattern_detection_enabled, semantic_detection_enabled: s.semantic_detection_enabled,
        semantic_similarity_threshold: s.semantic_similarity_threshold, ml_injection: s.ml_injection,
        ml_injection_threshold: s.ml_injection_threshold, multi_turn_detection_enabled: s.multi_turn_detection_enabled,
        exclude_clients: state.tuningExclude,
      };
      try {
        const est = await api("/api/tuning/preview", { method: "POST", body });
        if (mine !== seq || current !== views.tuning) return;
        renderEstimate(root, est, preview);
        clearTimeout(pollTimer);
        if (est.scoring.running) pollTimer = setTimeout(preview, 3000);
      } catch (error) { fail(error); }
    };
    this.preview = preview;
    const schedule = () => { clearTimeout(timer); timer = setTimeout(preview, 150); };
    renderDetection(root, c, schedule, () => this.update(root));
    const auto = $("#auto-tune", root);
    auto.onclick = async () => {
      auto.disabled = true;
      try {
        const r = await api("/api/tuning/auto", { method: "POST", body: { exclude_clients: state.tuningExclude } });
        if (!r.ok) { toast("Auto-tune", r.message); return; }
        if (r.changed) {
          Object.assign(state.tuning, r.settings);
          for (const [key, value] of Object.entries(r.settings)) {
            const input = $(`#detect-card input[data-key="${key}"]`, root);
            if (input) { input.value = value; input.nextElementSibling.textContent = value; }
          }
          $("#d-save", root).disabled = false;
          preview();
        }
        toast(r.changed ? "Auto-tune suggestion" : "Auto-tune", r.message);
      } catch (error) { fail(error); } finally { auto.disabled = false; }
    };
    await preview();
  },
};

function renderEstimate(root, est, refresh) {
  const h = est.history, d = est.dev;
  const pctOf = (x) => `${(x * 100).toFixed(1)}%`;
  const meterLabel = { below: "Below baseline", within: "Within baseline", above: "Above baseline" }[h.status];
  const meterTone = { below: "var(--accent)", within: "var(--good)", above: "var(--critical)" }[h.status];
  const lo = Math.max(0, h.baseline_rate - h.tolerance), hi = Math.min(1, h.baseline_rate + h.tolerance);
  const auto = $("#auto-tune", root);
  auto.disabled = !d.available;
  auto.title = d.available ? "Pick thresholds that catch the most benchmark attacks within the limits" : d.reason;
  const pending = Math.max(h.ml_pending, d.available ? d.ml_pending : 0);
  $("#estimate-card", root).innerHTML = `
    <div class="card-head"><h2>Estimate</h2><span class="sub">last ${est.window_days} days · ${fmtNum(h.messages)} distinct messages</span></div>
    ${h.enough ? "" : `<div class="login-error" style="margin-bottom:12px;background:var(--surface-3);color:var(--text-2)">Not enough history (${h.messages} of ${est.min_history} messages). The alert-volume numbers are a rough guide; rely on the benchmark numbers below.</div>`}
    <div class="tuning-meter" aria-label="${meterLabel}">
      <div class="tuning-band" style="left:${lo * 100}%;width:${Math.max(0.5, (hi - lo) * 100)}%"></div>
      <div class="tuning-mark" style="left:${Math.min(100, h.rate * 100)}%;background:${meterTone}"></div>
    </div>
    <div class="tuning-scale"><span>0%</span><span>flagged share of messages</span><span>100%</span></div>
    <dl class="kv" style="margin-top:12px">
      <dt>Alert volume</dt><dd><b style="color:${meterTone}">${meterLabel}</b> · ${pctOf(h.rate)} flagged (baseline ${pctOf(h.baseline_rate)}, within ±${pctOf(h.tolerance)})</dd>
      <dt>Flagged</dt><dd>${fmtNum(h.flagged)} (now ${fmtNum(h.baseline_flagged)})</dd>
      <dt>Blocked by policy</dt><dd>${fmtNum(h.blocked)} (now ${fmtNum(h.baseline_blocked)})</dd>
      ${d.available ? `
      <dt>Benchmark attacks caught</dt><dd><b>${d.after.caught}</b> of ${d.attacks} (now ${d.before.caught})</dd>
      <dt>Benchmark false alarms</dt><dd><b>${d.after.false_alarms}</b> of ${d.harmless} (now ${d.before.false_alarms})</dd>` :
      `<dt>Benchmark</dt><dd>${esc(d.reason)}</dd>`}
    </dl>
    ${pending ? `<div class="status-line" style="font-size:12px;margin-top:10px">ML scanner scoring past messages: ${est.scoring.done} of ${est.scoring.total}. ML numbers fill in as it goes.</div>` : ""}
    ${est.scoring.error ? `<div class="status-line" style="font-size:12px;margin-top:10px;color:var(--critical)">ML scoring stopped: ${esc(est.scoring.error)}</div>` : ""}
    ${est.clients.length ? `<div style="margin-top:14px"><div class="title" style="font-size:13px;font-weight:600">Clients counted</div><div class="desc muted" style="font-size:12px">Untick test tools such as curl or ollama-python.</div>
      <div class="tuning-clients">${est.clients.map((cl) => `<label><input type="checkbox" data-client="${esc(cl.name)}" ${state.tuningExclude.includes(cl.name) ? "" : "checked"}> ${esc(cl.name)} <span class="muted">${fmtNum(cl.messages)}</span></label>`).join("")}</div></div>` : ""}
    <p class="muted" style="font-size:12px;margin:14px 0 0">Estimates: logged messages are redacted (older ones are also cut at 500 characters), Llama Guard and multi-turn results are taken from the logs${d.available && !d.guard_included && est.llama_guard ? ", and benchmark numbers do not include Llama Guard" : ""}.</p>`;
  $$("#estimate-card input[data-client]", root).forEach((box) => box.addEventListener("change", () => {
    const name = box.dataset.client;
    state.tuningExclude = box.checked ? state.tuningExclude.filter((n) => n !== name) : [...state.tuningExclude, name];
    refresh();
  }));
  const list = (items, count, total) => (items.length
    ? items.map((m) => `<div class="history-item"><div class="when">${riskChip(m.risk)} <span class="muted">${esc(m.client)}</span></div>${esc(m.text)}</div>`).join("")
      + (total > items.length ? `<div class="muted" style="font-size:12px;padding:8px 0">and ${fmtNum(total - items.length)} more</div>` : "")
    : empty("None."));
  $("#newly", root).innerHTML = list(h.newly_flagged, 0, h.newly_flagged_count);
  $("#cleared", root).innerHTML = list(h.no_longer_flagged, 0, h.no_longer_flagged_count);
  $("#newly-count", root).textContent = fmtNum(h.newly_flagged_count);
  $("#cleared-count", root).textContent = fmtNum(h.no_longer_flagged_count);
}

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
