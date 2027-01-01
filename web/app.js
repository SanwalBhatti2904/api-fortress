/* API Fortress — dashboard application (vanilla JS SPA) */
"use strict";

/* ================= utilities ================= */
const $ = (sel, el) => (el || document).querySelector(sel);
const $$ = (sel, el) => Array.from((el || document).querySelectorAll(sel));

const esc = (s) => String(s == null ? "" : s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&#34;").replace(/'/g, "&#39;");

const fmtDate = (iso) => {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
};
const fmtDay = (iso) => iso ? new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric" }) : "";

const debounce = (fn, ms) => {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
};

/* severity colors shared by charts and pills */
const SEV = {
  critical: { color: "#fb4d6d", label: "Critical" },
  high: { color: "#fb923c", label: "High" },
  medium: { color: "#facc15", label: "Medium" },
  low: { color: "#4ade80", label: "Low" },
  info: { color: "#94a3b8", label: "Info" },
};
const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

function riskClass(score) {
  if (score >= 75) return "critical";
  if (score >= 50) return "high";
  if (score >= 25) return "medium";
  if (score > 0) return "low";
  return "minimal";
}

function methodChip(m) {
  return `<span class="mchip ${esc(m.toLowerCase())}">${esc(m)}</span>`;
}

const SEV_GLYPH = { critical: "◆", high: "▲", medium: "■", low: "●", info: "○" };
function sevPill(sev) {
  return `<span class="pill ${esc(sev)}"><span class="sev-ic" aria-hidden="true">${SEV_GLYPH[sev] || "•"}</span>${esc(SEV[sev] ? SEV[sev].label : sev)}</span>`;
}

/* ================= API client ================= */
const api = {
  async req(method, url, body) {
    const opt = { method, headers: {} };
    if (body !== undefined) {
      opt.headers["Content-Type"] = "application/json";
      opt.body = JSON.stringify(body);
    }
    const res = await fetch(url, opt);
    let data = null;
    try { data = await res.json(); } catch (e) { /* non-JSON */ }
    if (!res.ok) {
      const msg = (data && data.error) || `${res.status} ${res.statusText}`;
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return data;
  },
  get: (u) => api.req("GET", u),
  post: (u, b) => api.req("POST", u, b || {}),
  put: (u, b) => api.req("PUT", u, b || {}),
  del: (u) => api.req("DELETE", u),
};

/* ================= actions (event delegation; no inline handlers so the CSP can forbid them) ================= */
const actions = {};
let pendingEmptyAction = null;
document.addEventListener("click", (e) => {
  const el = e.target.closest && e.target.closest("[data-action]");
  if (!el) return;
  const fn = actions[el.dataset.action];
  if (fn) { e.preventDefault(); fn(el, e); }
});
document.addEventListener("keydown", (e) => {
  // keyboard activation for non-native interactive elements (table rows, cards)
  if ((e.key === "Enter" || e.key === " ") && e.target.matches && e.target.matches("[data-action][tabindex]") &&
      !e.target.matches("button, a, input, select, textarea")) {
    e.preventDefault();
    e.target.click();
  }
});
actions.empty = () => { if (pendingEmptyAction) pendingEmptyAction(); };
actions.retry = () => navigate(currentPage);

/* ================= toasts ================= */
function toast(title, msg, kind, action) {
  const box = $("#toasts");
  const el = document.createElement("div");
  el.className = "toast " + (kind || "");
  el.innerHTML = `
    <div class="t-body">
      <div class="t-title">${esc(title)}</div>
      ${msg ? `<div class="t-msg">${esc(msg)}</div>` : ""}
      ${action ? `<button class="btn sm t-action" type="button">${esc(action.label)}</button>` : ""}
    </div>
    <button class="t-close" type="button" aria-label="Dismiss notification">×</button>`;
  box.appendChild(el);
  const remove = () => {
    el.classList.add("leaving");
    setTimeout(() => el.remove(), 260);
  };
  const btn = el.querySelector(".t-action");
  if (btn) btn.addEventListener("click", () => { remove(); action.fn(); });
  el.querySelector(".t-close").addEventListener("click", remove);
  setTimeout(remove, action ? 9000 : 4200);
}

/* ================= modal (stacked, focus-trapped, Escape closes) ================= */
const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
const modal = {
  stack: [],
  open(title, sub, bodyHTML, actionsHTML, opts) {
    const id = "modal-" + (modal.stack.length + 1);
    const back = document.createElement("div");
    back.className = "modal-back";
    back.dataset.modalId = id;
    back.innerHTML = `
      <div class="modal ${opts && opts.wide ? "wide" : ""}" role="dialog" aria-modal="true" aria-labelledby="${id}-title" tabindex="-1">
        <h3 id="${id}-title">${esc(title)}</h3>
        <div class="modal-sub">${esc(sub || "")}</div>
        <div class="modal-body">${bodyHTML}</div>
        <div class="actions">${actionsHTML || '<button class="btn" type="button" data-close>Close</button>'}</div>
      </div>`;
    back._returnFocus = document.activeElement;
    back._onClose = [];
    document.body.appendChild(back);
    modal.stack.push(back);
    back.addEventListener("mousedown", (e) => { if (e.target === back) modal.close(); });
    back.addEventListener("click", (e) => { if (e.target.closest("[data-close]")) modal.close(); });
    const dlg = back.querySelector(".modal");
    const first = dlg.querySelector("input, select, textarea") || dlg.querySelector(".actions .btn.primary") || dlg;
    setTimeout(() => first.focus(), 0);
    return back;
  },
  top() { return modal.stack[modal.stack.length - 1] || null; },
  close() {
    const m = modal.stack.pop();
    if (!m) return;
    (m._onClose || []).forEach((fn) => fn());
    m.remove();
    const r = m._returnFocus;
    if (r && r.focus && document.contains(r)) r.focus();
  },
};
document.addEventListener("keydown", (e) => {
  const m = modal.top();
  if (!m) return;
  if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); modal.close(); return; }
  if (e.key === "Tab") {                       // focus trap
    const f = Array.from(m.querySelectorAll(FOCUSABLE)).filter((x) => x.offsetParent !== null);
    if (!f.length) { e.preventDefault(); return; }
    const a = f[0], z = f[f.length - 1];
    if (e.shiftKey && (document.activeElement === a || !m.contains(document.activeElement))) { e.preventDefault(); z.focus(); }
    else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus(); }
  }
}, true);

function confirmDialog(title, message, confirmLabel, danger) {
  return new Promise((resolve) => {
    let answered = false;
    const back = modal.open(title, "", `
      <p style="margin:0;color:var(--muted);font-size:13.5px">${esc(message)}</p>`,
      `<button class="btn" type="button" data-close>Cancel</button>
       <button class="btn ${danger ? "danger" : "primary"}" type="button" id="confirm-ok">${esc(confirmLabel || "Confirm")}</button>`);
    back._onClose.push(() => { if (!answered) { answered = true; resolve(false); } });
    $("#confirm-ok", back).addEventListener("click", () => { answered = true; modal.close(); resolve(true); });
  });
}

/* inline error banner with a working Retry */
function errorBanner(title, msg, retry) {
  return `<div class="card err-card" role="alert">
    <div class="empty">
      <div class="e-ico err">${ICONS.alert}</div>
      <h4>${esc(title)}</h4><p>${esc(msg)}</p>
      ${retry === false ? "" : `<button class="btn primary" type="button" data-action="retry">${ICONS.refresh} Retry</button>`}
    </div></div>`;
}

/* ================= theme ================= */
function initTheme() {
  const saved = localStorage.getItem("af-theme") || "dark";
  applyTheme(saved);
}
function applyTheme(t) {
  document.documentElement.setAttribute("data-theme", t);
  document.documentElement.style.colorScheme = t;
  localStorage.setItem("af-theme", t);
  const btn = $("#theme-toggle");
  if (btn) { btn.innerHTML = t === "dark" ? ICONS.sun : ICONS.moon; btn.setAttribute("aria-pressed", String(t === "light")); btn.title = t === "dark" ? "Switch to light theme" : "Switch to dark theme"; }
  // re-render charts with theme colors
  if (window.refreshCharts) window.refreshCharts();
}
function toggleTheme() {
  applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
}

/* ================= charts ================= */
const charts = {};
function chartColors() {
  const light = document.documentElement.getAttribute("data-theme") === "light";
  return {
    text: light ? "#475569" : "#9db0d6",
    grid: light ? "rgba(16,26,51,0.08)" : "rgba(130,150,200,0.10)",
    accent: light ? "#0e7490" : "#22d3ee",
    accent2: light ? "#4f46e5" : "#818cf8",
    orange: light ? "#c2410c" : "#fb923c",
    tipBg: light ? "rgba(255,255,255,.97)" : "rgba(10,16,32,.96)",
    tipText: light ? "#101a33" : "#e2e9ff",
  };
}
function baseOpts() {
  const c = chartColors();
  return {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: "index", intersect: false },
    plugins: {
      legend: { labels: { color: c.text, boxWidth: 10, boxHeight: 10, usePointStyle: true, pointStyle: "rectRounded", font: { size: 11 } } },
      tooltip: { backgroundColor: c.tipBg, titleColor: c.tipText, bodyColor: c.tipText, borderColor: "rgba(34,211,238,.35)", borderWidth: 1, padding: 10, cornerRadius: 8, boxPadding: 4, titleFont: { size: 12, weight: "600" }, bodyFont: { size: 12 } },
    },
    scales: {
      x: { ticks: { color: c.text, font: { size: 10.5 }, maxRotation: 0, autoSkipPadding: 14 }, grid: { color: c.grid, drawTicks: false }, border: { display: false } },
      y: { ticks: { color: c.text, font: { size: 10.5 }, precision: 0 }, grid: { color: c.grid, drawTicks: false }, border: { display: false }, beginAtZero: true },
    },
  };
}
/** vertical gradient fill for a dataset; falls back to the flat colour before layout */
function gradientFill(hex, a0, a1) {
  return (ctx) => {
    const area = ctx.chart.chartArea;
    if (!area) return hex;
    const g = ctx.chart.ctx.createLinearGradient(0, area.top, 0, area.bottom);
    const rgb = hexToRgb(hex);
    g.addColorStop(0, `rgba(${rgb},${a0})`);
    g.addColorStop(1, `rgba(${rgb},${a1})`);
    return g;
  };
}
function hexToRgb(h) {
  const n = parseInt(h.replace("#", ""), 16);
  return `${(n >> 16) & 255},${(n >> 8) & 255},${n & 255}`;
}
function doughnutOpts(cutout, legendSize) {
  const c = chartColors();
  return {
    responsive: true, maintainAspectRatio: false, cutout: cutout || "62%",
    plugins: {
      legend: { position: "bottom", labels: { color: c.text, boxWidth: 10, boxHeight: 10, usePointStyle: true, font: { size: legendSize || 11 } } },
      tooltip: Object.assign({}, baseOpts().plugins.tooltip, {
        callbacks: { label: (t) => { const sum = t.dataset.data.reduce((a, b) => a + b, 0) || 1; return ` ${t.label}: ${t.raw} (${Math.round((t.raw / sum) * 100)}%)`; } },
      }),
    },
  };
}
/** inline SVG sparkline (no library) */
function sparkline(values, color) {
  if (!values || values.length < 2 || !window.AFLogic) return "";
  const pts = window.AFLogic.sparkPoints(values, 96, 28, 2);
  return `<svg class="spark" viewBox="0 0 96 28" preserveAspectRatio="none" role="img" aria-label="trend over the last ${values.length} days">
    <polyline points="${pts}" fill="none" stroke="${color || "currentColor"}" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
}
function makeChart(id, cfg) {
  const el = document.getElementById(id);
  if (!el) return;
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(el, cfg);
}
function initChartDefaults() {
  if (typeof Chart === "undefined") return;
  Chart.defaults.font.family = '"Segoe UI", system-ui, -apple-system, "Inter", sans-serif';
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) Chart.defaults.animation = false;
}
window.refreshCharts = () => {
  if (window.__redrawCharts) { window.__redrawCharts(); return; }
  Object.values(charts).forEach((c) => {
    if (c && c.options) {
      const o = baseOpts();
      if (c.options.plugins.legend && c.options.plugins.legend.labels) c.options.plugins.legend.labels.color = o.plugins.legend.labels.color;
      c.options.plugins.tooltip.backgroundColor = o.plugins.tooltip.backgroundColor;
      c.options.plugins.tooltip.titleColor = o.plugins.tooltip.titleColor;
      c.options.plugins.tooltip.bodyColor = o.plugins.tooltip.bodyColor;
      if (c.options.scales) {
        Object.values(c.options.scales).forEach((s) => {
          if (s.ticks) s.ticks.color = o.scales.x.ticks.color;
          if (s.grid) s.grid.color = o.scales.x.grid.color;
        });
      }
      c.update();
    }
  });
};

/* ================= project context ================= */
let state = {
  projects: [],
  currentProject: null, // id (number) or null for "all"
};

async function loadProjects() {
  try {
    state.projects = await api.get("/api/projects");
  } catch (e) {
    state.projects = [];
  }
  renderProjectSelectors();
}
function renderProjectSelectors() {
  const sel = $("#project-select");
  if (!sel) return;
  const cur = state.currentProject;
  sel.innerHTML =
    `<option value="">All projects</option>` +
    state.projects.map((p) => `<option value="${p.id}" ${cur === p.id ? "selected" : ""}>${esc(p.name)}</option>`).join("");
}
function projectQuery() {
  return state.currentProject ? `?project_id=${state.currentProject}` : "";
}

/* ================= router ================= */
// View render functions are defined in views1-3.js, which load after this
// file; resolve them lazily from the window so declaration order is safe.
const routes = {
  dashboard: { title: "Dashboard", sub: "API security overview", render: () => window.renderDashboard },
  threat: { title: "Threat Prevention", sub: "Security configuration posture", render: () => window.renderThreat },
  discovery: { title: "API Discovery", sub: "Endpoint inventory and imports", render: () => window.renderDiscovery },
  owasp: { title: "OWASP API Security", sub: "Top 10 mapping of findings", render: () => window.renderOWASP },
  attacks: { title: "Attacks", sub: "Observed attack-surface indicators", render: () => window.renderAttacks },
  incidents: { title: "Incidents", sub: "Critical and high severity events", render: () => window.renderIncidents },
  vulnerabilities: { title: "Vulnerabilities", sub: "All security findings", render: () => window.renderVulns },
  specs: { title: "API Specifications", sub: "OpenAPI documents and validation", render: () => window.renderSpecs },
  openapi: { title: "OpenAPI Testing", sub: "Schema conformance testing", render: () => window.renderOpenAPITesting },
  iplists: { title: "IP Lists", sub: "Authorized target scope", render: () => window.renderIPLists },
  rules: { title: "Rules", sub: "Security check catalog", render: () => window.renderRules },
  history: { title: "Assessment History", sub: "Previous runs and comparisons", render: () => window.renderHistory },
  settings: { title: "Settings", sub: "Application configuration and privacy", render: () => window.renderSettings },
};

let currentPage = "dashboard";

function skeletonView() {
  return `<div class="grid kpi-grid" aria-hidden="true">${'<div class="card skel" style="height:104px"></div>'.repeat(4)}</div>
    <div class="grid charts2" style="margin-top:16px" aria-hidden="true"><div class="card skel" style="height:300px"></div><div class="card skel" style="height:300px"></div></div>`;
}

let navToken = 0;
async function navigate(page) {
  if (!routes[page]) page = window.defaultPage || "dashboard";
  // local test mode with the direct-scan-only UI hides every other view
  if (window.isPageAllowed && !window.isPageAllowed(page)) page = window.defaultPage || "dashboard";
  currentPage = page;
  window.__redrawCharts = null;
  if (location.hash !== "#/" + page) location.hash = "#/" + page;
  $$(".nav a").forEach((a) => {
    const on = a.dataset.page === page;
    a.classList.toggle("active", on);
    if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  const r = routes[page];
  $("#page-title").textContent = r.title;
  $("#page-sub").textContent = r.sub;
  document.title = r.title + " — API Fortress";
  closeSidebar();
  const view = $("#view");
  const token = ++navToken;
  view.classList.remove("entering");
  view.innerHTML = skeletonView();
  view.setAttribute("aria-busy", "true");
  const render = r.render();
  try {
    if (typeof render !== "function") throw new Error("This view failed to load. Check the browser console.");
    await render(view);
  } catch (e) {
    if (token === navToken) view.innerHTML = errorBanner("Could not load " + r.title, e && e.message ? e.message : String(e));
  }
  if (token === navToken) {
    view.setAttribute("aria-busy", "false");
    void view.offsetWidth;            // restart the fade-in
    view.classList.add("entering");
  }
}

function closeSidebar() {
  const sb = $("#sidebar");
  if (sb) sb.classList.remove("open");
  const scrim = $("#scrim");
  if (scrim) scrim.remove();
  const mb = $("#menu-btn");
  if (mb) mb.setAttribute("aria-expanded", "false");
}

window.addEventListener("hashchange", () => {
  const page = (location.hash || "#/" + (window.defaultPage || "dashboard")).replace(/^#\//, "");
  if (page !== currentPage) navigate(page);
});
