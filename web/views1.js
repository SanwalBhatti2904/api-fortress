/* ================= views: dashboard + shared view helpers ================= */

/* ---------- shared helpers ---------- */
function kpi(icon, label, value, delta, cls, spark) {
  return `<div class="card kpi ${cls || ""}">
    <div class="k-ico">${ICONS[icon] || ICONS.shield}</div>
    <div class="k-label">${esc(label)}</div>
    <div class="k-value">${value}</div>
    <div class="k-foot"><span class="k-delta">${esc(delta)}</span>${spark || ""}</div>
  </div>`;
}
function statusPill(s) {
  const map = { completed: "ok", running: "accent", cancelled: "muted", failed: "critical" };
  return `<span class="pill ${map[s] || "muted"}">${esc(s)}</span>`;
}
function emptyInline(msg) {
  return `<div class="empty compact"><p style="margin:0">${esc(msg)}</p></div>`;
}
/** Illustrated empty state; `action` is bound through the delegated "empty" handler. */
function emptyState(icon, title, msg, actionLabel, action) {
  pendingEmptyAction = action || null;
  return `<div class="card"><div class="empty">
    <div class="e-art" aria-hidden="true"><div class="e-ring"></div><div class="e-ico">${ICONS[icon] || ICONS.shield}</div></div>
    <h4>${esc(title)}</h4><p>${esc(msg)}</p>
    ${actionLabel ? `<button class="btn primary" type="button" data-action="empty">${esc(actionLabel)}</button>` : ""}
  </div></div>`;
}
function banner() {
  return `<div class="banner">
    <div class="b-ico">${ICONS.alert}</div>
    <div><b>Authorized testing only.</b> API Fortress performs active requests only against hosts you explicitly
    authorize. Testing systems you do not own or lack permission to assess may be unlawful. All analysis runs locally; nothing leaves this machine.
    Active mode sends only GET, HEAD and OPTIONS requests.</div>
  </div>`;
}

/* ---------- onboarding checklist ---------- */
async function onboardingContext(stats) {
  let targets = 0;
  for (const p of state.projects.slice(0, 12)) {
    try { targets += (await api.get(`/api/projects/${p.id}/targets`)).length; } catch (e) { /* ignore */ }
  }
  return { projects: state.projects.length, targets, endpoints: stats.endpoints, assessments: stats.assessments };
}
function onboardingCard(o) {
  const pct = Math.round((o.done / o.total) * 100);
  return `<section class="card onboarding" aria-labelledby="ob-title">
    <div class="ob-head">
      <div>
        <h3 id="ob-title">Get started in 4 steps</h3>
        <div class="card-sub">${o.done} of ${o.total} done — each step ticks off automatically.</div>
      </div>
      <div class="ob-ring" role="img" aria-label="${pct}% complete" style="--pct:${pct}"><span>${pct}%</span></div>
    </div>
    <ol class="ob-steps" id="ob-steps">
      ${o.steps.map((s, i) => `
        <li class="${s.done ? "done" : s === o.next ? "next" : ""}" data-step="${s.id}">
          <span class="ob-mark">${s.done ? ICONS.circleCheck : ICONS.circle}</span>
          <div class="ob-text"><b>${i + 1}. ${esc(s.label)}</b><span>${esc(s.hint)}</span></div>
          ${s.done ? `<span class="pill ok">done</span>` : `<button class="btn sm ${s === o.next ? "primary" : ""}" type="button" data-action="${s.id === "project" ? "new-project" : "goto"}" data-page="${s.page}" id="ob-btn-${s.id}">${s === o.next ? "Start" : "Open"}</button>`}
        </li>`).join("")}
    </ol>
  </section>`;
}
actions.goto = (el) => navigate(el.dataset.page);
actions["new-project"] = () => openProjectModal();
actions["run-detail"] = (el) => showAssessmentDetail(+el.dataset.id);
actions["finding"] = (el) => showFindingDetail(+el.dataset.id);

/* ---------- dashboard ---------- */
async function renderDashboard(view) {
  let stats;
  try {
    stats = await api.get("/api/stats");
  } catch (e) {
    view.innerHTML = errorBanner("Dashboard unavailable", e.message);
    return;
  }
  const sev = stats.findings_by_severity || {};
  const crit = sev.critical || 0, high = sev.high || 0;
  const topRisk = (stats.top_risk_hosts || []).slice().sort((a, b) => b.risk_score - a.risk_score).slice(0, 6);
  const trend = stats.trend || [];
  const ob = AFLogic.onboardingSteps(await onboardingContext(stats));
  const sp = (key, color) => sparkline(trend.slice(-14).map((t) => t[key] || 0), color);

  view.innerHTML = `
    ${banner()}
    ${ob.complete ? "" : onboardingCard(ob)}
    <div class="grid kpi-grid section">
      ${kpi("shield", "Total Findings", stats.findings, stats.findings ? `${crit} critical · ${high} high` : "no findings yet", stats.findings > 0 ? "k-crit" : "k-ok", sp("findings", "var(--crit)"))}
      ${kpi("target", "Endpoints", stats.endpoints, stats.projects ? `${stats.projects} project(s)` : "no projects yet", "k-info")}
      ${kpi("activity", "Assessments", stats.assessments, `last: ${stats.last_assessment_at ? fmtDate(stats.last_assessment_at) : "never"}`, "k-ok", sp("assessments", "var(--ok)"))}
      ${kpi("zap", "Requests Sent", stats.requests_total, "all authorized targets", "k-high")}
    </div>

    <div class="grid charts2 section">
      <div class="card">
        <h3>Assessment Activity</h3>
        <div class="card-sub">Findings (line) and assessments (bars) per day, last 30 days</div>
        <div class="chart-box"><canvas id="ch-trend" role="img" aria-label="Assessments and findings per day"></canvas></div>
      </div>
      <div class="card">
        <h3>Findings by Severity</h3>
        <div class="card-sub">Distribution across all projects</div>
        <div class="chart-box"><canvas id="ch-sev" role="img" aria-label="Findings by severity"></canvas></div>
      </div>
    </div>

    <div class="grid chart-row section">
      <div class="card">
        <h3>API Target Rankings</h3>
        <div class="card-sub">Hosts by risk score</div>
        <div class="chart-box">${topRisk.length ? `<canvas id="ch-risk" role="img" aria-label="Hosts by risk score"></canvas>` : emptyInline("No host has findings yet.")}</div>
      </div>
      <div class="card">
        <h3>HTTP Status Codes</h3>
        <div class="card-sub">Last observed response per endpoint (active runs)</div>
        <div class="chart-box">${hasHttpData(stats) ? `<canvas id="ch-http" role="img" aria-label="HTTP status code distribution"></canvas>` : emptyInline("Run an active assessment to record real status codes.")}</div>
      </div>
    </div>

    <div class="grid two section">
      <div class="card">
        <h3>Authentication</h3>
        <div class="card-sub">Configured auth types</div>
        <div class="chart-box sm"><canvas id="ch-auth" role="img" aria-label="Authentication types"></canvas></div>
      </div>
      <div class="card">
        <h3>Test Coverage</h3>
        <div class="card-sub">Endpoints tested, pending or errored</div>
        <div class="chart-box sm"><canvas id="ch-status" role="img" aria-label="Endpoint test coverage"></canvas></div>
      </div>
    </div>

    <div class="grid two">
      <div class="card">
        <h3>Top Risk Hosts</h3>
        <div class="card-sub">Ranked by finding severity</div>
        ${topRisk.length ? `
        <div class="tbl-wrap"><table class="tbl">
          <caption class="sr-only">Hosts ranked by risk score</caption>
          <thead><tr><th scope="col">Host</th><th scope="col">Endpoints</th><th scope="col">Findings</th><th scope="col">Risk</th><th scope="col">Last Assessed</th></tr></thead>
          <tbody>
            ${topRisk.map((h) => `
              <tr>
                <td class="mono">${esc(h.host)}</td>
                <td>${h.endpoints}</td>
                <td>${h.findings} <span class="dim">(${h.critical}c / ${h.high}h)</span></td>
                <td><div class="riskbar">
                  <div class="track"><div class="fill risk-${riskClass(h.risk_score)}" style="width:${h.risk_score}%"></div></div>
                  <span class="pill ${riskClass(h.risk_score)}">${h.risk_score}</span>
                </div></td>
                <td class="dim">${h.last_assessed ? fmtDate(h.last_assessed) : "—"}</td>
              </tr>`).join("")}
          </tbody>
        </table></div>` : emptyInline("No host has findings yet. Run an assessment first.")}
      </div>
      <div class="card">
        <h3>Recent Assessment Activity</h3>
        <div class="card-sub">Latest runs across projects</div>
        ${(stats.recent_runs || []).length ? `
        <div class="tbl-wrap"><table class="tbl">
          <caption class="sr-only">Latest assessment runs</caption>
          <thead><tr><th scope="col">Run</th><th scope="col">Mode</th><th scope="col">Status</th><th scope="col">Targets</th><th scope="col">Findings</th><th scope="col">Started</th></tr></thead>
          <tbody>
            ${stats.recent_runs.map((a) => `
              <tr class="clickable" tabindex="0" role="button" aria-label="Open assessment ${a.id}" data-action="run-detail" data-id="${a.id}">
                <td class="mono">#${a.id}</td>
                <td><span class="pill ${a.mode === "active" ? "accent" : "muted"}">${esc(a.mode)}</span></td>
                <td>${statusPill(a.status)}</td>
                <td>${a.targets}</td>
                <td>${a.findings}</td>
                <td class="dim">${fmtDate(a.started_at)}</td>
              </tr>`).join("")}
          </tbody>
        </table></div>` : emptyInline("No assessments yet. Create a project and run your first one.")}
      </div>
    </div>
  `;

  drawDashboardCharts(stats, topRisk, trend, sev);
  window.__redrawCharts = () => drawDashboardCharts(stats, topRisk, trend, sev);
}

function hasHttpData(stats) {
  const d = stats.http_status_dist || {};
  return ["2xx", "3xx", "4xx", "5xx"].some((k) => d[k] > 0);
}

function drawDashboardCharts(stats, topRisk, trend, sev) {
  const c = chartColors();
  const tip = baseOpts().plugins.tooltip;

  // mixed: findings line (left axis, gradient) + assessments bars (right axis)
  const o = baseOpts();
  o.scales.y1 = { position: "right", beginAtZero: true, ticks: { color: c.text, font: { size: 10.5 }, precision: 0 }, grid: { drawOnChartArea: false }, border: { display: false } };
  o.plugins.tooltip = Object.assign({}, tip, { callbacks: { title: (items) => trend[items[0].dataIndex] ? trend[items[0].dataIndex].day : items[0].label } });
  makeChart("ch-trend", {
    type: "bar",
    data: {
      labels: trend.map((t) => t.day.slice(5)),
      datasets: [
        { type: "bar", label: "Assessments", yAxisID: "y1", data: trend.map((t) => t.assessments), backgroundColor: c.accent, borderRadius: 6, borderSkipped: false, maxBarThickness: 14, order: 2 },
        { type: "line", label: "Findings", yAxisID: "y", data: trend.map((t) => t.findings), borderColor: c.orange, backgroundColor: gradientFill(c.orange, 0.38, 0.02), fill: true, tension: 0.35, pointRadius: 0, pointHoverRadius: 5, borderWidth: 2, order: 1 },
      ],
    },
    options: o,
  });

  makeChart("ch-sev", {
    type: "doughnut",
    data: {
      labels: SEV_ORDER.map((s) => SEV[s].label),
      datasets: [{ data: SEV_ORDER.map((s) => sev[s] || 0), backgroundColor: SEV_ORDER.map((s) => SEV[s].color), borderWidth: 0, hoverOffset: 8, borderRadius: 4, spacing: 2 }],
    },
    options: doughnutOpts("64%", 11),
  });

  if (topRisk.length) {
    const ro = baseOpts();
    ro.indexAxis = "y";
    ro.plugins.legend = { display: false };
    ro.scales.x.max = 100;
    ro.plugins.tooltip = Object.assign({}, tip, { callbacks: { label: (t) => ` risk ${t.raw}/100 (${riskClass(t.raw)})` } });
    makeChart("ch-risk", {
      type: "bar",
      data: {
        labels: topRisk.map((h) => h.host),
        datasets: [{ label: "Risk score", data: topRisk.map((h) => h.risk_score), backgroundColor: topRisk.map((h) => (SEV[riskClass(h.risk_score)] || { color: c.accent }).color), borderRadius: 6, borderSkipped: false, maxBarThickness: 22 }],
      },
      options: ro,
    });
  }

  // REAL HTTP status distribution (v1.1): last observed status code per endpoint
  if (hasHttpData(stats)) {
    const d = stats.http_status_dist || {};
    const buckets = [["2xx", "#34d399", "Success"], ["3xx", "#22d3ee", "Redirect"], ["4xx", "#facc15", "Client error"], ["5xx", "#fb4d6d", "Server error"]];
    const ho = baseOpts();
    ho.plugins.legend = { display: false };
    ho.plugins.tooltip = Object.assign({}, tip, { callbacks: { label: (t) => ` ${t.raw} endpoint(s) · ${buckets[t.dataIndex][2]}` } });
    makeChart("ch-http", {
      type: "bar",
      data: { labels: buckets.map((b) => b[0]), datasets: [{ label: "Endpoints", data: buckets.map((b) => d[b[0]] || 0), backgroundColor: buckets.map((b) => b[1]), borderRadius: 8, borderSkipped: false, maxBarThickness: 44 }] },
      options: ho,
    });
  }

  const authTypes = stats.auth_types || {};
  makeChart("ch-auth", {
    type: "doughnut",
    data: {
      labels: Object.keys(authTypes).map((k) => k || "unknown"),
      datasets: [{ data: Object.values(authTypes), backgroundColor: [c.accent, c.accent2, "#fb923c", "#facc15", "#34d399", "#94a3b8"], borderWidth: 0, borderRadius: 4, spacing: 2 }],
    },
    options: doughnutOpts("58%", 10.5),
  });

  const st = stats.status_dist || {};
  makeChart("ch-status", {
    type: "doughnut",
    data: {
      labels: ["Tested", "Pending", "Error"],
      datasets: [{ data: [st.tested || 0, st.pending || 0, st.error || 0], backgroundColor: ["#34d399", "#64748b", "#fb4d6d"], borderWidth: 0, borderRadius: 4, spacing: 2 }],
    },
    options: doughnutOpts("58%", 10.5),
  });
}

// expose to the router (loaded across multiple script files)
window.renderDashboard = renderDashboard;
