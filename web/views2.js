/* ================= views: discovery, owasp, attacks, incidents, vulns ================= */

/* ---------- API discovery ---------- */
const epState = { page: 1, perPage: 25, q: "", method: "", auth: "", sort: null, total: 0, selected: new Set(), pid: null };
const UNSAFE_METHODS = ["POST", "PUT", "PATCH", "DELETE"];

async function renderDiscovery(view) {
  if (!state.projects.length) {
    view.innerHTML = emptyState("target", "No projects yet", "Create a project to start inventorying APIs, then add authorized targets and import OpenAPI specifications.",
      "Create Project", () => openProjectModal());
    return;
  }
  const pid = state.currentProject || state.projects[0].id;
  if (epState.pid !== pid) { Object.assign(epState, { pid, page: 1, q: "", method: "", auth: "", sort: null, total: 0 }); epState.selected.clear(); }
  const targets = await api.get(`/api/projects/${pid}/targets`);

  view.innerHTML = `
    <div class="toolbar">
      <div class="search">${ICONS.search}<input id="ep-search" type="search" aria-label="Search endpoints" placeholder="Search endpoints (path, host, group)…" value="${esc(epState.q)}"></div>
      <select id="ep-method" aria-label="Filter by method"><option value="">All methods</option>
        ${["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => `<option ${epState.method === m ? "selected" : ""}>${m}</option>`).join("")}
      </select>
      <select id="ep-auth" aria-label="Filter by auth type"><option value="">All auth types</option>
        ${["none", "bearer", "api_key", "basic", "unknown"].map((a) => `<option ${epState.auth === a ? "selected" : ""}>${a}</option>`).join("")}
      </select>
      <button class="btn" type="button" id="btn-add-ep">${ICONS.plus} Add Endpoint</button>
      <button class="btn" type="button" id="btn-import">${ICONS.upload} Import OpenAPI</button>
    </div>
    <div class="card" style="margin-bottom:16px">
      <h3>Endpoint Inventory</h3>
      <div class="card-sub" id="ep-sub">Loading…</div>
      <div class="bulkbar" id="ep-bulk" hidden>
        <span id="ep-bulk-count"></span>
        <button class="btn sm danger" type="button" id="ep-bulk-del">${ICONS.trash} Delete selected</button>
        <button class="btn sm ghost" type="button" id="ep-bulk-clear">Clear selection</button>
      </div>
      <div class="tbl-wrap sticky" id="ep-wrap">
        <table class="tbl compact" id="ep-table">
          <caption class="sr-only">Endpoint inventory (sortable)</caption>
          <thead><tr>
            <th scope="col" class="chk"><input type="checkbox" id="ep-all" aria-label="Select all endpoints on this page"></th>
            ${[["method", "Method"], ["path", "Path"], ["host", "Host"], ["auth_type", "Auth"], ["status", "Status"], ["last_status_code", "HTTP"], ["last_tested", "Last Tested"], ["risk_score", "Risk"]]
              .map(([k, l]) => `<th scope="col" class="sortable" data-sort="${k}" aria-sort="none"><button type="button" class="th-btn" data-action="ep-sort" data-col="${k}">${l}<span class="sort-ic" aria-hidden="true"></span></button></th>`).join("")}
            <th scope="col"><span class="sr-only">Actions</span></th>
          </tr></thead>
          <tbody id="ep-body"></tbody>
        </table>
      </div>
      <div id="ep-empty"></div>
      <div class="pager" id="ep-pager"></div>
    </div>
  `;

  const authorized = targets.map((t) => esc(t.host)).join(", ") || "none";
  async function load() {
    let data;
    try {
      data = await api.get(`/api/projects/${pid}/endpoints?` + AFLogic.endpointQuery({ perPage: epState.perPage, page: epState.page, total: epState.total, q: epState.q, method: epState.method, auth: epState.auth, sort: epState.sort }));
    } catch (e) {
      $("#ep-body").innerHTML = "";
      $("#ep-empty").innerHTML = errorBanner("Could not load endpoints", e.message);
      return;
    }
    epState.total = data.total;
    const pi = AFLogic.pageInfo(data.total, epState.page, epState.perPage);
    if (pi.page !== epState.page) { epState.page = pi.page; return load(); }
    renderRows(data.endpoints, pi);
  }
  function renderRows(eps, pi) {
    $("#ep-sub").innerHTML = `${epState.total} endpoint(s) match · authorized targets: ${authorized}`;
    $("#ep-body").innerHTML = eps.map((e) => `
      <tr data-id="${e.id}" class="${epState.selected.has(e.id) ? "selected" : ""}">
        <td class="chk"><input type="checkbox" data-sel="${e.id}" aria-label="Select ${esc(e.method)} ${esc(e.path)}" ${epState.selected.has(e.id) ? "checked" : ""}></td>
        <td>${methodChip(e.method)}${UNSAFE_METHODS.includes(e.method) ? ` <span class="pill muted tiny" title="Mutating methods are never sent. Active assessments only send an OPTIONS probe for this endpoint.">probe-only</span>` : ""}</td>
        <td class="mono" title="${esc(e.path)}${e.group ? " · group: " + esc(e.group) : ""}">${esc(e.path)}</td>
        <td class="mono dim">${esc(e.host)}</td>
        <td>${authPill(e.auth_type)}</td>
        <td>${epStatusPill(e.status)}</td>
        <td>${httpChip(e.last_status_code, UNSAFE_METHODS.includes(e.method))}</td>
        <td class="dim">${e.last_tested ? fmtDate(e.last_tested) : "—"}</td>
        <td><div class="riskbar">
          <div class="track"><div class="fill risk-${riskClass(e.risk_score)}" style="width:${e.risk_score}%"></div></div>
          <span class="dim mono">${e.risk_score}</span>
        </div></td>
        <td><button class="btn sm danger" type="button" data-action="ep-del" data-id="${e.id}" aria-label="Delete ${esc(e.method)} ${esc(e.path)}" title="Delete endpoint">${ICONS.x}</button></td>
      </tr>`).join("");
    $("#ep-empty").innerHTML = eps.length === 0 ? emptyInline(epState.total === 0 && !epState.q && !epState.method && !epState.auth ? "No endpoints yet — import an OpenAPI spec or add one manually." : "No endpoints match the current filters.") : "";
    $("#ep-pager").innerHTML = epState.total === 0 ? "" : `
      <button type="button" id="epg-first" aria-label="First page" ${pi.hasPrev ? "" : "disabled"}>«</button>
      <button type="button" id="epg-prev" aria-label="Previous page" ${pi.hasPrev ? "" : "disabled"}>‹</button>
      <span>${pi.from}–${pi.to} of ${epState.total} · page ${pi.page}/${pi.pages}</span>
      <button type="button" id="epg-next" aria-label="Next page" ${pi.hasNext ? "" : "disabled"}>›</button>
      <button type="button" id="epg-last" aria-label="Last page" ${pi.hasNext ? "" : "disabled"}>»</button>`;
    const go = (p) => { epState.page = p; load(); };
    $("#epg-first") && ($("#epg-first").onclick = () => go(1));
    $("#epg-prev") && ($("#epg-prev").onclick = () => go(pi.page - 1));
    $("#epg-next") && ($("#epg-next").onclick = () => go(pi.page + 1));
    $("#epg-last") && ($("#epg-last").onclick = () => go(pi.pages));
    // sort indicators
    $$("#ep-table th.sortable").forEach((th) => {
      const on = epState.sort && epState.sort.col === th.dataset.sort;
      th.setAttribute("aria-sort", on ? (epState.sort.dir === "asc" ? "ascending" : "descending") : "none");
      th.querySelector(".sort-ic").innerHTML = on ? (epState.sort.dir === "asc" ? ICONS.chevUp : ICONS.chevDown) : "";
    });
    updateBulk();
    const all = $("#ep-all");
    all.checked = eps.length > 0 && eps.every((e) => epState.selected.has(e.id));
    all.onchange = () => { eps.forEach((e) => (all.checked ? epState.selected.add(e.id) : epState.selected.delete(e.id))); renderRows(eps, pi); };
    $$("[data-sel]").forEach((cb) => cb.addEventListener("change", () => {
      const id = +cb.dataset.sel;
      if (cb.checked) epState.selected.add(id); else epState.selected.delete(id);
      cb.closest("tr").classList.toggle("selected", cb.checked);
      all.checked = eps.every((e) => epState.selected.has(e.id));
      updateBulk();
    }));
  }
  function updateBulk() {
    const n = epState.selected.size;
    $("#ep-bulk").hidden = n === 0;
    $("#ep-bulk-count").textContent = `${n} selected`;
  }

  actions["ep-sort"] = (el) => { epState.sort = AFLogic.nextSort(epState.sort, el.dataset.col); epState.page = 1; load(); };
  actions["ep-del"] = async (el) => {
    if (!(await confirmDialog("Delete endpoint", "Remove this endpoint from the inventory?", "Delete", true))) return;
    try {
      await api.del(`/api/projects/${pid}/endpoints/${el.dataset.id}`);
      epState.selected.delete(+el.dataset.id);
      toast("Endpoint deleted", "", "ok");
      load();
    } catch (e) { toast("Delete failed", e.message, "err"); }
  };
  $("#ep-bulk-clear").addEventListener("click", () => { epState.selected.clear(); load(); });
  $("#ep-bulk-del").addEventListener("click", async () => {
    const ids = Array.from(epState.selected);
    if (!(await confirmDialog("Delete endpoints", `Remove ${ids.length} selected endpoint(s) from the inventory? Their findings stay in history.`, `Delete ${ids.length}`, true))) return;
    try {
      const r = await api.post(`/api/projects/${pid}/endpoints/delete`, { ids });
      epState.selected.clear();
      toast(`${r.deleted} endpoint(s) deleted`, "", "ok");
      load();
    } catch (e) { toast("Bulk delete failed", e.message, "err"); }
  });
  $("#ep-search").addEventListener("input", debounce((e) => { epState.q = e.target.value.trim(); epState.page = 1; load(); }, 250));
  $("#ep-method").addEventListener("change", (e) => { epState.method = e.target.value; epState.page = 1; load(); });
  $("#ep-auth").addEventListener("change", (e) => { epState.auth = e.target.value; epState.page = 1; load(); });
  $("#btn-add-ep").addEventListener("click", () => openAddEndpointModal(pid));
  $("#btn-import").addEventListener("click", () => openImportModal(pid));
  await load();
}

function httpChip(code, probeOnly) {
  if (!code) return `<span class="dim" title="Not probed yet">—</span>`;
  const b = AFLogic.statusBucket(code);
  return `<span class="http-chip b${b}" title="${probeOnly ? "Status of the OPTIONS probe (this method is never sent)" : "Last observed HTTP status"}">${code}</span>`;
}

function authPill(a) {
  const map = { bearer: "accent", api_key: "ok", basic: "medium", none: "critical", unknown: "muted" };
  const labels = { bearer: "Bearer", api_key: "API Key", basic: "Basic", none: "None", unknown: "Unknown" };
  return `<span class="pill ${map[a] || "muted"}">${labels[a] || a}</span>`;
}
function epStatusPill(s) {
  const map = { tested: "ok", pending: "muted", error: "critical" };
  return `<span class="pill ${map[s] || "muted"}">${esc(s)}</span>`;
}

function openAddEndpointModal(pid) {
  const back = modal.open("Add Endpoint", "Manually add an API endpoint to the inventory", `
    <div class="form-row">
      <label class="fld"><span class="lbl">Host (must be an authorized target)</span>
        <input id="aep-host" type="text" placeholder="api.example.com"></label>
      <label class="fld"><span class="lbl">Scheme</span>
        <select id="aep-scheme"><option value="https">https</option><option value="http">http</option></select></label>
    </div>
    <div class="form-row">
      <label class="fld"><span class="lbl">Method</span>
        <select id="aep-method"><option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option><option>DELETE</option><option>HEAD</option><option>OPTIONS</option></select></label>
      <label class="fld"><span class="lbl">Path</span>
        <input id="aep-path" type="text" placeholder="/api/v1/resource"></label>
    </div>
    <div class="form-row">
      <label class="fld"><span class="lbl">Group (optional)</span>
        <input id="aep-group" type="text" placeholder="orders"></label>
      <label class="fld"><span class="lbl">Auth type</span>
        <select id="aep-auth"><option value="unknown">Unknown</option><option value="none">None (public)</option><option value="bearer">Bearer</option><option value="api_key">API Key</option><option value="basic">Basic</option></select></label>
    </div>`,
    `<button class="btn" data-close>Cancel</button><button class="btn primary" id="aep-save">Add Endpoint</button>`);
  $("#aep-save", back).addEventListener("click", async () => {
    try {
      await api.post(`/api/projects/${pid}/endpoints`, {
        host: $("#aep-host").value.trim(),
        scheme: $("#aep-scheme").value,
        method: $("#aep-method").value,
        path: $("#aep-path").value.trim(),
        group: $("#aep-group").value.trim(),
        auth_type: $("#aep-auth").value,
      });
      modal.close();
      toast("Endpoint added", "", "ok");
      navigate("discovery");
    } catch (e) { toast("Could not add endpoint", e.message, "err"); }
  });
}

function openImportModal(pid) {
  const back = modal.open("Import OpenAPI / Swagger", "Paste an OpenAPI 3.x or Swagger 2.0 JSON document. The host must already be an authorized target.", `
    <label class="fld"><span class="lbl">Base URL (optional override)</span>
      <input id="imp-base" type="text" placeholder="https://api.example.com">
      <div class="help">Used when the spec has no servers entry, or to override it.</div></label>
    <label class="fld"><span class="lbl">Specification JSON</span>
      <textarea id="imp-spec" rows="12" style="font-family:var(--mono);font-size:11.5px" placeholder='{ "openapi": "3.0.3", ... }'></textarea>
      <div class="help">YAML is not supported — export JSON from your tooling. Documented POST/PUT/PATCH/DELETE operations are inventoried but never sent.</div></label>
    <div class="help">Offline operation: parsing happens entirely on this machine.</div>`,
    `<button class="btn" data-close>Cancel</button><button class="btn primary" id="imp-save">Import</button>`);
  $("#imp-save", back).addEventListener("click", async () => {
    try {
      const spec = JSON.parse($("#imp-spec").value);
      const res = await api.post(`/api/projects/${pid}/endpoints/import`, {
        spec: $("#imp-spec").value,
        base_url: $("#imp-base").value.trim(),
      });
      modal.close();
      toast(`Imported ${res.imported} endpoint(s)`, res.skipped ? `${res.skipped} skipped` : `from ${res.title}`, "ok");
      navigate("discovery");
    } catch (e) { toast("Import failed", e.message, "err"); }
  });
}

/* ---------- threat prevention ---------- */
async function renderThreat(view) {
  const stats = await api.get("/api/stats");
  const sev = stats.findings_by_severity || {};
  const prevention = [
    { id: "HTTPS-001", name: "HTTPS enforcement", desc: "Detects plain-HTTP endpoints", cat: "transport" },
    { id: "TLS-001", name: "TLS certificate validity", desc: "Expired / expiring / obsolete protocols", cat: "transport" },
    { id: "REDIRECT-001", name: "Redirect safety", desc: "HTTPS→HTTP downgrades, out-of-scope redirects", cat: "transport" },
    { id: "HDR-001", name: "Security headers", desc: "HSTS, nosniff, CSP, frame options, caching", cat: "headers" },
    { id: "AUTH-001", name: "Authentication enforcement", desc: "Endpoints returning data without credentials", cat: "authentication" },
    { id: "RATE-001", name: "Rate limiting", desc: "Observable rate-limit contracts and 429 behavior", cat: "rate-limit" },
    { id: "CORS-001", name: "CORS configuration", desc: "Wildcard origins with credentials", cat: "cors" },
    { id: "SCHEMA-001", name: "Schema conformance", desc: "Documented vs observed response mismatches", cat: "schema" },
  ];
  // counts per check
  let counts = {};
  try {
    const fl = await api.get("/api/findings?limit=500");
    (fl.findings || []).forEach((f) => { counts[f.check_id] = (counts[f.check_id] || 0) + 1; });
  } catch (e) { /* ignore */ }

  view.innerHTML = `
    ${banner()}
    <div class="grid kpi-grid" style="margin-bottom:16px">
      ${kpi("lock", "Critical Findings", sev.critical || 0, "require immediate attention", (sev.critical || 0) > 0 ? "k-crit" : "k-ok")}
      ${kpi("alert", "High Findings", sev.high || 0, "fix before next release", (sev.high || 0) > 0 ? "k-high" : "k-ok")}
      ${kpi("zap", "Unauthenticated Exposure", counts["AUTH-001"] || 0, "endpoints serving data without auth", (counts["AUTH-001"] || 0) > 0 ? "k-crit" : "k-ok")}
      ${kpi("gauge", "Rate-Limit Coverage", (counts["RATE-001"] || 0), "endpoints without observable limits", (counts["RATE-001"] || 0) > 0 ? "k-high" : "k-ok")}
    </div>
    <div class="card">
      <h3>Prevention Controls</h3>
      <div class="card-sub">Each control maps to security checks executed during assessments</div>
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>Control</th><th>Category</th><th>Description</th><th>Findings</th><th>Status</th></tr></thead>
        <tbody>
          ${prevention.map((p) => {
            const n = counts[p.id] || 0;
            return `<tr>
              <td><b>${esc(p.name)}</b> <span class="dim mono" style="font-size:10px">${p.id}</span></td>
              <td><span class="pill muted">${esc(p.cat)}</span></td>
              <td class="dim">${esc(p.desc)}</td>
              <td>${n}</td>
              <td>${n === 0 ? '<span class="pill ok">No issues</span>' : `<span class="pill high">${n} finding(s)</span>`}</td>
            </tr>`;
          }).join("")}
        </tbody>
      </table></div>
    </div>`;
}

/* ---------- OWASP mapping ---------- */
const OWASP_TOP10 = [
  { id: "API1", title: "Broken Object Level Authorization", desc: "Endpoints returning data without authentication or exposing objects of other users.", checks: "AUTH-001" },
  { id: "API2", title: "Broken Authentication", desc: "Weak token configuration, missing challenges, basic auth over insecure channels.", checks: "AUTH-002, AUTH-003" },
  { id: "API3", title: "Broken Object Property Level Authorization", desc: "Responses exposing sensitive or undocumented properties; verbose errors leaking internals.", checks: "DISC-001, DISC-002, SCHEMA-001" },
  { id: "API4", title: "Unrestricted Resource Consumption", desc: "Missing rate limits and missing headers that enable abusive automated consumption.", checks: "RATE-001" },
  { id: "API6", title: "Unrestricted Access to Sensitive Business Flows", desc: "Schema drift and unexpected response content that exposes business flows.", checks: "SCHEMA-001, DISC-003" },
  { id: "API8", title: "Security Misconfiguration", desc: "TLS, headers, CORS, methods, transport and general hardening gaps.", checks: "HTTPS-001, TLS-001, REDIRECT-001, HDR-001, HDR-002, COOKIE-001, METHOD-001, CORS-001" },
];

async function renderOWASP(view) {
  let findings = [];
  try {
    const fl = await api.get("/api/findings?limit=500");
    findings = fl.findings || [];
  } catch (e) { /* empty */ }
  const byCheck = {};
  findings.forEach((f) => { (byCheck[f.check_id] = byCheck[f.check_id] || []).push(f); });

  view.innerHTML = `
    <div class="banner info">
      <div class="b-ico">${ICONS.info}</div>
      <div><b>Mapping note.</b> Findings are mapped to the OWASP API Security Top 10 (2023) categories for triage.
      This mapping is informational; API Fortress is not OWASP-certified and does not claim compliance verification.</div>
    </div>
    <div class="owasp-grid">
      ${OWASP_TOP10.map((cat) => {
        const checkIDs = cat.checks.split(", ").map((c) => c.trim());
        const catFindings = checkIDs.flatMap((c) => byCheck[c] || []);
        const counts = {};
        catFindings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
        const worst = ["critical", "high", "medium", "low", "info"].find((s) => counts[s]);
        return `<div class="card owasp-item">
          <div class="num">${cat.id}<small>2023</small></div>
          <div style="flex:1">
            <h3 style="font-size:13.5px">${esc(cat.title)}</h3>
            <div class="card-sub" style="margin-bottom:8px">${esc(cat.desc)}</div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
              ${worst ? `<span class="pill ${worst}">${catFindings.length} finding(s)</span>` : '<span class="pill ok">No findings mapped</span>'}
              ${SEV_ORDER.filter((s) => counts[s]).map((s) => `<span class="pill ${s}" style="font-size:9.5px">${counts[s]} ${s}</span>`).join("")}
            </div>
            <div class="help" style="margin-top:8px">Checks: ${checkIDs.map((c) => `<span class="mono">${c}</span>`).join(" · ")}</div>
          </div>
        </div>`;
      }).join("")}
    </div>`;
}

/* ---------- attacks ---------- */
async function renderAttacks(view) {
  // "Attacks" = attack-surface indicators: what an attacker could exploit,
  // framed defensively. We show the sharpest confirmed signals.
  let findings = [];
  try {
    const fl = await api.get("/api/findings?limit=500");
    findings = fl.findings || [];
  } catch (e) { /* ignore */ }
  const attackSurface = findings.filter((f) =>
    ["AUTH-001", "CORS-001", "METHOD-001", "HTTPS-001", "AUTH-003"].includes(f.check_id) && f.confidence === "confirmed");

  const groups = [
    { id: "AUTH-001", name: "Unauthenticated Access", icon: "lock", desc: "Endpoints that returned data without any credentials — directly readable by anyone who can reach the API." },
    { id: "CORS-001", name: "Cross-Origin Exposure", icon: "globe", desc: "CORS policies that let arbitrary websites read authenticated responses from a victim's browser." },
    { id: "METHOD-001", name: "Dangerous Methods", icon: "layers", desc: "TRACE/TRACK enabled or state-changing methods exposed without corresponding documentation." },
    { id: "HTTPS-001", name: "Cleartext Transport", icon: "zap", desc: "Endpoints reachable over plain HTTP where credentials and payloads travel unencrypted." },
    { id: "AUTH-003", name: "Token Weaknesses", icon: "key", desc: "JWT configuration issues such as the none algorithm, missing expiration or excessive lifetime." },
  ];
  view.innerHTML = `
    ${banner()}
    ${attackSurface.length === 0 ? emptyState("shield", "No attack-surface indicators", "No confirmed exposure signals in the current findings. Run an active assessment to verify observable behavior.", "Go to Assessment History", () => navigate("history")) : ""}
    <div class="grid two">
      ${groups.map((g) => {
        const items = attackSurface.filter((f) => f.check_id === g.id);
        if (!items.length) return "";
        return `<div class="card">
          <h3>${g.name} <span class="pill critical" style="margin-left:8px">${items.length}</span></h3>
          <div class="card-sub">${esc(g.desc)}</div>
          ${items.slice(0, 5).map((f) => `
            <div class="clickable row-item" tabindex="0" role="button" data-action="finding" data-id="${f.id}">
              <div>
                <div style="font-size:12.5px">${esc(f.endpoint_label)}</div>
                <div class="dim" style="font-size:11px">${esc(f.title)}</div>
              </div>
              ${sevPill(f.severity)}
            </div>`).join("")}
          ${items.length > 5 ? `<div class="help" style="margin-top:6px">+ ${items.length - 5} more…</div>` : ""}
        </div>`;
      }).join("")}
    </div>`;
}

/* ---------- incidents ---------- */
async function renderIncidents(view) {
  let findings = [];
  try {
    const fl = await api.get("/api/findings?limit=500");
    findings = (fl.findings || []).filter((f) => f.severity === "critical" || f.severity === "high");
  } catch (e) { /* ignore */ }
  const sorted = findings.sort((a, b) => (a.severity === b.severity ? b.id - a.id : a.severity === "critical" ? -1 : 1));

  view.innerHTML = `
    <div class="card">
      <h3>Incidents — Critical & High Findings</h3>
      <div class="card-sub">${sorted.length} event(s) requiring attention</div>
      ${sorted.length === 0 ? emptyInline("No critical or high findings recorded. This is not a guarantee of security — keep assessing after every change.") : `
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Endpoint</th><th>Assessment</th><th>Time</th></tr></thead>
        <tbody>
          ${sorted.map((f) => `
            <tr class="clickable" tabindex="0" role="button" data-action="finding" data-id="${f.id}">
              <td class="mono">#${f.id}</td>
              <td>${sevPill(f.severity)}</td>
              <td>${esc(f.title)}</td>
              <td class="mono dim">${esc(f.endpoint_label)}</td>
              <td class="mono dim">#${f.assessment_id}</td>
              <td class="dim">${fmtDate(f.created_at)}</td>
            </tr>`).join("")}
        </tbody>
      </table></div>`}
    </div>`;
}

/* ---------- vulnerabilities ---------- */
let vulnState = { page: 1, perPage: 15, severity: "", q: "", assessment: 0 };

function vulnParams(extra) {
  const params = new URLSearchParams(extra || {});
  if (vulnState.severity) params.set("severity", vulnState.severity);
  if (vulnState.q) params.set("q", vulnState.q);
  if (vulnState.assessment) params.set("assessment_id", vulnState.assessment);
  if (state.currentProject) params.set("project_id", state.currentProject);
  return params;
}

actions["clear-run-filter"] = () => { vulnState.assessment = 0; vulnState.page = 1; navigate("vulnerabilities"); };

async function renderVulns(view) {
  const data = await api.get("/api/findings?" + vulnParams({ limit: vulnState.perPage, offset: (vulnState.page - 1) * vulnState.perPage }).toString());
  const findings = data.findings || [];
  const total = data.total || 0;
  const pi = AFLogic.pageInfo(total, vulnState.page, vulnState.perPage);
  if (pi.page !== vulnState.page) { vulnState.page = pi.page; return renderVulns(view); }

  view.innerHTML = `
    <div class="toolbar">
      <div class="search">${ICONS.search}<input id="v-q" type="search" aria-label="Search findings" placeholder="Search findings…" value="${esc(vulnState.q)}"></div>
      <select id="v-sev" aria-label="Filter by severity">
        <option value="">All severities</option>
        ${SEV_ORDER.map((s) => `<option value="${s}" ${vulnState.severity === s ? "selected" : ""}>${SEV[s].label}</option>`).join("")}
      </select>
      <a class="btn" id="v-csv" href="/api/findings/export.csv?${vulnParams().toString()}" download="api-fortress-findings.csv">${ICONS.download} Export CSV</a>
    </div>
    ${vulnState.assessment ? `<div class="filter-chip"><span>Showing findings of assessment #${vulnState.assessment}</span><button type="button" class="btn sm ghost" data-action="clear-run-filter">${ICONS.x} Clear</button></div>` : ""}
    <div class="card">
      <h3>Security Findings</h3>
      <div class="card-sub">${total} finding(s) · page ${pi.page} of ${pi.pages}</div>
      ${findings.length === 0 ? emptyInline("No findings match the current filters.") : `
      <div class="tbl-wrap sticky"><table class="tbl">
        <caption class="sr-only">Security findings</caption>
        <thead><tr><th scope="col">ID</th><th scope="col">Severity</th><th scope="col">Confidence</th><th scope="col">Title</th><th scope="col">Category</th><th scope="col">Endpoint</th><th scope="col">Time</th></tr></thead>
        <tbody>
          ${findings.map((f) => `
            <tr class="clickable" tabindex="0" role="button" aria-label="Open finding ${f.id}: ${esc(f.title)}" data-action="finding" data-id="${f.id}">
              <td class="mono">#${f.id}</td>
              <td>${sevPill(f.severity)}</td>
              <td><span class="pill muted">${esc(f.confidence)}</span></td>
              <td>${esc(f.title)}${(f.evidence || "").includes("[Rust analyzer]") ? ` <span class="pill accent tiny" title="Evidence includes the Rust analyzer's independent observation">analyzer</span>` : ""}</td>
              <td class="dim">${esc(f.category)}</td>
              <td class="mono dim">${esc(f.endpoint_label)}</td>
              <td class="dim">${fmtDate(f.created_at)}</td>
            </tr>`).join("")}
        </tbody>
      </table></div>
      <div class="pager">
        <button type="button" id="pg-first" aria-label="First page" ${pi.hasPrev ? "" : "disabled"}>«</button>
        <button type="button" id="pg-prev" aria-label="Previous page" ${pi.hasPrev ? "" : "disabled"}>‹</button>
        <span>Page ${pi.page} / ${pi.pages} · ${total} total</span>
        <button type="button" id="pg-next" aria-label="Next page" ${pi.hasNext ? "" : "disabled"}>›</button>
        <button type="button" id="pg-last" aria-label="Last page" ${pi.hasNext ? "" : "disabled"}>»</button>
      </div>`}
    </div>
  `;
  const refreshCsv = () => { $("#v-csv").href = "/api/findings/export.csv?" + vulnParams().toString(); };
  $("#v-q").addEventListener("input", debounce((e) => { vulnState.q = e.target.value; vulnState.page = 1; renderVulns(view); }, 250));
  $("#v-sev").addEventListener("change", (e) => { vulnState.severity = e.target.value; vulnState.page = 1; refreshCsv(); renderVulns(view); });
  $("#pg-first") && ($("#pg-first").onclick = () => { vulnState.page = 1; renderVulns(view); });
  $("#pg-prev") && ($("#pg-prev").onclick = () => { vulnState.page = pi.page - 1; renderVulns(view); });
  $("#pg-next") && ($("#pg-next").onclick = () => { vulnState.page = pi.page + 1; renderVulns(view); });
  $("#pg-last") && ($("#pg-last").onclick = () => { vulnState.page = pi.pages; renderVulns(view); });
}

// expose to the router (loaded across multiple script files)
window.renderDiscovery = renderDiscovery;
window.renderThreat = renderThreat;
window.renderOWASP = renderOWASP;
window.renderAttacks = renderAttacks;
window.renderIncidents = renderIncidents;
window.renderVulns = renderVulns;
