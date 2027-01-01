/* ================= views: specs, openapi testing, iplists, rules, history, settings ================= */

/* ---------- api specifications ---------- */
async function renderSpecs(view) {
  if (!state.projects.length) {
    view.innerHTML = emptyState("doc", "No projects yet", "Create a project first, then import OpenAPI or Swagger specifications for offline validation and testing.", "Create Project", () => openProjectModal());
    return;
  }
  view.innerHTML = `
    <div class="grid two">
      <div class="card">
        <h3>Validate a Specification</h3>
        <div class="card-sub">Offline structural validation — nothing is sent anywhere</div>
        <label class="fld"><span class="lbl">OpenAPI / Swagger JSON</span>
          <textarea id="spec-input" rows="14" style="font-family:var(--mono);font-size:11.5px" placeholder='{ "openapi": "3.0.3", ... }'></textarea></label>
        <button class="btn primary" id="spec-validate">${ICONS.check} Validate</button>
      </div>
      <div class="card" id="spec-result">
        <h3>Validation Result</h3>
        <div class="card-sub">Paste a document and press Validate</div>
        ${emptyInline("The result appears here.")}
      </div>
    </div>
    <div class="card" style="margin-top:16px">
      <h3>Sample Documents</h3>
      <div class="card-sub">Bundled safe samples for testing the whole flow offline</div>
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>Sample</th><th>Flavor</th><th>Host</th><th>Description</th><th></th></tr></thead>
        <tbody>
          <tr>
            <td><b>Mock Retail API</b></td><td><span class="pill accent">openapi3</span></td>
            <td class="mono">127.0.0.1:9319</td>
            <td class="dim">Matches the bundled mock server (mockapi)</td>
            <td><button class="btn sm" id="load-mock-spec">Load</button></td>
          </tr>
          <tr>
            <td><b>Petstore (Swagger 2.0)</b></td><td><span class="pill ok">swagger2</span></td>
            <td class="mono">petstore.example.test</td>
            <td class="dim">Classic swagger 2.0 shape — use for parser coverage</td>
            <td><button class="btn sm" id="load-pet-spec">Load</button></td>
          </tr>
        </tbody>
      </table></div>
    </div>
  `;

  $("#spec-validate").addEventListener("click", async () => {
    const spec = $("#spec-input").value;
    if (!spec.trim()) { toast("Empty document", "Paste a specification first", "warn"); return; }
    try {
      JSON.parse(spec);
    } catch (e) { toast("Invalid JSON", e.message, "err"); return; }
    const box = $("#spec-result");
    box.innerHTML = `<h3>Validation Result</h3><div class="card-sub">Analyzing…</div><div class="skel" style="height:120px"></div>`;
    try {
      const r = await api.post("/api/openapi/validate", { spec });
      const errors = r.errors || [], warnings = r.warnings || [];
      box.innerHTML = `
        <h3>Validation Result</h3>
        <div class="card-sub">${r.flavor === "openapi3" ? "OpenAPI" : "Swagger"} ${esc(r.version || "")} — ${esc(r.title || "")}</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
          ${r.valid ? '<span class="pill ok">Valid</span>' : '<span class="pill critical">Problems found</span>'}
          <span class="pill accent">${r.operations} operations</span>
          ${(r.hosts || []).map((h) => `<span class="pill muted mono">${esc(h)}</span>`).join("")}
        </div>
        ${errors.length ? `<div style="color:var(--crit);font-size:12.5px"><b>Errors</b><ul style="margin:6px 0">${errors.map((e) => `<li>${esc(e)}</li>`).join("")}</ul></div>` : ""}
        ${warnings.length ? `<div style="color:var(--med);font-size:12.5px"><b>Warnings</b><ul style="margin:6px 0">${warnings.map((w) => `<li>${esc(w)}</li>`).join("")}</ul></div>` : ""}
        ${!errors.length && !warnings.length ? emptyInline("No structural issues found.") : ""}`;
    } catch (e) {
      box.innerHTML = `<h3>Validation Result</h3><div class="card-sub">Failed</div><div class="banner"><div class="b-ico">${ICONS.alert}</div><div>${esc(e.message)}</div></div>`;
    }
  });
  $("#load-mock-spec").addEventListener("click", async () => {
    try {
      const r = await fetch("/samples/mock-retail-openapi.json");
      $("#spec-input").value = JSON.stringify(await r.json(), null, 2);
      toast("Sample loaded", "Mock Retail API (OpenAPI 3)", "ok");
    } catch (e) { toast("Could not load sample", e.message, "err"); }
  });
  $("#load-pet-spec").addEventListener("click", async () => {
    try {
      const r = await fetch("/samples/petstore-swagger2.json");
      $("#spec-input").value = JSON.stringify(await r.json(), null, 2);
      toast("Sample loaded", "Petstore (Swagger 2.0)", "ok");
    } catch (e) { toast("Could not load sample", e.message, "err"); }
  });
}

/* ---------- openapi testing ---------- */
async function renderOpenAPITesting(view) {
  if (!state.projects.length) {
    view.innerHTML = emptyState("flask", "No projects yet", "Create a project and import an OpenAPI specification to test documented schemas against observed responses.", "Create Project", () => openProjectModal());
    return;
  }
  let findings = [];
  try {
    const fl = await api.get("/api/findings?limit=500");
    findings = (fl.findings || []).filter((f) => f.check_id === "SCHEMA-001");
  } catch (e) { /* ignore */ }
  const pid = state.currentProject || state.projects[0].id;
  const endpoints = await api.get(`/api/projects/${pid}/endpoints`);
  const withSchema = endpoints.filter((e) => e.schema && e.schema.length > 5);

  view.innerHTML = `
    <div class="grid kpi-grid" style="margin-bottom:16px">
      ${kpi("doc", "Endpoints with Schema", withSchema.length, "documented via OpenAPI import", "k-info")}
      ${kpi("check", "Schema Mismatches", findings.length, "observed vs documented", findings.length ? "k-high" : "k-ok")}
      ${kpi("target", "Endpoints without Schema", endpoints.length - withSchema.length, "manual additions", "k-ok")}
    </div>
    <div class="card" style="margin-bottom:16px">
      <h3>How schema testing works</h3>
      <div class="card-sub">SCHEMA-001 executes during active assessments</div>
      <div style="font-size:13px;color:var(--muted);line-height:1.7">
        During an <b>active assessment</b>, every endpoint imported from an OpenAPI document is requested with your
        configured credentials. The observed JSON response is compared field-by-field against the documented schema:
        type mismatches, missing required fields and (for closed schemas) undocumented fields are recorded as findings
        with the full evidence trail. Comparison runs locally in the Go engine and the Rust analyzer, cross-checking
        each other. Passive mode never sends requests — it only validates the imported documents themselves.
      </div>
    </div>
    <div class="card">
      <h3>Schema Conformance Findings</h3>
      <div class="card-sub">${findings.length} mismatch report(s)</div>
      ${findings.length === 0 ? emptyInline("No schema mismatches recorded yet. Import a spec, add credentials, and run an active assessment.") : `
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>Endpoint</th><th>Differences</th><th>Severity</th><th>Assessment</th><th>Time</th></tr></thead>
        <tbody>
          ${findings.map((f) => `
            <tr class="clickable" tabindex="0" role="button" data-action="finding" data-id="${f.id}">
              <td class="mono">${esc(f.endpoint_label)}</td>
              <td class="dim" style="max-width:380px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(f.evidence)}</td>
              <td>${sevPill(f.severity)}</td>
              <td class="mono dim">#${f.assessment_id}</td>
              <td class="dim">${fmtDate(f.created_at)}</td>
            </tr>`).join("")}
        </tbody>
      </table></div>`}
    </div>`;
}

/* ---------- ip lists (authorized targets) ---------- */
async function renderIPLists(view) {
  if (!state.projects.length) {
    view.innerHTML = emptyState("globe", "No projects yet", "Authorized target lists belong to projects. Create one to manage which hosts API Fortress may contact.", "Create Project", () => openProjectModal());
    return;
  }
  const pid = state.currentProject || state.projects[0].id;
  const targets = await api.get(`/api/projects/${pid}/targets`);

  view.innerHTML = `
    <div class="banner info">
      <div class="b-ico">${ICONS.info}</div>
      <div><b>Scope boundary.</b> Requests are only issued to hosts on this list. Loopback, private ranges and
      cloud metadata endpoints are blocked by default; enable private-network testing in Settings only for systems you own.</div>
    </div>
    <div class="card" style="margin-bottom:16px">
      <h3>Authorize Target</h3>
      <div class="card-sub">Add a host this project is explicitly allowed to test</div>
      <div class="form-row">
        <label class="fld"><span class="lbl">Host (hostname or host:port)</span>
          <input id="tgt-host" type="text" placeholder="api.example.com or 127.0.0.1:9319"></label>
        <label class="fld"><span class="lbl">Note (optional)</span>
          <input id="tgt-note" type="text" placeholder="staging cluster"></label>
      </div>
      <button class="btn primary" id="tgt-add">${ICONS.plus} Add Target</button>
    </div>
    <div class="card">
      <h3>Authorized Targets</h3>
      <div class="card-sub">${targets.length} host(s) authorized in this project</div>
      ${targets.length === 0 ? emptyInline("No targets authorized yet. Add the host you own and want to assess.") : `
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>Host</th><th>Base URL</th><th>Note</th><th>Added</th><th></th></tr></thead>
        <tbody>
          ${targets.map((t) => `
            <tr>
              <td class="mono">${esc(t.host)}</td>
              <td class="mono dim">${esc(t.base_url || "—")}</td>
              <td class="dim">${esc(t.note || "—")}</td>
              <td class="dim">${fmtDate(t.created_at)}</td>
              <td><button class="btn sm danger" type="button" data-del-tgt="${t.id}" aria-label="Remove target ${esc(t.host)}">${ICONS.x}</button></td>
            </tr>`).join("")}
        </tbody>
      </table></div>`}
    </div>
  `;
  $("#tgt-add").addEventListener("click", async () => {
    try {
      await api.post(`/api/projects/${pid}/targets`, { host: $("#tgt-host").value.trim(), note: $("#tgt-note").value.trim() });
      toast("Target authorized", "", "ok");
      renderIPLists(view);
    } catch (e) { toast("Could not add target", e.message, "err"); }
  });
  $$("[data-del-tgt]").forEach((b) => b.addEventListener("click", async () => {
    if (!(await confirmDialog("Remove target", "This host will no longer be authorized for assessments in this project.", "Remove", true))) return;
    try {
      await api.del(`/api/projects/${pid}/targets/${b.dataset.delTgt}`);
      toast("Target removed", "", "ok");
      renderIPLists(view);
    } catch (e) { toast("Remove failed", e.message, "err"); }
  }));
}

/* ---------- rules (check catalog) ---------- */
async function renderRules(view) {
  const res = await fetch("/api/meta").then((r) => r.json()).catch(() => ({}));
  view.innerHTML = `
    <div class="card" style="margin-bottom:16px">
      <h3>Security Check Catalog</h3>
      <div class="card-sub">All checks executed during assessments · Rust analyzer: ${res.rust_analyzer ? '<span class="pill ok">active</span>' : '<span class="pill muted">fallback (Go engine)</span>'}</div>
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>ID</th><th>Check</th><th>Category</th><th>OWASP API (2023)</th><th>Mode</th></tr></thead>
        <tbody>
          ${RULES.map((r) => `
            <tr>
              <td class="mono">${r.id}</td>
              <td><b>${esc(r.name)}</b><div class="dim" style="font-size:11.5px">${esc(r.desc)}</div></td>
              <td><span class="pill muted">${esc(r.cat)}</span></td>
              <td class="dim mono" style="font-size:11px">${esc(r.owasp)}</td>
              <td>${r.active ? '<span class="pill accent">active</span>' : '<span class="pill muted">passive+</span>'}</td>
            </tr>`).join("")}
        </tbody>
      </table></div>
    </div>
    <div class="card">
      <h3>What API Fortress never does</h3>
      <div class="card-sub">Hard boundaries built into the engine</div>
      <ul style="margin:0;padding-left:18px;color:var(--muted);font-size:13px;line-height:2">
        <li>No credential guessing, brute-forcing or account access</li>
        <li>No vulnerability exploitation or destructive testing</li>
        <li>No requests to hosts outside the authorized list (including redirects)</li>
        <li>No crawling of unrelated domains or uncontrolled discovery</li>
        <li>Rate-limit probes stop at the first protective response and honor Retry-After</li>
      </ul>
    </div>`;
}

const RULES = [
  { id: "HTTPS-001", name: "HTTPS enforcement", desc: "Flags endpoints served over plain HTTP", cat: "transport", owasp: "API8", active: false },
  { id: "TLS-001", name: "TLS certificate validity", desc: "Expiration, validity window, obsolete protocol versions", cat: "transport", owasp: "API8", active: false },
  { id: "REDIRECT-001", name: "Redirect behavior", desc: "HTTPS→HTTP downgrades and out-of-scope redirects", cat: "transport", owasp: "API8", active: false },
  { id: "HDR-001", name: "Security headers", desc: "HSTS, X-Content-Type-Options, CSP, frame options, caching", cat: "headers", owasp: "API8", active: false },
  { id: "HDR-002", name: "Content-Type handling", desc: "Missing or mismatched Content-Type on bodies", cat: "headers", owasp: "API8", active: false },
  { id: "COOKIE-001", name: "Cookie security attributes", desc: "Secure, HttpOnly, SameSite on Set-Cookie", cat: "headers", owasp: "API8", active: false },
  { id: "DISC-001", name: "Server information disclosure", desc: "Version banners in Server / X-Powered-By", cat: "disclosure", owasp: "API3", active: false },
  { id: "DISC-002", name: "Error information exposure", desc: "Stack traces and database errors in responses", cat: "disclosure", owasp: "API3", active: false },
  { id: "DISC-003", name: "Unexpected response content", desc: "HTML login pages and other unexpected bodies", cat: "disclosure", owasp: "API8", active: false },
  { id: "AUTH-001", name: "Authentication enforcement", desc: "Endpoints returning data without credentials", cat: "authentication", owasp: "API1", active: true },
  { id: "AUTH-002", name: "Authentication configuration", desc: "Missing challenges, basic-auth usage signals", cat: "authentication", owasp: "API2", active: false },
  { id: "AUTH-003", name: "JWT configuration", desc: "alg none, missing exp, excessive lifetime (local decode)", cat: "authentication", owasp: "API2", active: false },
  { id: "METHOD-001", name: "HTTP method configuration", desc: "TRACE/TRACK and undocumented state-changing methods", cat: "methods", owasp: "API8", active: true },
  { id: "RATE-001", name: "Rate-limit verification", desc: "Observable limits, headers and 429/Retry-After behavior", cat: "rate-limit", owasp: "API4", active: true },
  { id: "CORS-001", name: "CORS configuration", desc: "Wildcard origins, credentials combinations", cat: "cors", owasp: "API8", active: true },
  { id: "SCHEMA-001", name: "Schema validation", desc: "Documented vs observed response structure", cat: "schema", owasp: "API6", active: false },
];

/* ---------- assessment history ---------- */
async function renderHistory(view) {
  if (!state.projects.length) {
    view.innerHTML = emptyState("activity", "No projects yet", "Assessment history appears once you create a project and run your first assessment.", "Create Project", () => openProjectModal());
    return;
  }
  const pid = state.currentProject || state.projects[0].id;
  const runs = await api.get(`/api/projects/${pid}/assessments`);

  view.innerHTML = `
    <div class="toolbar">
      <button class="btn primary" type="button" id="run-passive">${ICONS.play} Run Passive Assessment</button>
      <button class="btn" type="button" id="run-active">${ICONS.zap} Run Active Assessment</button>
      <a class="btn" href="/api/findings/export.csv?project_id=${pid}" download="api-fortress-findings.csv">${ICONS.download} Export all findings (CSV)</a>
    </div>
    <div class="card" style="margin-bottom:16px">
      <h3>Assessment Runs</h3>
      <div class="card-sub">${runs.length} run(s) in this project</div>
      ${runs.length === 0 ? emptyInline("No assessments yet. Run a passive one first — it needs no confirmation because it sends no requests.") : `
      <div class="tbl-wrap"><table class="tbl">
        <caption class="sr-only">Assessment runs</caption>
        <thead><tr><th scope="col">ID</th><th scope="col">Mode</th><th scope="col">Status</th><th scope="col">Progress</th><th scope="col">Targets</th><th scope="col">Requests</th><th scope="col">Findings</th><th scope="col">Started</th><th scope="col">Finished</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>
          ${runs.map((a) => `
            <tr id="run-row-${a.id}">
              <td class="mono">#${a.id}</td>
              <td><span class="pill ${a.mode === "active" ? "accent" : "muted"}">${esc(a.mode)}</span></td>
              <td>${statusPill(a.status)}</td>
              <td style="min-width:110px">
                <div class="progress ${a.status === "running" ? "warn" : ""}">
                  <div class="bar" style="width:${Math.round(a.progress)}%"></div>
                </div>
              </td>
              <td>${a.targets}</td>
              <td>${a.requests}</td>
              <td>${a.findings}</td>
              <td class="dim">${fmtDate(a.started_at)}</td>
              <td class="dim">${a.finished_at ? fmtDate(a.finished_at) : "—"}</td>
              <td style="white-space:nowrap">
                <button class="btn sm" type="button" data-action="run-detail" data-id="${a.id}">Details</button>
                ${a.status === "running" ? `<button class="btn sm danger" type="button" data-action="run-stop" data-id="${a.id}">Stop</button>` : ""}
              </td>
            </tr>`).join("")}
        </tbody>
      </table></div>`}
    </div>
    <div class="card">
      <h3>Compare Runs</h3>
      <div class="card-sub">Per-check differences between two completed runs</div>
      <div id="compare-box">${emptyInline("Need at least two completed runs to compare.")}</div>
    </div>
  `;

  $("#run-passive").addEventListener("click", () => startAssessment(pid, "passive"));
  $("#run-active").addEventListener("click", () => confirmActiveAssessment(pid));
  renderCompare(runs);
}
actions["run-stop"] = (el) => cancelAssessment(+el.dataset.id);

async function renderCompare(runs) {
  const completed = runs.filter((r) => r.status === "completed");
  const box = $("#compare-box");
  if (!box || completed.length < 2) return;
  const opt = (sel) => completed.map((r) => `<option value="${r.id}" ${r.id === sel ? "selected" : ""}>Run #${r.id} · ${r.mode} · ${fmtDate(r.started_at)} · ${r.findings} finding(s)</option>`).join("");
  const initial = { a: completed[1].id, b: completed[0].id };       // older vs newer
  box.innerHTML = `
    <div class="form-row" style="margin-bottom:10px">
      <label class="fld"><span class="lbl">Baseline (older)</span><select id="cmp-a">${opt(initial.a)}</select></label>
      <label class="fld"><span class="lbl">Compare to (newer)</span><select id="cmp-b">${opt(initial.b)}</select></label>
    </div>
    <div id="cmp-out" aria-live="polite"></div>`;
  async function draw() {
    const a = +$("#cmp-a").value, b = +$("#cmp-b").value;
    const out = $("#cmp-out");
    out.innerHTML = `<div class="skel" style="height:120px"></div>`;
    try {
      const [p1, p2] = await Promise.all([api.get(`/api/assessments/${a}/findings`), api.get(`/api/assessments/${b}/findings`)]);
      const r = AFLogic.compareRuns(p1 || [], p2 || []);
      const stateLabel = { new: ["critical", "new"], resolved: ["ok", "resolved"], worse: ["high", "worse"], better: ["ok", "better"], same: ["muted", "unchanged"] };
      out.innerHTML = `
        <div class="cmp-summary">
          ${SEV_ORDER.map((s) => { const d = r.bySev[s].after - r.bySev[s].before; return `<div class="cmp-chip">${sevPill(s)}<b>${r.bySev[s].before} → ${r.bySev[s].after}</b><span class="pill ${d > 0 ? "critical" : d < 0 ? "ok" : "muted"}">${d > 0 ? "+" : ""}${d}</span></div>`; }).join("")}
        </div>
        <div class="help" style="margin:8px 0">${r.newCount} new check(s) · ${r.resolvedCount} resolved · positive deltas mean the newer run found more.</div>
        ${r.rows.length === 0 ? emptyInline("Neither run has findings.") : `
        <div class="tbl-wrap"><table class="tbl">
          <caption class="sr-only">Per-check comparison</caption>
          <thead><tr><th scope="col">Check</th><th scope="col">Severity</th><th scope="col">Title</th><th scope="col">Run #${a}</th><th scope="col">Run #${b}</th><th scope="col">Delta</th><th scope="col">State</th></tr></thead>
          <tbody>
            ${r.rows.map((x) => `<tr>
              <td class="mono">${esc(x.check_id)}</td><td>${sevPill(x.severity)}</td><td>${esc(x.title)}</td>
              <td>${x.before}</td><td>${x.after}</td>
              <td><span class="pill ${x.delta > 0 ? "critical" : x.delta < 0 ? "ok" : "muted"}">${x.delta > 0 ? "+" : ""}${x.delta}</span></td>
              <td><span class="pill ${stateLabel[x.state][0]}">${stateLabel[x.state][1]}</span></td>
            </tr>`).join("")}
          </tbody>
        </table></div>`}`;
    } catch (e) { out.innerHTML = errorBanner("Comparison failed", e.message, false); }
  }
  $("#cmp-a").addEventListener("change", draw);
  $("#cmp-b").addEventListener("change", draw);
  draw();
}

async function startAssessment(pid, mode, confirmActive) {
  try {
    const a = await api.post(`/api/projects/${pid}/assessments`, { mode, confirm: !!confirmActive });
    toast(`Assessment #${a.id} started`, mode === "active" ? "Sending authorized GET/HEAD/OPTIONS requests" : "No requests will be sent", "ok");
    trackAssessment(a.id, mode);
    navigate("history");
  } catch (e) {
    toast("Could not start assessment", e.message, "err");
  }
}

function confirmActiveAssessment(pid) {
  const back = modal.open("Confirm Active Assessment", "", `
    <div class="banner" style="margin:0 0 14px">
      <div class="b-ico">${ICONS.alert}</div>
      <div><b>Active mode sends real HTTP requests</b> to every endpoint of this project's authorized targets
      (including a small rate-limit probe). Confirm that you own these systems or are explicitly authorized to test them.</div>
    </div>
    <label style="display:flex;gap:10px;align-items:flex-start;font-size:13px">
      <input type="checkbox" id="act-confirm" style="margin-top:3px;width:16px;height:16px">
      <span>I confirm all authorized targets in this project are systems I own or have explicit written permission to test.</span>
    </label>`,
    `<button class="btn" data-close>Cancel</button>
     <button class="btn primary" id="act-go" disabled>Start Active Assessment</button>`);
  $("#act-confirm", back).addEventListener("change", (e) => { $("#act-go", back).disabled = !e.target.checked; });
  $("#act-go", back).addEventListener("click", () => {
    if (!$("#act-confirm", back).checked) return;
    modal.close();
    startAssessment(pid, "active", true);
  });
}

/* ---------- persistent, animated run tracker (stays visible across views) ---------- */
let trackTimer = null, trackHideTimer = null;
function renderTracker(a, label) {
  const el = $("#run-progress");
  if (!el) return;
  const pct = Math.max(0, Math.min(100, Math.round(a.progress || 0)));
  const running = a.status === "running";
  el.hidden = false;
  el.dataset.status = a.status;
  el.dataset.progress = String(pct);
  el.dataset.assessment = String(a.id);
  el.className = "run-progress " + a.status;
  el.innerHTML = `
    <div class="rp-inner">
      <span class="rp-label">${running ? '<span class="rp-dot" aria-hidden="true"></span>' : ""}Assessment #${a.id} · ${esc(a.mode || label || "")} · ${esc(a.status)}</span>
      <div class="progress rp-bar ${running ? "" : "done"}" role="progressbar" aria-label="Assessment progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><div class="bar" style="width:${pct}%"></div></div>
      <span class="rp-pct">${pct}%</span>
      <span class="rp-meta">${a.requests || 0} request(s) · ${a.findings || 0} finding(s)</span>
      ${running ? `<button class="btn sm danger" type="button" data-action="run-stop" data-id="${a.id}">${ICONS.stop} Stop</button>` : `<button class="btn sm ghost" type="button" data-action="tracker-close" aria-label="Dismiss">${ICONS.x}</button>`}
    </div>`;
}
actions["tracker-close"] = () => { const el = $("#run-progress"); if (el) el.hidden = true; };

function trackAssessment(aid, mode) {
  clearInterval(trackTimer);
  clearTimeout(trackHideTimer);
  renderTracker({ id: aid, mode, status: "running", progress: 0, requests: 0, findings: 0 });
  const tick = async () => {
    try {
      const a = await api.get(`/api/assessments/${aid}`);
      renderTracker(a);
      const row = $(`#run-row-${aid}`);
      if (row) row.querySelector(".progress .bar").style.width = Math.round(a.progress) + "%";
      if (a.status !== "running") {
        clearInterval(trackTimer);
        if (window.refreshBadge) window.refreshBadge();
        toast(`Assessment #${aid} ${a.status}`, `${a.findings} finding(s), ${a.requests} request(s)`, a.status === "completed" ? "ok" : "warn",
          a.status === "completed" && a.findings > 0 ? { label: "View findings", fn: () => { vulnState.assessment = aid; vulnState.page = 1; vulnState.severity = ""; vulnState.q = ""; navigate("vulnerabilities"); } } : undefined);
        if (currentPage === "history" || currentPage === "directscan") navigate(currentPage);
        trackHideTimer = setTimeout(() => { const el = $("#run-progress"); if (el && el.dataset.assessment === String(aid)) el.hidden = true; }, 8000);
      }
    } catch (e) { clearInterval(trackTimer); }
  };
  trackTimer = setInterval(tick, 500);
  tick();
}
window.trackAssessment = trackAssessment;

/** After a reload, resume tracking a run that is still going. */
async function resumeTracker() {
  try {
    const stats = await api.get("/api/stats");
    const running = (stats.recent_runs || []).find((r) => r.status === "running");
    if (running) trackAssessment(running.id, running.mode);
  } catch (e) { /* ignore */ }
}
window.resumeTracker = resumeTracker;

async function cancelAssessment(aid) {
  try {
    await api.post(`/api/assessments/${aid}/cancel`);
    toast("Cancelling", "The assessment stops after in-flight requests finish", "warn");
  } catch (e) { toast("Cancel failed", e.message, "err"); }
}

async function showAssessmentDetail(aid) {
  try {
    const [a, findings] = await Promise.all([
      api.get(`/api/assessments/${aid}`),
      api.get(`/api/assessments/${aid}/findings`),
    ]);
    const counts = {};
    (findings || []).forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
    let cfg = {};
    try { cfg = JSON.parse(a.config || "{}"); } catch (e) { /* keep empty */ }
    const an = cfg.analyzer;
    const skipped = (findings || []).filter((f) => f.check_id === "SCOPE-002").length;
    modal.open(`Assessment #${aid}`, `${a.mode} mode · ${a.status}`, `
      <div class="finding-detail">
        <div class="kv">
          <span class="k">Started</span><span class="v">${fmtDate(a.started_at)}</span>
          <span class="k">Finished</span><span class="v">${a.finished_at ? fmtDate(a.finished_at) : "—"}</span>
          ${a.error ? `<span class="k">Notice</span><span class="v" role="alert">${esc(a.error)}</span>` : ""}
          <span class="k">Targets</span><span class="v">${a.targets}</span>
          <span class="k">Requests</span><span class="v">${a.requests}</span>
          <span class="k">Findings</span><span class="v">${a.findings} ${SEV_ORDER.filter((s) => counts[s]).map((s) => `· ${counts[s]} ${s}`).join(" ")}</span>
          ${an ? `<span class="k">Rust analyzer</span><span class="v">${an.active ? `active · ${an.calls} call(s) · ${an.corroborated} finding(s) corroborated · ${an.added} added` : "not active (Go checks only)"}</span>` : ""}
          ${skipped ? `<span class="k">Not executed</span><span class="v">${skipped} mutating operation(s) (POST/PUT/PATCH/DELETE) were not sent</span>` : ""}
          <span class="k">Settings</span><span class="v">${esc(a.config)}</span>
        </div>
        <div class="btn-row">
          <a class="btn sm" href="/api/assessments/${aid}/report/html" download>${ICONS.download} HTML</a>
          <a class="btn sm" href="/api/assessments/${aid}/report/pdf" download>${ICONS.download} PDF</a>
          <a class="btn sm" href="/api/assessments/${aid}/report/json" download>${ICONS.download} JSON</a>
          <a class="btn sm" href="/api/findings/export.csv?assessment_id=${aid}" download="api-fortress-findings-${aid}.csv">${ICONS.download} CSV</a>
        </div>
        ${(findings || []).length ? `
        <div class="tbl-wrap"><table class="tbl">
          <caption class="sr-only">Findings of this assessment</caption>
          <thead><tr><th scope="col">Severity</th><th scope="col">Check</th><th scope="col">Title</th><th scope="col">Endpoint</th></tr></thead>
          <tbody>
            ${findings.slice(0, 60).map((f) => `
              <tr class="clickable" tabindex="0" role="button" data-action="finding-from-modal" data-id="${f.id}">
                <td>${sevPill(f.severity)}</td>
                <td class="mono dim">${esc(f.check_id)}</td>
                <td>${esc(f.title)}</td>
                <td class="mono dim">${esc(f.endpoint_label)}</td>
              </tr>`).join("")}
          </tbody>
        </table></div>
        ${findings.length > 60 ? `<div class="help">Showing 60 of ${findings.length} — see the Vulnerabilities view for filtering.</div>` : ""}` : emptyInline("No findings in this run.")}
      </div>`, undefined, { wide: true });
  } catch (e) { toast("Could not load assessment", e.message, "err"); }
}
actions["finding-from-modal"] = (el) => { modal.close(); showFindingDetail(+el.dataset.id); };

/* ---------- settings ---------- */
async function renderSettings(view) {
  const [settings, vault] = await Promise.all([
    api.get("/api/settings"),
    api.get("/api/vault/status"),
  ]);
  const projects = state.projects;

  view.innerHTML = `
    <div class="grid two" style="margin-bottom:16px">
      <div class="card">
        <h3>Assessment Defaults</h3>
        <div class="card-sub">Applied to every new assessment</div>
        <div class="form-row">
          <label class="fld"><span class="lbl">Default mode</span>
            <select id="st-mode">
              <option value="passive" ${settings.default_mode === "passive" ? "selected" : ""}>Passive (no requests)</option>
              <option value="active" ${settings.default_mode === "active" ? "selected" : ""}>Active (authorized requests)</option>
            </select></label>
          <label class="fld"><span class="lbl">Request timeout (s)</span>
            <input id="st-timeout" type="number" min="3" max="120" value="${settings.request_timeout_sec}"></label>
        </div>
        <div class="form-row">
          <label class="fld"><span class="lbl">Max concurrency</span>
            <input id="st-conc" type="number" min="1" max="16" value="${settings.max_concurrency}"></label>
          <label class="fld"><span class="lbl">Max requests per run</span>
            <input id="st-maxreq" type="number" min="1" max="5000" value="${settings.max_requests_per_run}"></label>
        </div>
        <div class="form-row">
          <label class="fld"><span class="lbl">Request delay (ms)</span>
            <input id="st-delay" type="number" min="0" max="5000" value="${settings.request_delay_ms}"></label>
          <label class="fld"><span class="lbl">Rate-limit probe count</span>
            <input id="st-probe" type="number" min="0" max="30" value="${settings.rate_probe_count}"></label>
        </div>
        <label class="fld"><span class="lbl">Data retention (days)</span>
          <input id="st-retention" type="number" min="1" max="3650" value="${settings.data_retention_days}">
          <div class="help">Findings and assessments older than this are removed when you apply retention.</div></label>
        <div style="display:flex;gap:20px;flex-wrap:wrap;margin-bottom:14px">
          <label style="display:flex;gap:10px;align-items:center;font-size:13px">
            <span class="switch"><input type="checkbox" id="st-private" ${settings.allow_private_networks ? "checked" : ""}><span class="slider"></span></span>
            <span>Allow private networks <span class="dim">(loopback/LAN — only for systems you own)</span></span>
          </label>
          <label style="display:flex;gap:10px;align-items:center;font-size:13px">
            <span class="switch"><input type="checkbox" id="st-tls" ${settings.verify_tls ? "checked" : ""}><span class="slider"></span></span>
            <span>Verify TLS certificates</span>
          </label>
        </div>
        <button class="btn primary" id="st-save">Save Settings</button>
      </div>
      <div>
        <div class="card" style="margin-bottom:16px">
          <h3>Credential Vault</h3>
          <div class="card-sub">Credentials are encrypted locally (scrypt + AES-256-GCM) and never leave this machine</div>
          <div class="kv" style="display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:12.5px;margin-bottom:14px">
            <b>Status:</b><span>${vault.unlocked ? '<span class="pill ok">unlocked</span>' : '<span class="pill high">locked</span>'}</span>
            <b>Stored secrets:</b><span>${vault.secret_count}</span>
          </div>
          ${vault.unlocked ? `
            <button class="btn" id="vault-lock">Lock Vault Now</button>
          ` : `
            <label class="fld"><span class="lbl">Vault passphrase (min 8 chars)</span>
              <input id="vault-pass" type="password" placeholder="choose a strong passphrase"></label>
            <button class="btn primary" id="vault-unlock">Unlock / Create Vault</button>
            <div class="help">The passphrase derives the encryption key and is never stored.</div>
          `}
        </div>
        <div class="card">
          <h3>Projects</h3>
          <div class="card-sub">${projects.length} project(s)</div>
          <button class="btn" id="proj-new">${ICONS.plus} New Project</button>
          <div style="margin-top:12px">
            ${projects.map((p) => `
              <div style="display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-top:1px solid var(--line-soft)">
                <div>
                  <b>${esc(p.name)}</b> <span class="pill muted">${esc(p.environment)}</span>
                  <div class="dim" style="font-size:11px">${p.endpoints} endpoints · ${p.findings} findings</div>
                </div>
                <button class="btn sm danger" data-del-proj="${p.id}">Delete</button>
              </div>`).join("")}
          </div>
        </div>
      </div>
    </div>
    <section class="card" id="cred-card" style="margin-bottom:16px" aria-labelledby="cred-title">
      <h3 id="cred-title">Credentials</h3>
      <div class="card-sub">Per project · used for authenticated active assessments · stored encrypted in the vault, only masked hints are ever shown</div>
      <div id="cred-body"></div>
    </section>
    <div class="card" style="border-color:rgba(251,77,109,.35)">
      <h3 style="color:var(--crit)">Danger Zone</h3>
      <div class="card-sub">Destructive, irreversible operations</div>
      <div style="display:flex;gap:10px;flex-wrap:wrap">
        <button class="btn" id="apply-retention">Apply Data Retention Now</button>
        <button class="btn danger" id="purge-all">Delete ALL History & Data</button>
      </div>
    </div>
    <div class="card" style="margin-top:16px">
      <h3>Privacy Commitments</h3>
      <div class="card-sub">Properties of this application by design</div>
      <ul style="margin:0;padding-left:18px;color:var(--muted);font-size:13px;line-height:2">
        <li>No telemetry, analytics or error reporting — ever</li>
        <li>No external AI services, cloud uploads or third-party requests</li>
        <li>Secrets encrypted at rest; tokens masked in every screen, log and report</li>
        <li>Network access only when you explicitly run an authorized assessment</li>
        <li>All data in a local SQLite database you can delete at any time</li>
      </ul>
    </div>
  `;

  bindCredentials(view, vault);
  $("#st-save").addEventListener("click", async () => {
    try {
      await api.put("/api/settings", {
        default_mode: $("#st-mode").value,
        request_timeout_sec: +$("#st-timeout").value,
        max_concurrency: +$("#st-conc").value,
        max_requests_per_run: +$("#st-maxreq").value,
        request_delay_ms: +$("#st-delay").value,
        rate_probe_count: +$("#st-probe").value,
        data_retention_days: +$("#st-retention").value,
        allow_private_networks: $("#st-private").checked,
        verify_tls: $("#st-tls").checked,
      });
      toast("Settings saved", "", "ok");
    } catch (e) { toast("Save failed", e.message, "err"); }
  });
  $("#vault-unlock") && $("#vault-unlock").addEventListener("click", async () => {
    try {
      await api.post("/api/vault/passphrase", { passphrase: $("#vault-pass").value });
      toast("Vault unlocked", "Credentials can now be stored encrypted", "ok");
      renderSettings(view);
    } catch (e) { toast("Unlock failed", e.message, "err"); }
  });
  $("#vault-lock") && $("#vault-lock").addEventListener("click", async () => {
    await api.post("/api/vault/lock");
    toast("Vault locked", "", "ok");
    renderSettings(view);
  });
  $("#proj-new").addEventListener("click", () => openProjectModal());
  $$("[data-del-proj]").forEach((b) => b.addEventListener("click", async () => {
    const p = projects.find((x) => x.id === +b.dataset.delProj);
    if (!(await confirmDialog("Delete project", `This permanently deletes "${p.name}" with all endpoints, findings and history.`, "Delete Forever", true))) return;
    try {
      await api.del(`/api/projects/${p.id}`);
      toast("Project deleted", "", "ok");
      await loadProjects();
      state.currentProject = null;
      renderSettings(view);
    } catch (e) { toast("Delete failed", e.message, "err"); }
  }));
  $("#apply-retention").addEventListener("click", async () => {
    try {
      const r = await api.post("/api/settings/retention");
      toast("Retention applied", `${r.removed_rows} row(s) removed`, "ok");
    } catch (e) { toast("Retention failed", e.message, "err"); }
  });
  $("#purge-all").addEventListener("click", async () => {
    if (!(await confirmDialog("Delete ALL data", "Every project, endpoint, finding, assessment and stored credential will be permanently destroyed. This cannot be undone.", "Delete Everything", true))) return;
    try {
      await api.post("/api/settings/purge", { confirm: true });
      toast("All data deleted", "", "ok");
      await loadProjects();
      state.currentProject = null;
      renderSettings(view);
    } catch (e) { toast("Purge failed", e.message, "err"); }
  });
}

/* ---------- project credentials (vault-backed) ---------- */
const CRED_KINDS = {
  bearer: { label: "Bearer token", fields: [["bearer", "Token", "bearer", "password"]] },
  api_key: { label: "API key (header)", fields: [["api_key_header", "Header name", "api_key_header", "text"], ["api_key_val", "Key value", "api_key_val", "password"]] },
  basic: { label: "Basic auth", fields: [["basic_user", "Username", "basic_user", "text"], ["basic_pass", "Password", "basic_pass", "password"]] },
};
const CRED_SLOT_LABEL = { bearer: "Bearer token", api_key_header: "API key header name", api_key_val: "API key value", basic_user: "Basic username", basic_pass: "Basic password" };

async function bindCredentials(view, vault) {
  const body = $("#cred-body");
  if (!body) return;
  if (!state.projects.length) { body.innerHTML = emptyInline("Create a project first — credentials belong to a project."); return; }
  const pid0 = state.currentProject || state.projects[0].id;
  body.innerHTML = `
    <label class="fld"><span class="lbl">Project</span>
      <select id="cred-project">${state.projects.map((p) => `<option value="${p.id}" ${p.id === pid0 ? "selected" : ""}>${esc(p.name)}</option>`).join("")}</select></label>
    <div id="cred-main"></div>`;
  async function draw() {
    const pid = +$("#cred-project").value;
    const main = $("#cred-main");
    let refs = [];
    try { refs = (await api.get(`/api/projects/${pid}/secrets`)) || []; } catch (e) { main.innerHTML = errorBanner("Could not load credentials", e.message, false); return; }
    const current = await api.get("/api/vault/status");
    main.innerHTML = `
      ${current.unlocked ? "" : `<div class="banner info" role="note"><div class="b-ico">${ICONS.lock}</div><div>The vault is locked. Unlock it in the <b>Credential Vault</b> card above (or enter a passphrase there) before adding credentials.</div></div>`}
      <div class="form-row">
        <label class="fld"><span class="lbl">Type</span>
          <select id="cred-kind">${Object.entries(CRED_KINDS).map(([k, v]) => `<option value="${k}">${v.label}</option>`).join("")}</select></label>
        <div></div>
      </div>
      <div class="form-row" id="cred-fields"></div>
      <div class="help" style="margin-bottom:10px">One credential per type per project: saving again replaces it. Values are write-only; they are never displayed, logged or included in reports.</div>
      <button class="btn primary" type="button" id="cred-save" ${current.unlocked ? "" : "disabled"}>${ICONS.key} Save credential</button>
      <h4 style="margin:18px 0 8px">Stored credentials <span class="dim" style="font-weight:400">(${refs.length})</span></h4>
      <div id="cred-list">
        ${refs.length === 0 ? emptyInline("No credentials stored for this project. Authenticated checks will run without credentials.") : `
        <div class="tbl-wrap"><table class="tbl" style="min-width:420px">
          <caption class="sr-only">Stored credentials</caption>
          <thead><tr><th scope="col">Slot</th><th scope="col">Hint</th><th scope="col">Saved</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>${refs.map((r) => `<tr>
            <td>${esc(CRED_SLOT_LABEL[r.kind] || r.kind)}</td>
            <td class="mono dim" data-hint>${esc(r.hint)}</td>
            <td class="dim">${fmtDate(r.updated_at || r.created_at)}</td>
            <td><button class="btn sm danger" type="button" data-cred-del="${r.id}" aria-label="Delete ${esc(CRED_SLOT_LABEL[r.kind] || r.kind)}">${ICONS.trash}</button></td>
          </tr>`).join("")}</tbody></table></div>`}
      </div>`;
    const drawFields = () => {
      const k = CRED_KINDS[$("#cred-kind").value];
      $("#cred-fields").innerHTML = k.fields.map(([id, label, , type]) => `
        <label class="fld"><span class="lbl">${esc(label)}</span>
          <input id="cred-${id}" type="${type}" autocomplete="off" spellcheck="false" ${id === "api_key_header" ? 'value="X-API-Key"' : ""}></label>`).join("");
    };
    drawFields();
    $("#cred-kind").addEventListener("change", drawFields);
    $("#cred-save").addEventListener("click", async () => {
      const k = CRED_KINDS[$("#cred-kind").value];
      try {
        for (const [id, label, kind] of k.fields) {
          const input = $("#cred-" + id);
          const value = input.value;
          if (!value) throw new Error(`${label} is required`);
          await api.post(`/api/projects/${pid}/secrets`, { name: CRED_SLOT_LABEL[kind], kind, value });
          input.value = "";                       // never keep secrets in the DOM
        }
        toast("Credential saved", `${k.label} stored encrypted`, "ok");
        draw();
      } catch (e) { toast("Could not save credential", e.message, "err"); }
    });
    $$("[data-cred-del]").forEach((b) => b.addEventListener("click", async () => {
      if (!(await confirmDialog("Delete credential", "This credential is removed from the vault and will no longer be used.", "Delete", true))) return;
      try { await api.del(`/api/projects/${pid}/secrets/${b.dataset.credDel}`); toast("Credential deleted", "", "ok"); draw(); }
      catch (e) { toast("Delete failed", e.message, "err"); }
    }));
  }
  $("#cred-project").addEventListener("change", draw);
  draw();
}

function openProjectModal() {
  const back = modal.open("New Project", "Group authorized targets, endpoints and assessments", `
    <label class="fld"><span class="lbl">Name</span>
      <input id="np-name" type="text" placeholder="Retail API staging"></label>
    <label class="fld"><span class="lbl">Description (optional)</span>
      <input id="np-desc" type="text" placeholder="Internal staging cluster"></label>
    <label class="fld"><span class="lbl">Environment</span>
      <select id="np-env">
        <option value="development">Development</option>
        <option value="staging" selected>Staging</option>
        <option value="production">Production</option>
      </select></label>`,
    `<button class="btn" data-close>Cancel</button><button class="btn primary" id="np-save">Create Project</button>`);
  $("#np-save", back).addEventListener("click", async () => {
    try {
      const p = await api.post("/api/projects", {
        name: $("#np-name").value.trim(),
        description: $("#np-desc").value.trim(),
        environment: $("#np-env").value,
      });
      modal.close();
      toast("Project created", p.name, "ok");
      await loadProjects();
      state.currentProject = p.id;
      navigate("iplists");
    } catch (e) { toast("Create failed", e.message, "err"); }
  });
}

/* ---------- finding detail ---------- */
async function showFindingDetail(fid) {
  try {
    const f = await api.get(`/api/findings/${fid}`);
    modal.open(`Finding #${f.id}`, "", `
      <div class="finding-detail">
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px">
          ${sevPill(f.severity)}
          <span class="pill muted">${f.confidence} observation</span>
          <span class="pill accent">${esc(f.check_id)}</span>
          <span class="pill muted">${esc(f.category)}</span>
          ${(f.evidence || "").includes("[Rust analyzer]") ? '<span class="pill accent" title="Rust analyzer evidence is part of this finding">Rust analyzer</span>' : ""}
        </div>
        <h3 style="margin:0 0 6px">${esc(f.title)}</h3>
        <div class="dim" style="font-size:12px;margin-bottom:14px">${fmtDate(f.created_at)} · assessment #${f.assessment_id}</div>
        <div class="kv">
          <span class="k">Affected endpoint</span><span class="v">${esc(f.endpoint_label)}</span>
          <span class="k">Evidence</span><span class="v pre">${esc(f.evidence)}</span>
          <span class="k">Explanation</span><span class="v">${esc(f.explanation)}</span>
          <span class="k">Reproduction</span><span class="v">${esc(f.reproduction)}</span>
          <span class="k">Recommended remediation</span><span class="v">${esc(f.remediation)}</span>
        </div>
      </div>`);
  } catch (e) { toast("Could not load finding", e.message, "err"); }
}

window.showFindingDetail = showFindingDetail;
window.showAssessmentDetail = showAssessmentDetail;
window.cancelAssessment = cancelAssessment;
window.openProjectModal = openProjectModal;

// expose to the router (loaded across multiple script files)
window.renderSpecs = renderSpecs;
window.renderOpenAPITesting = renderOpenAPITesting;
window.renderIPLists = renderIPLists;
window.renderRules = renderRules;
window.renderHistory = renderHistory;
window.renderSettings = renderSettings;
