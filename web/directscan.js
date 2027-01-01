/* Direct Scan: the local-test-mode landing page (see sys.config.json).
 * Enter a loopback address and scan it immediately: no project, no target
 * authorization, no confirmation dialog. The server enforces everything that
 * matters (loopback only, GET/HEAD/OPTIONS only); this page only gives early
 * feedback and drives the flow. */
routes.directscan = { title: "Direct Scan", sub: "Scan a local address immediately", render: () => window.renderDirectScan };

const MOCK_EXAMPLE_PATHS = [
  "/api/v1/status", "/api/v1/products", "/api/v1/search?q=test", "/api/v1/public/announcements",
  "/api/v1/throttle-demo", "/api/v1/orders", "/api/v1/orders/1", "/api/v1/inventory", "/api/v1/admin/stats",
].join("\n");

/* remembered between scans so repeated testing does not mean re-typing everything */
const dsForm = { url: "http://127.0.0.1:9319", mode: "active", paths: "", spec: "" };

async function renderDirectScan(view) {
  const meta = window.AF_META || {};
  if (!meta.local_test_mode) {
    view.innerHTML = emptyState("lock", "Local test mode is off",
      'Direct scans are only available when "local_test_mode" is true in sys.config.json (project root). Edit the file, restart API Fortress, and this page becomes the landing page. Real assessments use the normal flow: project → authorized target → assessment.', null);
    return;
  }
  let status = {};
  try { status = await api.get("/api/direct-scan/status"); } catch (e) { view.innerHTML = errorBanner("Direct scan unavailable", e.message); return; }
  // the Local Test project is created by the first scan; make sure the cached project list knows it
  if (status.project_id && !state.projects.some((p) => p.id === status.project_id)) await loadProjects();
  const runs = status.project_id ? (await api.get(`/api/projects/${status.project_id}/assessments`)) || [] : [];

  view.innerHTML = `
    <section class="card ds-card" aria-labelledby="ds-title">
      <h3 id="ds-title">Direct scan</h3>
      <div class="card-sub">Type a local address and scan it. No project, target authorization or confirmation prompt is needed in local test mode. Only <b>loopback</b> addresses are accepted (localhost, 127.x.x.x, ::1) and only GET, HEAD and OPTIONS requests are ever sent.</div>

      <label class="fld"><span class="lbl">Target address</span>
        <input id="ds-url" type="text" value="${esc(dsForm.url)}" placeholder="http://127.0.0.1:8080" autocomplete="off" spellcheck="false" aria-describedby="ds-error"></label>

      <fieldset class="seg" aria-label="Scan mode">
        <legend class="lbl">Mode</legend>
        <input type="radio" name="ds-mode" id="ds-mode-active" value="active" ${dsForm.mode === "active" ? "checked" : ""}><label for="ds-mode-active">Active <span class="dim">· sends GET / HEAD / OPTIONS</span></label>
        <input type="radio" name="ds-mode" id="ds-mode-passive" value="passive" ${dsForm.mode === "passive" ? "checked" : ""}><label for="ds-mode-passive">Passive <span class="dim">· sends nothing</span></label>
      </fieldset>

      <label class="fld"><span class="lbl">Paths to scan <span class="dim">(one per line; empty = the address above, or / )</span></span>
        <textarea id="ds-paths" rows="5" class="mono" placeholder="/&#10;/api/v1/status&#10;/health">${esc(dsForm.paths)}</textarea></label>

      <details class="ds-spec" ${dsForm.spec ? "open" : ""}>
        <summary>OpenAPI spec (optional)</summary>
        <label class="fld"><span class="lbl">Paste OpenAPI 3.x / Swagger 2.0 JSON. Its own <code>servers</code> are ignored: operations are scanned on the address above.</span>
          <textarea id="ds-spec" rows="6" class="mono" spellcheck="false" placeholder='{"openapi":"3.0.0", ...}'>${esc(dsForm.spec)}</textarea></label>
      </details>

      <div id="ds-error" class="form-error" role="alert" hidden></div>
      <div class="btn-row" style="margin-bottom:0">
        <button class="btn primary" type="button" id="ds-scan">${ICONS.zap} Scan now</button>
        <button class="btn" type="button" id="ds-example">Fill mock API example</button>
      </div>
      <div class="help" style="margin-top:10px">Need to send a token? Add it under <b>Settings → Credentials</b> for the “${esc(status.project_name || "Local Test")}” project. Results appear in <b>Vulnerabilities</b> and <b>Assessment History</b>.</div>
    </section>

    <section class="card" style="margin-top:16px" aria-labelledby="ds-recent-title">
      <h3 id="ds-recent-title">Recent direct scans</h3>
      <div class="card-sub">${runs.length} scan(s) in the “${esc(status.project_name || "Local Test")}” project</div>
      ${runs.length === 0 ? emptyInline("No direct scans yet. Enter an address above and press Scan now.") : `
      <div class="tbl-wrap"><table class="tbl">
        <caption class="sr-only">Recent direct scans</caption>
        <thead><tr><th scope="col">Run</th><th scope="col">Mode</th><th scope="col">Status</th><th scope="col">Requests</th><th scope="col">Findings</th><th scope="col">Started</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>${runs.slice(0, 15).map((a) => `<tr>
          <td class="mono">#${a.id}</td>
          <td><span class="pill ${a.mode === "active" ? "accent" : "muted"}">${esc(a.mode)}</span></td>
          <td>${statusPill(a.status)}</td>
          <td>${a.requests}</td><td>${a.findings}</td>
          <td class="dim">${fmtDate(a.started_at)}</td>
          <td style="white-space:nowrap">
            <button class="btn sm" type="button" data-action="ds-findings" data-id="${a.id}">Findings</button>
            <button class="btn sm" type="button" data-action="run-detail" data-id="${a.id}">Details</button>
          </td></tr>`).join("")}</tbody>
      </table></div>`}
    </section>`;

  const remember = () => {
    dsForm.url = $("#ds-url").value; dsForm.paths = $("#ds-paths").value; dsForm.spec = $("#ds-spec").value;
    dsForm.mode = document.querySelector('input[name="ds-mode"]:checked').value;
  };
  ["#ds-url", "#ds-paths", "#ds-spec"].forEach((sel) => $(sel).addEventListener("input", remember));
  $$('input[name="ds-mode"]').forEach((r) => r.addEventListener("change", remember));
  const err = $("#ds-error");
  const showError = (msg) => { err.textContent = msg; err.hidden = !msg; };
  const scan = $("#ds-scan");

  async function run() {
    showError("");
    const mode = document.querySelector('input[name="ds-mode"]:checked').value;
    const target = AFLogic.parseDirectTarget($("#ds-url").value);
    if (!target.ok) { showError(target.error); $("#ds-url").focus(); return; }
    scan.disabled = true;
    try {
      const r = await api.post("/api/direct-scan", { url: $("#ds-url").value, mode, paths: AFLogic.parsePathList($("#ds-paths").value), spec: $("#ds-spec").value });
      await loadProjects();   // the first scan creates the "Local Test" project
      toast(`Direct scan #${r.assessment.id} started`, `${r.endpoints} endpoint(s) on ${r.host} · ${mode}`, "ok");
      trackAssessment(r.assessment.id, mode);
      navigate("directscan");
    } catch (e) {
      showError(e.message);
    } finally {
      scan.disabled = false;
    }
  }
  scan.addEventListener("click", run);
  $("#ds-url").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); run(); } });
  $("#ds-example").addEventListener("click", () => {
    $("#ds-url").value = "http://127.0.0.1:9319";
    $("#ds-paths").value = MOCK_EXAMPLE_PATHS;
    remember();
    showError("");
    toast("Mock API example filled in", "Start it with ./build/<os>-<arch>/mockapi, then press Scan now", "ok");
  });
}
window.renderDirectScan = renderDirectScan;

actions["ds-findings"] = (el) => {
  vulnState.assessment = +el.dataset.id; vulnState.page = 1; vulnState.severity = ""; vulnState.q = "";
  navigate("vulnerabilities");
};
