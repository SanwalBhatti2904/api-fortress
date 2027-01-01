/* Command palette (Ctrl/Cmd+K) and keyboard shortcuts. */
"use strict";
(function () {
  const VIEW_KEYS = { n: "directscan", d: "dashboard", t: "threat", e: "discovery", o: "owasp", a: "attacks", i: "incidents", v: "vulnerabilities", s: "specs", p: "openapi", l: "iplists", r: "rules", h: "history", c: "settings" };
  const isTyping = (el) => el && (el.matches && el.matches("input, textarea, select, [contenteditable]"));

  function currentPid() { return state.currentProject || (state.projects[0] && state.projects[0].id) || null; }

  function baseCommands() {
    const allowed = (p) => !window.isPageAllowed || window.isPageAllowed(p);
    const direct = !!(window.AF_META && window.AF_META.direct_scan_only_ui);
    const showDirect = !!(window.AF_META && window.AF_META.local_test_mode);
    const cmds = Object.keys(VIEW_KEYS).filter((k) => allowed(VIEW_KEYS[k]) && (VIEW_KEYS[k] !== "directscan" || showDirect)).map((k) => ({
      id: "go-" + VIEW_KEYS[k], label: "Go to " + routes[VIEW_KEYS[k]].title, hint: "g " + k, icon: "gauge",
      run: () => navigate(VIEW_KEYS[k]),
    }));
    const extra = [
      { id: "theme", label: "Toggle light / dark theme", hint: "", icon: "sun", run: () => toggleTheme() },
      { id: "passive", label: "Run passive assessment (no requests)", hint: "", icon: "play", run: () => { const p = currentPid(); p ? startAssessment(p, "passive") : toast("No project", "Create a project first", "warn"); } },
      { id: "active", label: "Run active assessment…", hint: "", icon: "zap", run: () => { const p = currentPid(); p ? confirmActiveAssessment(p) : toast("No project", "Create a project first", "warn"); } },
      { id: "csv", label: "Export findings as CSV", hint: "", icon: "download", run: () => { const a = document.createElement("a"); a.href = "/api/findings/export.csv" + projectQuery(); a.download = "api-fortress-findings.csv"; document.body.appendChild(a); a.click(); a.remove(); } },
      { id: "newproj", label: "Create new project", hint: "", icon: "plus", run: () => openProjectModal() },
      { id: "import", label: "Import OpenAPI spec", hint: "", icon: "upload", run: () => { const p = currentPid(); if (!p) return toast("No project", "Create a project first", "warn"); navigate("discovery").then(() => openImportModal(p)); } },
      { id: "help", label: "Keyboard shortcuts", hint: "?", icon: "info", run: () => showShortcuts() },
    ];
    // project-based commands are hidden in the direct-scan-only dashboard
    const projectCmds = new Set(["passive", "active", "newproj", "import"]);
    cmds.push(...extra.filter((c) => !(direct && projectCmds.has(c.id))));
    return cmds;
  }

  function showShortcuts() {
    modal.open("Keyboard shortcuts", "Press g, then a letter, to jump to a view", `
      <div class="kbd-grid">
        <div><kbd>Ctrl</kbd>+<kbd>K</kbd></div><div>Command palette (views, actions, endpoint search)</div>
        <div><kbd>?</kbd></div><div>This help</div>
        <div><kbd>Esc</kbd></div><div>Close dialog / palette</div>
        ${Object.keys(VIEW_KEYS).filter((k) => (!window.isPageAllowed || window.isPageAllowed(VIEW_KEYS[k])) && (VIEW_KEYS[k] !== "directscan" || (window.AF_META && window.AF_META.local_test_mode))).map((k) => `<div><kbd>g</kbd> <kbd>${k}</kbd></div><div>${esc(routes[VIEW_KEYS[k]].title)}</div>`).join("")}
      </div>`);
  }

  let endpointTimer = null;
  function openPalette() {
    if (modal.stack.some((m) => m.classList.contains("cmdk-back"))) return;
    const back = document.createElement("div");
    back.className = "modal-back cmdk-back";
    back.innerHTML = `
      <div class="cmdk" role="dialog" aria-modal="true" aria-label="Command palette">
        <div class="cmdk-input">${ICONS.search}
          <input id="cmdk-q" type="text" role="combobox" aria-expanded="true" aria-controls="cmdk-list" aria-autocomplete="list" placeholder="Type a command or search endpoints…" autocomplete="off" spellcheck="false">
        </div>
        <ul id="cmdk-list" role="listbox" aria-label="Results"></ul>
        <div class="cmdk-foot"><span><kbd>↑</kbd><kbd>↓</kbd> navigate</span><span><kbd>Enter</kbd> run</span><span><kbd>Esc</kbd> close</span></div>
      </div>`;
    back._returnFocus = document.activeElement;
    back._onClose = [() => clearTimeout(endpointTimer)];
    document.body.appendChild(back);
    modal.stack.push(back);
    back.addEventListener("mousedown", (e) => { if (e.target === back) modal.close(); });
    const input = $("#cmdk-q", back), list = $("#cmdk-list", back);
    const all = baseCommands();
    let items = [], sel = 0, epResults = [];

    function draw() {
      const q = input.value.trim();
      const scored = all.map((c) => ({ c, s: AFLogic.scoreCommand(c.label, q) })).filter((x) => x.s > 0).sort((a, b) => b.s - a.s).map((x) => x.c);
      items = scored.slice(0, 8).concat(epResults);
      sel = Math.min(sel, Math.max(0, items.length - 1));
      list.innerHTML = items.length ? items.map((c, i) => `
        <li id="cmdk-opt-${i}" role="option" aria-selected="${i === sel}" class="${i === sel ? "active" : ""}" data-i="${i}">
          <span class="ci" aria-hidden="true">${ICONS[c.icon] || ICONS.target}</span><span class="cl">${esc(c.label)}</span>${c.hint ? `<kbd>${esc(c.hint)}</kbd>` : ""}
        </li>`).join("") : `<li class="none" role="presentation">No matches</li>`;
      input.setAttribute("aria-activedescendant", items.length ? "cmdk-opt-" + sel : "");
      const act = list.querySelector(".active");
      if (act && act.scrollIntoView) act.scrollIntoView({ block: "nearest" });
    }
    function run(i) {
      const c = items[i];
      if (!c) return;
      modal.close();
      c.run();
    }
    input.addEventListener("input", () => {
      sel = 0;
      clearTimeout(endpointTimer);
      const q = input.value.trim(), pid = currentPid();
      if (q.length >= 2 && pid) {
        endpointTimer = setTimeout(async () => {
          try {
            const d = await api.get(`/api/projects/${pid}/endpoints?limit=6&q=${encodeURIComponent(q)}`);
            epResults = d.endpoints.map((e) => ({ label: `Endpoint: ${e.method} ${e.path}  —  ${e.host}`, hint: "", icon: "target",
              run: () => { epState.pid = pid; epState.q = e.path; epState.page = 1; epState.method = ""; epState.auth = ""; navigate("discovery"); } }));
            draw();
          } catch (err) { /* ignore */ }
        }, 180);
      } else epResults = [];
      draw();
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { e.preventDefault(); sel = (sel + 1) % Math.max(1, items.length); draw(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); sel = (sel - 1 + items.length) % Math.max(1, items.length); draw(); }
      else if (e.key === "Enter") { e.preventDefault(); run(sel); }
    });
    list.addEventListener("click", (e) => { const li = e.target.closest("li[data-i]"); if (li) run(+li.dataset.i); });
    list.addEventListener("mousemove", (e) => { const li = e.target.closest("li[data-i]"); if (li && +li.dataset.i !== sel) { sel = +li.dataset.i; draw(); } });
    draw();
    input.focus();
  }
  window.openCommandPalette = openPalette;

  let gPending = false, gTimer = null;
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); if (modal.top() && !modal.top().classList.contains("cmdk-back")) return; if (modal.top()) modal.close(); else openPalette(); return; }
    if (e.ctrlKey || e.metaKey || e.altKey || isTyping(e.target) || modal.top()) return;
    if (gPending) {
      gPending = false; clearTimeout(gTimer);
      const page = VIEW_KEYS[e.key.toLowerCase()];
      if (page && (!window.isPageAllowed || window.isPageAllowed(page)) && (page !== "directscan" || (window.AF_META && window.AF_META.local_test_mode))) { e.preventDefault(); navigate(page); }
      return;
    }
    if (e.key === "g") { gPending = true; gTimer = setTimeout(() => { gPending = false; }, 900); }
    else if (e.key === "?") { e.preventDefault(); showShortcuts(); }
  });
  document.addEventListener("DOMContentLoaded", () => {});
  const btn = document.getElementById("cmdk-btn");
  if (btn) { btn.querySelector(".cmdk-ic").innerHTML = ICONS.search; btn.addEventListener("click", openPalette); }
})();
