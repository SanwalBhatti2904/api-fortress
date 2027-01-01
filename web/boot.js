/* boot: build nav, wire global controls, start */
(async function boot() {
  // server meta decides the layout (local test mode / direct-scan-only dashboard)
  let meta = {};
  try { meta = await api.get("/api/meta"); } catch (e) { /* default full UI */ }
  window.AF_META = meta;
  const directOnly = !!meta.direct_scan_only_ui;
  const LOCAL_PAGES = new Set(["directscan", "dashboard", "vulnerabilities", "history", "settings"]);
  window.isPageAllowed = (p) => !directOnly || LOCAL_PAGES.has(p);
  window.defaultPage = directOnly ? "directscan" : "dashboard";
  document.body.classList.toggle("local-test", !!meta.local_test_mode);
  document.body.classList.toggle("direct-only", directOnly);
  const bar = $("#localtest-bar");
  if (bar && meta.local_test_mode) {
    bar.hidden = false;
    bar.innerHTML = `<span class="lt-pill">LOCAL TEST MODE</span> Loopback addresses only · no authorization or confirmation prompts · GET / HEAD / OPTIONS only · turn off with <code>"local_test_mode": false</code> in sys.config.json and restart`;
  }

  // nav model
  const NAV_FULL = [
    { section: "Overview" },
    { page: "dashboard", label: "Dashboard", icon: "gauge" },
    { page: "threat", label: "Threat Prevention", icon: "shieldCheck" },
    { page: "discovery", label: "API Discovery", icon: "target" },
    { page: "owasp", label: "OWASP API Security", icon: "shield" },
    { section: "Operations" },
    { page: "attacks", label: "Attacks", icon: "zap" },
    { page: "incidents", label: "Incidents", icon: "bell" },
    { page: "vulnerabilities", label: "Vulnerabilities", icon: "alert", badge: true },
    { page: "specs", label: "API Specifications", icon: "doc" },
    { page: "openapi", label: "OpenAPI Testing", icon: "flask" },
    { page: "iplists", label: "IP Lists", icon: "globe" },
    { page: "rules", label: "Rules", icon: "layers" },
    { section: "History & Config" },
    { page: "history", label: "Assessment History", icon: "activity" },
    { page: "settings", label: "Settings", icon: "gear" },
  ];
  const NAV_DIRECT = [
    { section: "Local Test" },
    { page: "directscan", label: "Direct Scan", icon: "zap" },
    { section: "Results" },
    { page: "dashboard", label: "Dashboard", icon: "gauge" },
    { page: "vulnerabilities", label: "Vulnerabilities", icon: "alert", badge: true },
    { page: "history", label: "Assessment History", icon: "activity" },
    { section: "Config" },
    { page: "settings", label: "Settings", icon: "gear" },
  ];
  const NAV = directOnly ? NAV_DIRECT : NAV_FULL.slice();
  if (meta.local_test_mode && !directOnly) NAV.splice(1, 0, { page: "directscan", label: "Direct Scan", icon: "zap" });
  const nav = $("#nav");
  nav.innerHTML = NAV.map((n) => {
    if (n.section) return `<div class="section">${n.section}</div>`;
    return `<a href="#/${n.page}" data-page="${n.page}">
      <span class="ic" aria-hidden="true">${ICONS[n.icon]}</span>${n.label}
      ${n.badge ? '<span class="badge" id="nav-badge" style="display:none" title="Critical + high findings">0</span>' : ""}
    </a>`;
  }).join("");

  // privacy pill in sidebar footer
  const pill = document.createElement("span");
  pill.className = "privacy-pill";
  pill.innerHTML = `${ICONS.lock} 100% local`;
  const foot = $(".sidebar-foot");
  foot.insertBefore(pill, foot.firstChild);

  // controls
  $("#theme-toggle").addEventListener("click", toggleTheme);
  $("#menu-btn").innerHTML = ICONS.menu;
  $("#menu-btn").addEventListener("click", () => {
    const sb = $("#sidebar");
    const open = !sb.classList.contains("open");
    sb.classList.toggle("open", open);
    $("#menu-btn").setAttribute("aria-expanded", String(open));
    let scrim = $("#scrim");
    if (open) {
      scrim = document.createElement("div");
      scrim.id = "scrim";
      scrim.className = "scrim";
      scrim.addEventListener("click", closeSidebar);
      document.body.appendChild(scrim);
      const first = sb.querySelector(".nav a");
      if (first) first.focus();
    } else if (scrim) scrim.remove();
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && $("#sidebar").classList.contains("open") && !modal.top()) closeSidebar(); });
  $("#project-select").addEventListener("change", (e) => {
    state.currentProject = e.target.value ? +e.target.value : null;
    navigate(currentPage);
  });

  initChartDefaults();
  initTheme();
  loadProjects().then(() => {
    // initial route from hash
    const page = (location.hash || "#/" + window.defaultPage).replace(/^#\//, "");
    navigate(page);
    if (window.resumeTracker) window.resumeTracker();
  });

  // nav badge: critical + high findings, with an explanatory tooltip
  async function refreshBadge() {
    try {
      const stats = await api.get("/api/stats");
      const info = AFLogic.badgeInfo(stats.findings_by_severity);
      const b = $("#nav-badge");
      if (!b) return;
      if (info.count > 0) {
        b.textContent = info.count;
        b.style.display = "";
        b.title = info.title;
        b.setAttribute("aria-label", info.title);
      } else {
        b.style.display = "none";
      }
    } catch (e) { /* ignore */ }
  }
  window.refreshBadge = refreshBadge;
  refreshBadge();
  setInterval(refreshBadge, 15000);

  // sidebar footer: version + analyzer status
  Promise.resolve(meta).then((m) => {
    const f = $("#foot-status");
    if (f) f.innerHTML = `v${esc(m.version)} · local-first · no telemetry${m.local_test_mode ? '<br><span class="foot-lt">Local test mode</span>' : ""}<br><span class="foot-an ${m.rust_analyzer ? "on" : ""}" title="${m.rust_analyzer ? "Rust response analyzer is active" : "Rust analyzer binary not found: the built-in Go checks cover everything"}">Rust analyzer: ${m.rust_analyzer ? "active" : "Go fallback"}</span>`;
  }).catch(() => {});
})();
