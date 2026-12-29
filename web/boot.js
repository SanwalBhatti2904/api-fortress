/* boot: build nav, wire global controls, start */
(function boot() {
  // nav model
  const NAV = [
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
    const page = (location.hash || "#/dashboard").replace(/^#\//, "");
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
  api.get("/api/meta").then((m) => {
    const f = $("#foot-status");
    if (f) f.innerHTML = `v${esc(m.version)} · local-first · no telemetry<br><span class="foot-an ${m.rust_analyzer ? "on" : ""}" title="${m.rust_analyzer ? "Rust response analyzer is active" : "Rust analyzer binary not found: the built-in Go checks cover everything"}">Rust analyzer: ${m.rust_analyzer ? "active" : "Go fallback"}</span>`;
  }).catch(() => {});
})();
