/* API Fortress — pure UI logic (no DOM access). Loaded by the dashboard and
 * unit-tested in Node: `node --test web/tests/`. */
"use strict";
(function (root) {
  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

  /** Pagination model for a 1-based page. */
  function pageInfo(total, page, perPage) {
    const per = Math.max(1, perPage | 0);
    const pages = Math.max(1, Math.ceil(Math.max(0, total) / per));
    const cur = Math.min(Math.max(1, page | 0 || 1), pages);
    return {
      page: cur, pages, offset: (cur - 1) * per,
      from: total === 0 ? 0 : (cur - 1) * per + 1,
      to: Math.min(total, cur * per),
      hasPrev: cur > 1, hasNext: cur < pages,
    };
  }

  /** Next sort state when a column header is clicked. */
  function nextSort(cur, col) {
    if (!cur || cur.col !== col) return { col, dir: "asc" };
    return { col, dir: cur.dir === "asc" ? "desc" : "asc" };
  }

  /** Query string for the paginated endpoints API. */
  function endpointQuery(o) {
    const p = new URLSearchParams();
    p.set("limit", String(o.perPage));
    p.set("offset", String(pageInfo(o.total == null ? 1e9 : o.total, o.page, o.perPage).offset));
    if (o.q) p.set("q", o.q);
    if (o.method) p.set("method", o.method);
    if (o.auth) p.set("auth", o.auth);
    if (o.sort) { p.set("sort", o.sort.col); p.set("dir", o.sort.dir); }
    return p.toString();
  }

  /** Bucket an HTTP status code the way the dashboard chart does. */
  function statusBucket(code) {
    if (code >= 200 && code < 300) return "2xx";
    if (code >= 300 && code < 400) return "3xx";
    if (code >= 400 && code < 500) return "4xx";
    if (code >= 500 && code < 600) return "5xx";
    return "none";
  }

  /** Critical+high count and tooltip text for the navigation badge. */
  function badgeInfo(bySeverity) {
    const c = (bySeverity && bySeverity.critical) || 0;
    const h = (bySeverity && bySeverity.high) || 0;
    return { count: c + h, title: `${c} critical + ${h} high severity finding(s)` };
  }

  /**
   * Per-check comparison of two runs (arrays of findings).
   * Counts findings per check_id (and severity) and reports the delta.
   */
  function compareRuns(prev, curr) {
    const key = (f) => f.check_id;
    const tally = (list) => {
      const m = {};
      (list || []).forEach((f) => {
        const k = key(f);
        m[k] = m[k] || { count: 0, title: f.title, severity: f.severity };
        m[k].count++;
        if (SEV_ORDER.indexOf(f.severity) < SEV_ORDER.indexOf(m[k].severity)) m[k].severity = f.severity;
      });
      return m;
    };
    const a = tally(prev), b = tally(curr);
    const ids = Array.from(new Set(Object.keys(a).concat(Object.keys(b)))).sort();
    const rows = ids.map((id) => {
      const before = a[id] ? a[id].count : 0, after = b[id] ? b[id].count : 0;
      const meta = b[id] || a[id];
      return { check_id: id, title: meta.title, severity: meta.severity, before, after, delta: after - before,
        state: before === 0 ? "new" : after === 0 ? "resolved" : after > before ? "worse" : after < before ? "better" : "same" };
    });
    rows.sort((x, y) => SEV_ORDER.indexOf(x.severity) - SEV_ORDER.indexOf(y.severity) || Math.abs(y.delta) - Math.abs(x.delta) || (x.check_id < y.check_id ? -1 : 1));
    const bySev = {};
    SEV_ORDER.forEach((s) => { bySev[s] = { before: 0, after: 0 }; });
    (prev || []).forEach((f) => { if (bySev[f.severity]) bySev[f.severity].before++; });
    (curr || []).forEach((f) => { if (bySev[f.severity]) bySev[f.severity].after++; });
    return { rows, bySev, newCount: rows.filter((r) => r.state === "new").length, resolvedCount: rows.filter((r) => r.state === "resolved").length };
  }

  /** Onboarding checklist state from the data the app already has. */
  function onboardingSteps(ctx) {
    const steps = [
      { id: "project", label: "Create a project", done: ctx.projects > 0, page: "settings", hint: "Group targets, endpoints and runs." },
      { id: "target", label: "Authorize a target", done: ctx.targets > 0, page: "iplists", hint: "Only authorized hosts are ever contacted." },
      { id: "spec", label: "Import a spec or add endpoints", done: ctx.endpoints > 0, page: "discovery", hint: "Paste an OpenAPI 3 / Swagger 2 JSON document." },
      { id: "run", label: "Run an assessment", done: ctx.assessments > 0, page: "history", hint: "Start with passive mode: it sends no requests." },
    ];
    const done = steps.filter((s) => s.done).length;
    const next = steps.find((s) => !s.done) || null;
    return { steps, done, total: steps.length, complete: done === steps.length, next };
  }

  /** SVG polyline points for a sparkline inside a w x h box (values >= 0). */
  function sparkPoints(values, w, h, pad) {
    pad = pad == null ? 2 : pad;
    const n = values.length;
    if (n === 0) return "";
    const max = Math.max.apply(null, values.concat([1]));
    return values.map((v, i) => {
      const x = n === 1 ? w / 2 : pad + (i * (w - 2 * pad)) / (n - 1);
      const y = h - pad - (v / max) * (h - 2 * pad);
      return x.toFixed(1) + "," + y.toFixed(1);
    }).join(" ");
  }

  /** RFC-4180-ish CSV cell escaping with spreadsheet formula neutralisation (client side helper). */
  function csvCell(v) {
    let s = v == null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  /** Fuzzy-ish command palette scoring: all query tokens must appear; earlier + word-start matches rank higher. */
  function scoreCommand(label, query) {
    const l = label.toLowerCase();
    const toks = query.toLowerCase().split(/\s+/).filter(Boolean);
    if (!toks.length) return 1;
    let score = 0;
    for (const t of toks) {
      const i = l.indexOf(t);
      if (i < 0) return 0;
      score += 10 - Math.min(9, i / 4) + (i === 0 || l[i - 1] === " " ? 5 : 0);
    }
    return score;
  }

  /**
   * Early (client-side) validation of the Direct Scan target. It mirrors the
   * server's rule: only the literal host "localhost", a dotted-quad 127.x.x.x or
   * [::1] is accepted. The server is authoritative; this only gives instant feedback.
   * Returns { ok, scheme, host, path, error }.
   */
  function parseDirectTarget(input) {
    const fail = (error) => ({ ok: false, error });
    let raw = String(input == null ? "" : input).trim();
    if (!raw) return fail("Enter a target address, e.g. http://127.0.0.1:8080");
    const m = /^(?:([a-z][a-z0-9+.-]*):\/\/)?([^/?#]*)([^#]*)(#.*)?$/i.exec(raw);
    if (!m) return fail("That is not a valid address");
    const scheme = (m[1] || "http").toLowerCase();
    if (scheme !== "http" && scheme !== "https") return fail("Only http and https addresses can be scanned");
    const authority = m[2];
    if (authority.indexOf("@") >= 0) return fail("Credentials inside the address are not allowed (use Settings → Credentials)");
    let host = authority, port = "";
    if (authority.charAt(0) === "[") {
      const end = authority.indexOf("]");
      if (end < 0) return fail("That is not a valid address");
      host = authority.slice(0, end + 1);
      const rest = authority.slice(end + 1);
      if (rest) { if (rest.charAt(0) !== ":") return fail("That is not a valid address"); port = rest.slice(1); }
    } else {
      const c = authority.lastIndexOf(":");
      if (c >= 0) { host = authority.slice(0, c); port = authority.slice(c + 1); }
      if (host.indexOf(":") >= 0) return fail("That is not a valid address");
    }
    if (!host) return fail("The address has no host");
    if (!isLoopbackHost(host)) return fail("Local test mode only scans loopback addresses (localhost, 127.x.x.x, ::1). '" + host + "' is not one.");
    if (port !== "" && !(/^\d{1,5}$/.test(port) && +port >= 1 && +port <= 65535)) return fail("Invalid port '" + port + "'");
    let path = m[3] || "";
    if (path.charAt(0) !== "/") path = "";
    if (path === "/") path = "";
    return { ok: true, scheme, host: host.toLowerCase() + (port ? ":" + port : ""), path };
  }

  /** true for "localhost", 127.0.0.0/8 dotted quads and [::1] (no DNS names, no odd IPv4 encodings). */
  function isLoopbackHost(h) {
    h = String(h || "").trim().toLowerCase();
    if (h === "localhost" || h === "[::1]" || h === "::1") return true;
    const q = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
    if (!q) return false;
    const n = q.slice(1).map(Number);
    return n.every((x, i) => x <= 255 && String(x) === q[i + 1]) && n[0] === 127;
  }

  /** Paths textarea -> clean list (one per line, leading slash enforced, de-duplicated). */
  function parsePathList(text) {
    const seen = {}, out = [];
    String(text || "").split(/\r?\n/).forEach((line) => {
      let p = line.trim();
      if (!p) return;
      if (p.charAt(0) !== "/") p = "/" + p;
      if (!seen[p]) { seen[p] = true; out.push(p); }
    });
    return out;
  }

  const api = { parseDirectTarget, isLoopbackHost, parsePathList, SEV_ORDER, pageInfo, nextSort, endpointQuery, statusBucket, badgeInfo, compareRuns, onboardingSteps, sparkPoints, csvCell, scoreCommand };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.AFLogic = api;
})(typeof window !== "undefined" ? window : globalThis);
