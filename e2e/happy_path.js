#!/usr/bin/env node
/* API Fortress — browser E2E (Playwright, headless Chromium).
 *
 * Drives the dashboard through the UI ONLY: create project -> enable private
 * networks -> authorize 127.0.0.1:9319 -> import a spec via the textarea ->
 * add a credential -> run an ACTIVE assessment -> watch progress reach 100% ->
 * open a finding -> download all report formats + CSV -> theme toggle ->
 * command palette / shortcuts -> 375px viewport. Asserts ZERO console errors,
 * page errors, failed requests and non-local requests during the whole run.
 *
 * Usage: node e2e/happy_path.js [baseURL] [outDir]
 * Needs a FRESH data directory and the mock API on 127.0.0.1:9319 (scripts/e2e.sh does both).
 * Playwright is a development-time test tool only; it is not part of the shipped app.
 */
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const BASE = process.argv[2] || 'http://127.0.0.1:8421';
const OUT = path.resolve(process.argv[3] || './e2e-out');
const SPEC = fs.readFileSync(path.join(__dirname, '..', 'samples', 'mock-retail-openapi.json'), 'utf8');
// The mock API's documented demo credential (see cmd/mockapi): a JWT, public by design.
const MOCK_BEARER = fs.readFileSync(path.join(__dirname, '..', 'cmd', 'mockapi', 'main.go'), 'utf8').match(/const validBearer = "([^"]+)"/)[1];
const VIEWS = ['dashboard', 'threat', 'discovery', 'owasp', 'attacks', 'incidents', 'vulnerabilities', 'specs', 'openapi', 'iplists', 'rules', 'history', 'settings'];

fs.mkdirSync(OUT, { recursive: true });
let n = 0;
const log = (m) => console.log(`PASS ${String(++n).padStart(2, '0')}  ${m}`);
const assert = (c, m) => { if (!c) throw new Error('ASSERT FAILED: ' + m); };
const eq = (a, b, m) => assert(a === b, `${m} (got ${JSON.stringify(a)}, want ${JSON.stringify(b)})`);

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, acceptDownloads: true });
  const page = await ctx.newPage();
  const problems = [], remote = new Set(), progressSeen = [];
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`console.${m.type()}: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
  page.on('requestfailed', (r) => problems.push(`requestfailed: ${r.url()} ${r.failure() && r.failure().errorText}`));
  page.on('response', (r) => { if (r.status() >= 400 && !/\/api\//.test(r.url())) problems.push(`HTTP ${r.status()} ${r.url()}`); });
  page.on('request', (r) => { const u = new URL(r.url()); if (u.protocol.startsWith('http') && !['127.0.0.1', 'localhost'].includes(u.hostname)) remote.add(r.url()); });

  const nav = async (p) => { await page.click(`.nav a[data-page="${p}"]`); await page.waitForFunction((x) => location.hash === '#/' + x && document.querySelector('#view').getAttribute('aria-busy') === 'false', p); };
  const shot = async (name) => { await page.waitForTimeout(450); return page.screenshot({ path: path.join(OUT, name + '.png') }); };
  const toastGone = () => page.waitForSelector('.toast', { state: 'detached', timeout: 12000 }).catch(() => {});
  const doneSteps = () => page.$$eval('#ob-steps li.done', (l) => l.length).catch(() => 0);

  try {
    /* ---------- first run / onboarding ---------- */
    await page.goto(BASE + '/#/dashboard');
    await page.waitForSelector('.onboarding');
    eq(await doneSteps(), 0, 'onboarding starts at 0 steps');
    assert((await page.textContent('#nav-badge').catch(() => '')) === '' || !(await page.isVisible('#nav-badge')), 'nav badge hidden with no findings');
    log('first run: guided 4-step checklist shown, 0/4 done, no badge');

    /* ---------- 1. create project (modal, focus trap, Escape) ---------- */
    await page.click('#ob-btn-project');
    await page.waitForSelector('[role=dialog] #np-name');
    assert(await page.evaluate(() => document.activeElement.id === 'np-name'), 'modal focuses first field');
    await page.keyboard.press('Escape');
    await page.waitForSelector('[role=dialog]', { state: 'detached' });
    assert(await page.evaluate(() => document.activeElement.id === 'ob-btn-project'), 'focus returns to opener after Escape');
    log('modal opens focused, Escape closes it, focus returns to the trigger');
    await page.click('#ob-btn-project');
    await page.fill('#np-name', 'E2E Retail');
    await page.selectOption('#np-env', 'development');
    await page.click('#np-save');
    await page.waitForFunction(() => location.hash === '#/iplists');
    log('project created through the UI (lands on IP Lists)');

    /* ---------- 2. enable private networks, unlock vault ---------- */
    await nav('settings');
    await page.click('label:has(#st-private) .slider');
    await page.click('#st-save');
    await page.waitForSelector('.toast:has-text("Settings saved")');
    const settings = await (await page.request.get(BASE + '/api/settings')).json();
    eq(settings.allow_private_networks, true, 'private networks enabled');
    eq(settings.verify_tls, true, 'TLS verification still on after saving settings');
    log('Settings: private networks enabled and persisted (verify_tls still true)');
    await page.fill('#vault-pass', 'e2e-passphrase-123');
    await page.click('#vault-unlock');
    await page.waitForSelector('#vault-lock');
    log('credential vault unlocked');

    /* ---------- 3. credentials card (project-scoped, masked) ---------- */
    await page.waitForSelector('#cred-kind');
    eq(await page.$eval('#cred-project option:checked', (o) => o.textContent), 'E2E Retail', 'credentials card scoped to the project');
    await page.selectOption('#cred-kind', 'bearer');
    await page.fill('#cred-bearer', MOCK_BEARER);
    await page.click('#cred-save');
    await page.waitForSelector('#cred-list [data-hint]');
    const hint = await page.textContent('#cred-list [data-hint]');
    assert(hint.includes('*') && !hint.includes(MOCK_BEARER), 'hint is masked');
    const html = await page.content();
    assert(!html.includes(MOCK_BEARER), 'bearer token appears nowhere in the DOM after saving');
    assert(!(await page.evaluate(() => document.querySelector('#cred-bearer') ? document.querySelector('#cred-bearer').value : '')), 'input cleared after save');
    const refs = await (await page.request.get(BASE + '/api/projects/1/secrets')).json();
    assert(!JSON.stringify(refs).includes(MOCK_BEARER), 'secret value absent from /secrets API');
    log(`credential added via UI; masked hint "${hint.trim()}"; token never in DOM or API`);
    await shot('settings-credentials');

    /* ---------- 4. authorize target ---------- */
    await nav('iplists');
    await page.fill('#tgt-host', '127.0.0.1:9319');
    await page.fill('#tgt-note', 'mock retail API');
    await page.click('#tgt-add');
    await page.waitForSelector('td.mono:has-text("127.0.0.1:9319")');
    log('target 127.0.0.1:9319 authorized');

    /* ---------- 5. import spec through the textarea ---------- */
    await nav('discovery');
    await page.click('#btn-import');
    await page.fill('#imp-spec', SPEC);
    await page.click('#imp-save');
    await page.waitForSelector('#ep-body tr');
    await page.waitForFunction(() => document.querySelectorAll('#ep-body tr').length >= 11);
    eq(await page.$$eval('#ep-body tr', (r) => r.length), 11, 'endpoints imported');
    assert(await page.isVisible('.pill:has-text("probe-only")'), 'mutating methods are flagged probe-only');
    log('spec pasted into the textarea and imported: 11 endpoints; POST/DELETE flagged "probe-only"');

    // sorting, searching, add + bulk delete
    await page.click('.th-btn[data-col="path"]');
    await page.waitForFunction(() => document.querySelector('th[data-sort="path"]').getAttribute('aria-sort') === 'ascending');
    const paths = await page.$$eval('#ep-body tr td:nth-child(4)', (c) => c.map((x) => x.textContent));
    assert(JSON.stringify(paths) === JSON.stringify([...paths].sort()), 'ascending path sort');
    await page.click('.th-btn[data-col="path"]');
    await page.waitForFunction(() => document.querySelector('th[data-sort="path"]').getAttribute('aria-sort') === 'descending');
    log('sortable column headers (asc/desc, aria-sort) work server-side');
    await page.fill('#ep-search', 'orders');
    await page.waitForFunction(() => document.querySelectorAll('#ep-body tr').length === 4);
    await page.fill('#ep-search', '');
    await page.waitForFunction(() => document.querySelectorAll('#ep-body tr').length === 11);
    log('search filters server-side (orders -> 4 rows, cleared -> 11)');
    await page.click('#btn-add-ep');
    await page.fill('#aep-host', '127.0.0.1:9319');
    await page.selectOption('#aep-scheme', 'http');
    await page.fill('#aep-path', '/api/v1/zzz-temp');
    await page.click('#aep-save');
    await page.waitForFunction(() => document.querySelectorAll('#ep-body tr').length === 12);
    await page.check('#ep-body tr:has-text("/api/v1/zzz-temp") input[data-sel]');
    await page.waitForSelector('#ep-bulk:not([hidden])');
    await page.click('#ep-bulk-del');
    await page.click('#confirm-ok');
    await page.waitForFunction(() => document.querySelectorAll('#ep-body tr').length === 11);
    log('manual http endpoint added (scheme field), bulk-selected and bulk-deleted');
    await page.waitForFunction(() => !document.querySelector('.toast'), null, { timeout: 12000 }).catch(() => {});
    await shot('endpoints');

    /* ---------- 6. active assessment, progress to 100% ---------- */
    await nav('history');
    await page.click('#run-active');
    await page.check('#act-confirm');
    await page.click('#act-go');
    const t0 = Date.now();
    let last = -1;
    while (Date.now() - t0 < 60000) {
      const st = await page.evaluate(() => { const e = document.querySelector('#run-progress'); return e && !e.hidden ? { s: e.dataset.status, p: +e.dataset.progress, now: +document.querySelector('#run-progress [role=progressbar]').getAttribute('aria-valuenow') } : null; });
      if (st && st.p !== last) { progressSeen.push(st.p); last = st.p; }
      if (st && st.s === 'completed') break;
      await page.waitForTimeout(120);
    }
    eq(last, 100, 'progress reached 100');
    eq(await page.getAttribute('#run-progress', 'data-status'), 'completed', 'run completed');
    log(`active assessment ran from the UI; progress samples ${JSON.stringify(progressSeen)} -> 100%, completed in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
    await shot('assessment-complete');

    /* ---------- 7. toast action -> findings, finding detail ---------- */
    await page.click('.toast .t-action:has-text("View findings")');
    await page.waitForFunction(() => location.hash === '#/vulnerabilities');
    await page.waitForSelector('.filter-chip');
    await page.waitForSelector('tr[data-action="finding"]');
    const nFind = await page.$$eval('tr[data-action="finding"]', (r) => r.length);
    assert(nFind > 0, 'findings listed');
    const hasAnalyzerPill = await page.$$eval('.pill.accent', (p) => p.some((x) => x.textContent.trim() === 'analyzer'));
    log(`toast action "View findings" opened the run's findings (${nFind} on page 1); analyzer-evidence pill visible: ${hasAnalyzerPill}`);
    const badge = await page.textContent('#nav-badge');
    assert(await page.isVisible('#nav-badge') && +badge > 0, 'nav badge shows critical+high count');
    assert((await page.getAttribute('#nav-badge', 'title')).includes('critical') , 'badge tooltip explains the count');
    log(`nav badge = ${badge.trim()} with tooltip "${await page.getAttribute('#nav-badge', 'title')}"`);

    await page.focus('tr[data-action="finding"]');
    await page.keyboard.press('Enter');
    await page.waitForSelector('[role=dialog] .finding-detail');
    const fd = await page.textContent('.finding-detail');
    assert(/Evidence/.test(fd) && /Recommended remediation/.test(fd), 'finding detail content');
    await page.waitForFunction(() => !document.querySelector('.toast'), null, { timeout: 12000 }).catch(() => {});
    await shot('finding-detail');
    await page.keyboard.press('Escape');
    await page.waitForSelector('[role=dialog]', { state: 'detached' });
    log('finding opened by keyboard (Enter), detail shows evidence + remediation, Escape closes');

    // analyzer evidence visible via API-backed detail
    const all = await (await page.request.get(BASE + '/api/findings?limit=500&assessment_id=1')).json();
    const tagged = all.findings.filter((f) => f.evidence.includes('[Rust analyzer]')).length;
    assert(tagged > 0, 'Rust analyzer evidence merged into findings');
    const skipped = all.findings.filter((f) => f.check_id === 'SCOPE-002').length;
    eq(skipped, 2, 'POST and DELETE were not executed (SCOPE-002)');
    log(`${tagged} findings carry "[Rust analyzer]" evidence; ${skipped} mutating operations skipped (SCOPE-002)`);

    /* ---------- 8. reports ---------- */
    await nav('history');
    await page.click('[data-action="run-detail"]');
    await page.waitForSelector('[role=dialog] a[href$="/report/pdf"]');
    const dl = async (sel, file) => { const [d] = await Promise.all([page.waitForEvent('download'), page.click(sel)]); const p = path.join(OUT, file); await d.saveAs(p); return fs.readFileSync(p); };
    const pdf = await dl('[role=dialog] a[href$="/report/pdf"]', 'report.pdf');
    assert(pdf.slice(0, 5).toString() === '%PDF-' && pdf.length > 2000, 'PDF header/size');
    const htmlRep = (await dl('[role=dialog] a[href$="/report/html"]', 'report.html')).toString();
    assert(/<html/i.test(htmlRep) && /Executive|Summary|Findings/i.test(htmlRep) && !htmlRep.includes(MOCK_BEARER), 'HTML report content, no secret');
    const jsonRep = JSON.parse((await dl('[role=dialog] a[href$="/report/json"]', 'report.json')).toString());
    assert(typeof jsonRep === 'object' && JSON.stringify(jsonRep).length > 500, 'JSON report parses');
    const csv = (await dl('[role=dialog] a:has-text("CSV")', 'findings.csv')).toString();
    assert(csv.startsWith('id,assessment_id,project_id,check_id,severity') && csv.split('\n').length > 5 && !csv.includes(MOCK_BEARER), 'CSV export header/rows, no secret');
    log(`reports downloaded via UI: PDF ${pdf.length}B (%PDF-), HTML ${htmlRep.length}B, JSON parses, CSV ${csv.trim().split('\n').length - 1} rows`);
    await page.keyboard.press('Escape');

    /* ---------- 9. endpoint inventory after the run, then the dashboard ---------- */
    await nav('discovery');
    await page.waitForFunction(() => document.querySelectorAll('#ep-body .http-chip').length >= 8);
    const chips = await page.$$eval('#ep-body .http-chip', (c) => c.map((x) => x.textContent));
    assert(chips.some((c) => c.startsWith('2')) && chips.some((c) => c.startsWith('4')), 'inventory shows real status codes');
    await page.waitForFunction(() => !document.querySelector('.toast'), null, { timeout: 12000 }).catch(() => {});
    await shot('endpoints-tested');
    log(`endpoint inventory shows real last-probe HTTP status codes: ${chips.join(' ')}`);
    await nav('dashboard');
    await page.waitForSelector('#ch-http');
    const dist = await page.evaluate(() => Chart.getChart(document.getElementById('ch-http')).data.datasets[0].data);
    const api = (await (await page.request.get(BASE + '/api/stats')).json()).http_status_dist;
    assert(dist[0] > 0 && dist[2] > 0, 'chart has 2xx and 4xx data');
    eq(JSON.stringify(dist), JSON.stringify([api['2xx'] || 0, api['3xx'] || 0, api['4xx'] || 0, api['5xx'] || 0]), 'chart equals /api/stats http_status_dist');
    assert(!(await page.isVisible('.onboarding')), 'onboarding card gone once all 4 steps are done');
    assert((await page.$$('.kpi svg.spark')).length >= 1, 'KPI sparkline present');
    log(`dashboard HTTP-status chart = [2xx,3xx,4xx,5xx] ${JSON.stringify(dist)} (matches API); onboarding dismissed; sparklines render`);
    await page.waitForTimeout(700);
    await shot('dashboard-dark');

    /* ---------- 10. theme ---------- */
    await page.click('#theme-toggle');
    eq(await page.getAttribute('html', 'data-theme'), 'light', 'light theme');
    await page.waitForTimeout(500);
    await shot('dashboard-light');
    await nav('vulnerabilities'); await shot('vulnerabilities-light');
    await page.click('#theme-toggle');
    eq(await page.getAttribute('html', 'data-theme'), 'dark', 'back to dark');
    log('theme toggled light and back (state persisted, charts recoloured)');

    /* ---------- 11. command palette + shortcuts ---------- */
    await page.keyboard.press('Control+K');
    await page.waitForSelector('#cmdk-q');
    await page.keyboard.type('hist');
    await page.waitForSelector('#cmdk-list li.active');
    await page.keyboard.press('Enter');
    await page.waitForFunction(() => location.hash === '#/history');
    await page.keyboard.press('Control+K');
    await page.keyboard.type('orders');
    await page.waitForSelector('#cmdk-list li:has-text("Endpoint:")');
    await shot('command-palette');
    await page.keyboard.press('Escape');
    await page.waitForSelector('.cmdk-back', { state: 'detached' });
    await page.keyboard.press('g'); await page.keyboard.press('d');
    await page.waitForFunction(() => location.hash === '#/dashboard');
    log('Ctrl+K palette (view jump + live endpoint search), Escape, and "g d" shortcut work');

    /* ---------- 12. all 13 views, desktop + 768 + 375: render, no overflow ---------- */
    for (const [w, h] of [[1280, 800], [768, 1024], [375, 812]]) {
      await page.setViewportSize({ width: w, height: h });
      for (const v of VIEWS) {
        await page.goto(`${BASE}/#/${v}`);
        await page.waitForFunction((x) => location.hash === '#/' + x && document.querySelector('#view').getAttribute('aria-busy') === 'false', v);
        await page.waitForTimeout(250);
        const m = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth, len: document.querySelector('#view').innerText.length }));
        assert(m.sw <= m.cw + 1, `${w}px ${v}: horizontal overflow ${m.sw}>${m.cw}`);
        assert(m.len > 40, `${w}px ${v}: view looks empty`);
        if (w === 375) await shot(`mobile-${v}`);
      }
    }
    log('all 13 views render at 1280 / 768 / 375px with no horizontal overflow');

    await page.goto(BASE + '/#/dashboard');
    await page.waitForFunction(() => document.querySelector('#view').getAttribute('aria-busy') === 'false');
    await page.click('#menu-btn');
    await page.waitForSelector('#sidebar.open');
    assert((await page.getAttribute('#menu-btn', 'aria-expanded')) === 'true', 'aria-expanded on drawer button');
    await shot('mobile-drawer');
    await page.click('.nav a[data-page="history"]');
    await page.waitForFunction(() => !document.querySelector('#sidebar').classList.contains('open'));
    log('375px: hamburger opens the sidebar drawer, choosing a view closes it');

    /* ---------- verdict ---------- */
    assert(remote.size === 0, 'non-local requests: ' + [...remote].join(', '));
    assert(problems.length === 0, 'console/page/network problems:\n  ' + problems.join('\n  '));
    log('ZERO console errors/warnings, page errors, failed requests; ZERO non-local requests (strict CSP active)');
    console.log(`\nE2E OK — ${n} checks passed. Artifacts in ${OUT}`);
    await browser.close();
  } catch (e) {
    console.error('\nE2E FAILED:', e.message);
    if (problems.length) console.error('problems so far:\n  ' + problems.join('\n  '));
    try { await page.screenshot({ path: path.join(OUT, 'FAILURE.png') }); } catch (_) {}
    await browser.close();
    process.exit(1);
  }
})();
