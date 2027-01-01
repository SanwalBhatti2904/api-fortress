#!/usr/bin/env node
/* API Fortress — browser E2E for LOCAL TEST MODE (sys.config.json: local_test_mode=true).
 * Drives the Direct Scan flow through the UI only and asserts: restricted navigation, the
 * mode banner, instant + server-side rejection of non-loopback targets, a passive and an
 * active direct scan without any project/target/confirmation step, progress to 100%,
 * findings + reports, untouched global settings, hidden normal views, and ZERO console
 * errors / non-local requests.
 * Usage: node e2e/local_test_mode.js [baseURL] [outDir]   (scripts/e2e_local.sh sets everything up) */
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const BASE = process.argv[2] || 'http://127.0.0.1:8421';
const OUT = path.resolve(process.argv[3] || './e2e-local-out');
fs.mkdirSync(OUT, { recursive: true });
let n = 0;
const log = (m) => console.log(`PASS ${String(++n).padStart(2, '0')}  ${m}`);
const assert = (c, m) => { if (!c) throw new Error('ASSERT FAILED: ' + m); };
const eq = (a, b, m) => assert(a === b, `${m} (got ${JSON.stringify(a)}, want ${JSON.stringify(b)})`);

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, acceptDownloads: true });
  const page = await ctx.newPage();
  const problems = [], remote = new Set();
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`console.${m.type()}: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
  page.on('requestfailed', (r) => problems.push(`requestfailed: ${r.url()} ${r.failure() && r.failure().errorText}`));
  page.on('request', (r) => { const u = new URL(r.url()); if (u.protocol.startsWith('http') && !['127.0.0.1', 'localhost'].includes(u.hostname)) remote.add(r.url()); });
  const shot = async (name) => { await page.waitForTimeout(450); await page.screenshot({ path: path.join(OUT, name + '.png') }); };
  const idle = () => page.waitForFunction(() => document.querySelector('#view').getAttribute('aria-busy') === 'false');
  const noToast = () => page.waitForFunction(() => !document.querySelector('.toast'), null, { timeout: 12000 }).catch(() => {});

  try {
    /* ---------- landing page, banner, restricted navigation ---------- */
    await page.goto(BASE + '/');
    await page.waitForSelector('#ds-url');
    eq(await page.evaluate(() => location.hash), '#/directscan', 'direct scan is the landing page');
    eq(await page.evaluate(() => document.body.classList.contains('local-test') && document.body.classList.contains('direct-only')), true, 'body classes');
    const banner = await page.textContent('#localtest-bar');
    assert(/LOCAL TEST MODE/.test(banner) && /loopback/i.test(banner) && /sys\.config\.json/.test(banner), 'banner text: ' + banner);
    const navPages = await page.$$eval('.nav a', (a) => a.map((x) => x.dataset.page));
    eq(JSON.stringify(navPages), JSON.stringify(['directscan', 'dashboard', 'vulnerabilities', 'history', 'settings']), 'restricted navigation');
    assert(!(await page.isVisible('#project-select')), 'project selector hidden');
    assert(!(await page.$('.onboarding')), 'no onboarding on the landing page');
    log('landing page = Direct Scan; banner shown; nav restricted to 5 views; project selector hidden');
    await shot('direct-scan');

    /* ---------- other views are not reachable ---------- */
    for (const v of ['discovery', 'iplists', 'specs', 'owasp']) {
      await page.goto(`${BASE}/#/${v}`);
      await page.waitForFunction(() => location.hash === '#/directscan');
    }
    log('hidden views (discovery, iplists, specs, owasp) redirect back to Direct Scan');

    /* ---------- instant client-side rejection + server-side rejection ---------- */
    await page.fill('#ds-url', 'http://example.com');
    await page.click('#ds-scan');
    await page.waitForSelector('#ds-error:not([hidden])');
    assert(/loopback/i.test(await page.textContent('#ds-error')), 'client-side error mentions loopback');
    for (const bad of ['http://8.8.8.8', 'http://10.0.0.5:8080', 'http://169.254.169.254/latest', 'http://127.0.0.1.evil.com', 'http://127.0.0.1@evil.com']) {
      await page.fill('#ds-url', bad);
      await page.click('#ds-scan');
      assert(await page.isVisible('#ds-error'), 'rejected in the UI: ' + bad);
    }
    // the SERVER refuses too (a hand-crafted request, not just the form)
    const srv = await page.request.post(BASE + '/api/direct-scan', { data: { url: 'http://example.com', mode: 'active' } });
    eq(srv.status(), 403, 'server rejects non-loopback target');
    assert(((await srv.json()).error || '').includes('loopback'), 'server error text');
    log('non-loopback targets rejected instantly in the form AND by the server (403)');
    await shot('direct-scan-rejected');

    /* ---------- passive direct scan ---------- */
    await page.fill('#ds-url', 'http://127.0.0.1:9319');
    await page.click('#ds-example');
    await page.click('label[for="ds-mode-passive"]');
    await page.click('#ds-scan');
    await page.waitForSelector('#run-progress[data-status="completed"]', { timeout: 30000 });
    eq(await page.getAttribute('#run-progress', 'data-progress'), '100', 'passive progress');
    assert(!(await page.$('[role=dialog]')), 'no confirmation dialog for a passive scan');
    log('passive direct scan completed without project / target / dialog');

    /* ---------- active direct scan: no confirmation, progress to 100 ---------- */
    await page.waitForSelector('#ds-scan');
    await page.fill('#ds-url', 'http://127.0.0.1:9319');
    await page.click('label[for="ds-mode-active"]');
    const seen = []; let last = -1;
    await page.click('#ds-scan');
    const t0 = Date.now();
    while (Date.now() - t0 < 60000) {
      const st = await page.evaluate(() => { const e = document.querySelector('#run-progress'); return e && !e.hidden ? { s: e.dataset.status, p: +e.dataset.progress, a: +e.dataset.assessment } : null; });
      if (st && st.a >= 2 && st.p !== last) { seen.push(st.p); last = st.p; }
      if (st && st.a >= 2 && st.s === 'completed') break;
      assert(!(await page.$('[role=dialog]')), 'an active direct scan must not ask for confirmation');
      await page.waitForTimeout(100);
    }
    eq(last, 100, 'active progress reached 100');
    log(`active direct scan: NO confirmation dialog; progress ${JSON.stringify(seen)} -> 100%`);
    await page.waitForSelector('#view table tbody tr');
    const rows = await page.$$eval('#view table tbody tr', (r) => r.length);
    assert(rows >= 2, 'recent scans table lists both runs');
    log(`"Recent direct scans" table lists ${rows} runs`);
    await noToast();
    await shot('direct-scan-done');

    /* ---------- findings, reports, safety ---------- */
    await page.click('[data-action="ds-findings"][data-id="2"]');
    await page.waitForFunction(() => location.hash === '#/vulnerabilities');
    await page.waitForSelector('tr[data-action="finding"]');
    assert((await page.$$('tr[data-action="finding"]')).length > 5, 'findings listed');
    log('Findings button opens the run\'s findings');
    const all = (await (await page.request.get(BASE + '/api/findings?limit=500&assessment_id=2')).json()).findings;
    eq(all.filter((f) => f.check_id === 'SCOPE-002').length, 0, 'GET-only example paths => nothing skipped');
    const settings = await (await page.request.get(BASE + '/api/settings')).json();
    eq(settings.allow_private_networks, false, 'global private-network setting untouched');
    eq(settings.verify_tls, true, 'TLS verification untouched');
    const runs = await (await page.request.get(BASE + '/api/projects/1/assessments')).json();
    assert(runs.every((r) => JSON.parse(r.config).local_test === true), 'every run is marked local_test in its audit config');
    log('global settings untouched (allow_private_networks=false, verify_tls=true); every run audit-marked local_test');

    await page.goto(BASE + '/#/history');
    await idle();
    await page.click('[data-action="run-detail"]');
    await page.waitForSelector('[role=dialog] a[href$="/report/pdf"]');
    const [d] = await Promise.all([page.waitForEvent('download'), page.click('[role=dialog] a[href$="/report/pdf"]')]);
    const pdfPath = path.join(OUT, 'direct-scan.pdf'); await d.saveAs(pdfPath);
    eq(fs.readFileSync(pdfPath).slice(0, 5).toString(), '%PDF-', 'PDF report of a direct scan');
    await page.keyboard.press('Escape');
    log('report downloaded for a direct scan (%PDF-)');

    /* ---------- command palette respects the restricted UI ---------- */
    await page.keyboard.press('Control+K');
    await page.waitForSelector('#cmdk-q');
    await page.keyboard.type('go to');
    const cmds = await page.$$eval('#cmdk-list li .cl', (l) => l.map((x) => x.textContent));
    assert(cmds.some((c) => /Direct Scan/.test(c)) && !cmds.some((c) => /Discovery|IP Lists|Threat/.test(c)), 'palette lists only allowed views: ' + cmds.join(' | '));
    await page.keyboard.press('Escape');
    log('command palette only offers Direct Scan / Dashboard / Vulnerabilities / History / Settings');

    /* ---------- credentials card still works for the Local Test project ---------- */
    await page.goto(BASE + '/#/settings');
    await idle();
    await page.waitForSelector('#cred-project');
    assert((await page.$$eval('#cred-project option', (o) => o.map((x) => x.textContent))).includes('Local Test'), 'Local Test project selectable for credentials');
    log('Settings → Credentials can target the "Local Test" project');

    /* ---------- responsive ---------- */
    for (const [w, h] of [[768, 1024], [375, 812]]) {
      await page.setViewportSize({ width: w, height: h });
      for (const v of ['directscan', 'dashboard', 'vulnerabilities', 'history', 'settings']) {
        await page.goto(`${BASE}/#/${v}`);
        await page.waitForFunction((x) => location.hash === '#/' + x, v);
        await idle(); await page.waitForTimeout(250);
        const m = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
        assert(m.sw <= m.cw + 1, `${w}px ${v}: overflow ${m.sw}>${m.cw}`);
        if (w === 375 && v === 'directscan') await shot('direct-scan-mobile');
      }
    }
    log('Direct Scan + results views have no horizontal overflow at 768 and 375 px');

    assert(remote.size === 0, 'non-local requests: ' + [...remote].join(', '));
    assert(problems.length === 0, 'console/page/network problems:\n  ' + problems.join('\n  '));
    log('ZERO console errors/warnings, page errors, failed requests; ZERO non-local requests');
    console.log(`\nLOCAL-MODE E2E OK — ${n} checks passed. Artifacts in ${OUT}`);
    await browser.close();
  } catch (e) {
    console.error('\nLOCAL-MODE E2E FAILED:', e.message);
    if (problems.length) console.error('problems so far:\n  ' + problems.join('\n  '));
    try { await page.screenshot({ path: path.join(OUT, 'FAILURE.png') }); } catch (_) {}
    await browser.close();
    process.exit(1);
  }
})();
