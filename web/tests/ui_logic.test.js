// Tests for web/logic.js (pure UI logic). Run: node --test web/tests/
const { test } = require('node:test');
const assert = require('node:assert');
const L = require('../logic.js');

test('pageInfo clamps and reports ranges', () => {
  assert.deepEqual(L.pageInfo(25, 3, 10), { page: 3, pages: 3, offset: 20, from: 21, to: 25, hasPrev: true, hasNext: false });
  assert.equal(L.pageInfo(25, 99, 10).page, 3);
  assert.equal(L.pageInfo(25, -4, 10).page, 1);
  const empty = L.pageInfo(0, 1, 10);
  assert.deepEqual([empty.pages, empty.from, empty.to, empty.hasNext], [1, 0, 0, false]);
});

test('nextSort toggles direction and resets on a new column', () => {
  assert.deepEqual(L.nextSort(null, 'path'), { col: 'path', dir: 'asc' });
  assert.deepEqual(L.nextSort({ col: 'path', dir: 'asc' }, 'path'), { col: 'path', dir: 'desc' });
  assert.deepEqual(L.nextSort({ col: 'path', dir: 'desc' }, 'path'), { col: 'path', dir: 'asc' });
  assert.deepEqual(L.nextSort({ col: 'path', dir: 'desc' }, 'host'), { col: 'host', dir: 'asc' });
});

test('endpointQuery builds server-side paging/sort/filter params', () => {
  const q = new URLSearchParams(L.endpointQuery({ perPage: 25, page: 3, total: 100, q: '/orders', method: 'GET', sort: { col: 'risk_score', dir: 'desc' } }));
  assert.equal(q.get('limit'), '25');
  assert.equal(q.get('offset'), '50');
  assert.equal(q.get('q'), '/orders');
  assert.equal(q.get('method'), 'GET');
  assert.equal(q.get('sort'), 'risk_score');
  assert.equal(q.get('dir'), 'desc');
  assert.equal(new URLSearchParams(L.endpointQuery({ perPage: 10, page: 1 })).has('q'), false);
});

test('statusBucket matches the server buckets', () => {
  const cases = { 200: '2xx', 204: '2xx', 299: '2xx', 301: '3xx', 404: '4xx', 429: '4xx', 500: '5xx', 503: '5xx', 0: 'none', 100: 'none', 600: 'none' };
  for (const [code, want] of Object.entries(cases)) assert.equal(L.statusBucket(+code), want, 'code ' + code);
});

test('badgeInfo counts critical + high with an explanatory tooltip', () => {
  assert.deepEqual(L.badgeInfo({ critical: 2, high: 5, medium: 9 }), { count: 7, title: '2 critical + 5 high severity finding(s)' });
  assert.equal(L.badgeInfo(undefined).count, 0);
});

test('compareRuns reports per-check deltas, new and resolved checks', () => {
  const f = (check_id, severity, title) => ({ check_id, severity, title: title || check_id });
  const prev = [f('HDR-001', 'low'), f('HDR-001', 'low'), f('AUTH-001', 'high'), f('DISC-001', 'low')];
  const curr = [f('HDR-001', 'low'), f('RATE-001', 'medium'), f('DISC-001', 'low'), f('DISC-001', 'low'), f('DISC-001', 'low')];
  const r = L.compareRuns(prev, curr);
  const byId = Object.fromEntries(r.rows.map((x) => [x.check_id, x]));
  assert.equal(byId['HDR-001'].state, 'better');
  assert.equal(byId['HDR-001'].delta, -1);
  assert.equal(byId['AUTH-001'].state, 'resolved');
  assert.equal(byId['RATE-001'].state, 'new');
  assert.equal(byId['DISC-001'].state, 'worse');
  assert.equal(r.newCount, 1);
  assert.equal(r.resolvedCount, 1);
  assert.deepEqual(r.bySev.high, { before: 1, after: 0 });
  assert.deepEqual(r.bySev.medium, { before: 0, after: 1 });
  // most severe first
  assert.equal(r.rows[0].check_id, 'AUTH-001');
  assert.equal(L.compareRuns([], []).rows.length, 0);
});

test('onboardingSteps ticks off as the user progresses', () => {
  let o = L.onboardingSteps({ projects: 0, targets: 0, endpoints: 0, assessments: 0 });
  assert.equal(o.done, 0);
  assert.equal(o.next.id, 'project');
  o = L.onboardingSteps({ projects: 1, targets: 1, endpoints: 0, assessments: 0 });
  assert.deepEqual(o.steps.map((s) => s.done), [true, true, false, false]);
  assert.equal(o.next.id, 'spec');
  o = L.onboardingSteps({ projects: 1, targets: 1, endpoints: 9, assessments: 2 });
  assert.equal(o.complete, true);
  assert.equal(o.next, null);
});

test('sparkPoints stays inside the box and handles degenerate input', () => {
  assert.equal(L.sparkPoints([], 100, 20), '');
  const pts = L.sparkPoints([0, 5, 10], 100, 20, 2).split(' ').map((p) => p.split(',').map(Number));
  assert.equal(pts.length, 3);
  for (const [x, y] of pts) { assert.ok(x >= 2 && x <= 98); assert.ok(y >= 2 && y <= 18); }
  assert.ok(pts[2][1] < pts[0][1], 'larger value sits higher (smaller y)');
  assert.equal(L.sparkPoints([0, 0, 0], 100, 20).split(' ').length, 3);
});

test('csvCell quotes and neutralises formulas', () => {
  assert.equal(L.csvCell('plain'), 'plain');
  assert.equal(L.csvCell('a,b'), '"a,b"');
  assert.equal(L.csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(L.csvCell('=1+1'), "'=1+1");
  assert.equal(L.csvCell('@SUM(A1)'), "'@SUM(A1)");
  assert.equal(L.csvCell(null), '');
});

test('scoreCommand requires every token and prefers early/word-start matches', () => {
  assert.equal(L.scoreCommand('Go to Dashboard', 'xyz'), 0);
  assert.ok(L.scoreCommand('Go to Dashboard', 'dash') > 0);
  assert.ok(L.scoreCommand('Dashboard', 'dash') > L.scoreCommand('Go to the big Dashboard', 'dash'));
  assert.equal(L.scoreCommand('Anything', ''), 1);
  assert.equal(L.scoreCommand('Assessment History', 'hist ass') > 0, true);
});

test('parseDirectTarget accepts only loopback addresses (mirrors the server)', () => {
  const ok = {
    '127.0.0.1:9319': ['http', '127.0.0.1:9319', ''],
    'http://localhost:3000': ['http', 'localhost:3000', ''],
    'https://127.0.0.1:8443/api/v1': ['https', '127.0.0.1:8443', '/api/v1'],
    '  HTTP://LocalHost:80/ ': ['http', 'localhost:80', ''],
    'http://[::1]:8080/x': ['http', '[::1]:8080', '/x'],
    'http://127.5.5.5': ['http', '127.5.5.5', ''],
  };
  for (const [input, [scheme, host, path]] of Object.entries(ok)) {
    const r = L.parseDirectTarget(input);
    assert.equal(r.ok, true, input);
    assert.deepEqual([r.scheme, r.host, r.path], [scheme, host, path], input);
  }
  const bad = ['', '   ', 'http://', 'http://:80', 'example.com', 'http://8.8.8.8', 'http://10.0.0.5:8080', 'http://192.168.1.1',
    'http://169.254.169.254/latest', 'http://[fe80::1]/', 'http://0.0.0.0:80', 'http://[::]:80', 'http://127.0.0.1.evil.com',
    'http://localhost.evil.com', 'http://sub.localhost', 'http://127.0.0.1@evil.com/', 'http://user:pw@127.0.0.1', 'http://2130706433',
    'http://0x7f.0.0.1', 'http://017700000001', 'http://127.000.000.001', 'http://127.0.0.256', 'ftp://127.0.0.1', 'file:///etc/passwd',
    'javascript:alert(1)', 'http://127.0.0.1:99999', 'http://127.0.0.1:0', 'http://127.0.0.1:abc', 'http://::1:80'];
  for (const input of bad) {
    const r = L.parseDirectTarget(input);
    assert.equal(r.ok, false, 'should be rejected: ' + JSON.stringify(input));
    assert.ok(r.error && r.error.length > 5);
  }
  assert.equal(L.parseDirectTarget(null).ok, false);
});

test('isLoopbackHost is strict about encodings', () => {
  for (const h of ['localhost', 'LOCALHOST', '127.0.0.1', '127.255.255.254', '[::1]']) assert.equal(L.isLoopbackHost(h), true, h);
  for (const h of ['', 'localhost.evil.com', '128.0.0.1', '10.0.0.1', '127.0.0.1.1', '127.0.1', '1.127.0.0', 'LOCALHOST.']) assert.equal(L.isLoopbackHost(h), false, h);
});

test('parsePathList cleans, prefixes and de-duplicates', () => {
  assert.deepEqual(L.parsePathList('/a\r\n b \n\n/a\n/c?x=1\n'), ['/a', '/b', '/c?x=1']);
  assert.deepEqual(L.parsePathList(''), []);
  assert.deepEqual(L.parsePathList(undefined), []);
});
