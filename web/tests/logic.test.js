// Frontend logic tests: run with `node --test web/tests/logic.test.js`
// Loads the pure helpers from app.js by evaluating it in a sandboxed VM.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const src = fs.readFileSync(path.join(__dirname, '..', 'app.js'), 'utf8');
const baseStub = () => ({ addEventListener: () => {}, removeEventListener: () => {} });
const ctx = { window: baseStub(), document: Object.assign(baseStub(), { querySelector: () => null, querySelectorAll: () => [], createElement: () => ({ classList: { add: () => {}, remove: () => {}, toggle: () => {} }, style: {}, appendChild: () => {}, addEventListener: () => {}, set innerHTML(v) {}, get innerHTML() { return ''; } }), documentElement: { setAttribute: () => {}, getAttribute: () => 'dark' } }), localStorage: { getItem: () => null, setItem: () => {} }, location: { hash: '' }, setInterval: () => {}, setTimeout: (f) => {}, fetch: async () => ({ json: async () => ({}) }), navigator: {} };
vm.createContext(ctx);
vm.runInContext(src + '\nthis.__exports = { esc, fmtDate, riskClass, debounce, SEV, SEV_ORDER };', ctx);
const { esc, riskClass, SEV, SEV_ORDER } = ctx.__exports;

test('esc escapes HTML special characters', () => {
  assert.equal(esc('<script>"x"&\'y\'</script>'), '&lt;script&gt;&#34;x&#34;&amp;&#39;y&#39;&lt;/script&gt;');
});
test('esc handles null/undefined safely', () => {
  assert.equal(esc(null), '');
  assert.equal(esc(undefined), '');
});
test('riskClass thresholds', () => {
  assert.equal(riskClass(100), 'critical');
  assert.equal(riskClass(75), 'critical');
  assert.equal(riskClass(74), 'high');
  assert.equal(riskClass(50), 'high');
  assert.equal(riskClass(49), 'medium');
  assert.equal(riskClass(25), 'medium');
  assert.equal(riskClass(24), 'low');
  assert.equal(riskClass(1), 'low');
  assert.equal(riskClass(0), 'minimal');
});
test('severity palette covers all five levels', () => {
  assert.deepEqual(SEV_ORDER, ['critical', 'high', 'medium', 'low', 'info']);
  for (const s of SEV_ORDER) {
    assert.ok(SEV[s].color && SEV[s].label, `missing ${s} meta`);
  }
});
// views render functions must all be exposed on window
const viewFiles = ['views1.js', 'views2.js', 'views3.js'];
test('all 13 view renderers are exposed on window', () => {
  const ctx2 = { window: baseStub(), ICONS: {}, Chart: function(){ this.destroy=()=>{}; }, $: () => ({ addEventListener: () => {} }), $$: () => [], api: { get: async () => ({}), post: async () => ({}), put: async () => ({}), del: async () => ({}) }, modal: { open: () => ({}), close: () => {} }, toast: () => {}, state: { projects: [], currentProject: null }, location: { hash: '' }, document: Object.assign(baseStub(), { getElementById: () => null }) };
  vm.createContext(ctx2);
  for (const f of ['app.js', ...viewFiles]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, '..', f), 'utf8'), ctx2);
  }
  const expected = ['renderDashboard','renderThreat','renderDiscovery','renderOWASP','renderAttacks','renderIncidents','renderVulns','renderSpecs','renderOpenAPITesting','renderIPLists','renderRules','renderHistory','renderSettings'];
  for (const fn of expected) {
    assert.equal(typeof ctx2.window[fn], 'function', `${fn} missing on window`);
  }
});
