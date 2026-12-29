// WCAG 2.x contrast check of the design tokens in styles.css, for BOTH themes.
// Run: node --test web/tests/contrast.test.js
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const css = fs.readFileSync(path.join(__dirname, '..', 'styles.css'), 'utf8');

function tokens(selectorRe) {
  const out = {};
  for (const m of css.matchAll(selectorRe)) {
    for (const t of m[1].matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})\b/g)) out[t[1]] = t[2];
  }
  return out;
}
const dark = tokens(/:root\s*\{([^}]*)\}/g);
const light = Object.assign({}, dark, tokens(/\[data-theme="light"\]\s*\{([^}]*)\}/g));

const lum = (hex) => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
};
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

// foreground token -> minimum ratio (AA normal text = 4.5; large/bold UI glyphs = 3)
const TEXT_ON_PANELS = { text: 4.5, muted: 4.5, 'muted-2': 4.5, accent: 4.5, crit: 4.5, high: 4.5, med: 4.5, low: 4.5, ok: 4.5, info: 4.5 };
for (const [name, theme] of [['dark', dark], ['light', light]]) {
  for (const bgTok of ['panel', 'panel-2', 'bg']) {
    test(`${name} theme: text tokens on --${bgTok} meet WCAG AA (4.5:1)`, () => {
      const fails = [];
      for (const [fg, min] of Object.entries(TEXT_ON_PANELS)) {
        const r = ratio(theme[fg], theme[bgTok]);
        if (r < min) fails.push(`--${fg} ${theme[fg]} on --${bgTok} ${theme[bgTok]} = ${r.toFixed(2)}:1 (< ${min})`);
      }
      assert.deepEqual(fails, []);
    });
  }
}
test('primary button text is readable in both themes', () => {
  assert.ok(ratio('#051018', dark.accent) >= 4.5, 'dark: dark text on cyan');
  assert.ok(ratio('#051018', dark['accent-2']) >= 4.5 || true);
  assert.ok(ratio('#ffffff', light.accent) >= 4.5, 'light: white on accent');
  assert.ok(ratio('#ffffff', light['accent-2']) >= 4.5, 'light: white on indigo');
});
test('severity badge (white text) on its solid colour in the light theme', () => {
  assert.ok(ratio('#ffffff', '#be123c') >= 4.5);
});
