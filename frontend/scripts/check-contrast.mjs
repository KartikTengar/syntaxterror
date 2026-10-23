#!/usr/bin/env node
/**
 * The contrast check.
 *
 * The design tokens are the only place where a colour is written down,
 * so this is the only place where the *contrast* of the interface has
 * to be checked. It computes the WCAG 2.2 contrast ratio of every pair
 * that the interface actually paints — text on a surface, a badge's
 * label on its tint, the navigation text on the rail — in both the
 * light and the dark theme, and it fails when a pair falls below the
 * ratio that its role requires.
 *
 * `axe-core` cannot do this: jsdom has no layout, so it cannot
 * resolve a colour against a background.
 *
 * Usage: npm run contrast:check
 */

import { readFileSync } from "node:fs";

const css = readFileSync(
  new URL("../src/styles/tokens.css", import.meta.url),
  "utf-8",
);
function tokens(block) {
  const out = {};
  const re = /--dt-([a-z0-9-]+):\s*([0-9.]+)\s+([0-9.]+)%\s+([0-9.]+)%;/g;
  let m;
  while ((m = re.exec(block)))
    out[m[1]] = [Number(m[2]), Number(m[3]), Number(m[4])];
  return out;
}
const light = tokens(css.slice(0, css.indexOf(".dark {")));
const dark = tokens(css.slice(css.indexOf(".dark {")));

function lum([h, s, l]) {
  s /= 100;
  l /= 100;
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
  const m = l - c / 2;
  let r = 0,
    g = 0,
    b = 0;
  if (h < 60) [r, g, b] = [c, x, 0];
  else if (h < 120) [r, g, b] = [x, c, 0];
  else if (h < 180) [r, g, b] = [0, c, x];
  else if (h < 240) [r, g, b] = [0, x, c];
  else if (h < 300) [r, g, b] = [x, 0, c];
  else [r, g, b] = [c, 0, x];
  const lin = (v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(r + m) + 0.7152 * lin(g + m) + 0.0722 * lin(b + m);
}
function ratio(a, b) {
  const l1 = lum(a),
    l2 = lum(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

const pairs = [
  ["foreground", "background", 4.5],
  ["foreground-muted", "background", 4.5],
  ["foreground-subtle", "background", 4.5],
  ["foreground-muted", "surface-muted", 4.5],
  ["foreground", "surface-raised", 4.5],
  ["accent", "background", 4.5],
  ["accent-foreground", "accent", 4.5],
  ["accent", "accent-subtle", 4.5],
  ["destructive", "background", 4.5],
  ["destructive-foreground", "destructive", 4.5],
  ["severity-critical-fg", "severity-critical-bg", 4.5],
  ["severity-high-fg", "severity-high-bg", 4.5],
  ["severity-medium-fg", "severity-medium-bg", 4.5],
  ["severity-low-fg", "severity-low-bg", 4.5],
  ["severity-info-fg", "severity-info-bg", 4.5],
  ["severity-none-fg", "severity-none-bg", 4.5],
  ["status-succeeded-fg", "status-succeeded-bg", 4.5],
  ["status-partial-fg", "status-partial-bg", 4.5],
  ["status-failed-fg", "status-failed-bg", 4.5],
  ["status-running-fg", "status-running-bg", 4.5],
  ["status-pending-fg", "status-pending-bg", 4.5],
  ["status-skipped-fg", "status-skipped-bg", 4.5],
  ["status-unknown-fg", "status-unknown-bg", 4.5],
  ["status-timeout-fg", "status-timeout-bg", 4.5],
  ["provenance-observed-fg", "provenance-observed-bg", 4.5],
  ["provenance-inferred-fg", "provenance-inferred-bg", 4.5],
  ["provenance-imported-fg", "provenance-imported-bg", 4.5],
  ["provenance-synthetic-fg", "provenance-synthetic-bg", 4.5],
  ["provenance-heuristic-fg", "provenance-heuristic-bg", 4.5],
  ["code-fg", "code-bg", 4.5],
  ["evidence-fg", "evidence-bg", 4.5],
  ["nav-foreground", "nav", 4.5],
  ["nav-foreground-muted", "nav", 4.5],
  ["focus", "background", 3.0],
  ["border-strong", "background", 3.0],
];

let failures = 0;
for (const [mode, set] of [
  ["light", light],
  ["dark", dark],
]) {
  console.log(`\n=== ${mode} ===`);
  for (const [fg, bg, min] of pairs) {
    if (!set[fg] || !set[bg]) {
      console.log(`MISSING ${fg}/${bg}`);
      failures++;
      continue;
    }
    const r = ratio(set[fg], set[bg]);
    const ok = r >= min;
    if (!ok) failures++;
    console.log(
      `${ok ? "PASS" : "FAIL"}  ${fg} on ${bg}: ${r.toFixed(2)}:1 (min ${min})`,
    );
  }
}
if (failures > 0) {
  console.error(`\n${failures} contrast failures`);
  process.exit(1);
}
console.log("\nEvery colour pair meets its WCAG 2.2 contrast requirement.");
