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
 * The ported tokens are OKLCH. A tint such as `--severity-high-bg` is
 * translucent, so it is composited over the surface it is painted on
 * (the card) before the ratio is computed; comparing an opaque label
 * against a translucent value directly would be comparing against a
 * colour that is never on the screen.
 *
 * `axe-core` cannot do this: jsdom has no layout, so it cannot resolve
 * a colour against a background.
 *
 * Usage: npm run contrast:check
 */

import { readFileSync } from "node:fs";

const css = readFileSync(
  new URL("../src/styles/tokens.css", import.meta.url),
  "utf-8",
);

const lightIndex = css.indexOf(".light {");
if (lightIndex === -1) {
  console.error("tokens.css has no .light block");
  process.exit(1);
}

function parse(block) {
  const out = {};
  const colour = /--([a-z0-9-]+):\s*oklch\(([^)]+)\);/g;
  let match;
  while ((match = colour.exec(block))) {
    const name = match[1];
    if (name.endsWith("-channels")) continue;
    const [values, alphaPart] = match[2].split("/");
    const [l, c, h] = values.trim().split(/\s+/).map(Number);
    const alpha = alphaPart === undefined ? 1 : Number(alphaPart.trim());
    if ([l, c, h, alpha].some((value) => Number.isNaN(value))) {
      throw new Error(`Cannot parse --${name}: ${match[2]}`);
    }
    out[name] = { l, c, h, alpha };
  }
  const channels = /--([a-z0-9-]+)-channels:\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+);/g;
  while ((match = channels.exec(block))) {
    const name = match[1];
    if (out[name]) continue;
    out[name] = {
      l: Number(match[2]),
      c: Number(match[3]),
      h: Number(match[4]),
      alpha: 1,
    };
  }
  return out;
}

const dark = parse(css.slice(0, lightIndex));
const light = parse(css.slice(lightIndex));

/* ------------------------------------------------------------------ *
 * OKLCH -> sRGB
 * ------------------------------------------------------------------ */

function oklchToSrgb({ l, c, h }) {
  const radians = (h * Math.PI) / 180;
  const a = c * Math.cos(radians);
  const b = c * Math.sin(radians);

  const lPrime = l + 0.3963377774 * a + 0.2158037573 * b;
  const mPrime = l - 0.1055613458 * a - 0.0638541728 * b;
  const sPrime = l - 0.0894841775 * a - 1.291485548 * b;

  const lCube = lPrime ** 3;
  const mCube = mPrime ** 3;
  const sCube = sPrime ** 3;

  const red = 4.0767416621 * lCube - 3.3077115913 * mCube + 0.2309699292 * sCube;
  const green =
    -1.2684380046 * lCube + 2.6097574011 * mCube - 0.3413193965 * sCube;
  const blue =
    -0.0041960863 * lCube - 0.7034186147 * mCube + 1.707614701 * sCube;

  const encode = (value) => {
    const clamped = Math.min(1, Math.max(0, value));
    return clamped <= 0.0031308
      ? 12.92 * clamped
      : 1.055 * clamped ** (1 / 2.4) - 0.055;
  };

  return [encode(red), encode(green), encode(blue)];
}

function composite(foreground, background, alpha) {
  if (alpha >= 1) return foreground;
  return foreground.map(
    (value, index) => value * alpha + background[index] * (1 - alpha),
  );
}

function luminance([red, green, blue]) {
  const linear = (value) =>
    value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  return (
    0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue)
  );
}

function ratio(first, second) {
  const a = luminance(first);
  const b = luminance(second);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

/* ------------------------------------------------------------------ *
 * The pairs the interface paints
 * ------------------------------------------------------------------ */

const pairs = [
  ["foreground", "background", 4.5],
  ["foreground", "card", 4.5],
  ["card-foreground", "card", 4.5],
  ["popover-foreground", "popover", 4.5],
  ["muted-foreground", "background", 4.5],
  ["muted-foreground", "card", 4.5],
  ["muted-foreground", "muted", 4.5],
  ["secondary-foreground", "secondary", 4.5],
  ["accent-foreground", "accent", 4.5],
  ["primary", "background", 4.5],
  ["primary", "card", 4.5],
  ["primary-foreground", "primary", 4.5],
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
  ["sidebar-foreground", "sidebar", 4.5],
  ["sidebar-accent-foreground", "sidebar-accent", 4.5],
  ["ring", "background", 3.0],
  ["border-strong", "background", 3.0],
];

let failures = 0;
for (const [mode, set] of [
  ["dark", dark],
  ["light", light],
]) {
  console.log(`\n=== ${mode} ===`);
  const card = oklchToSrgb(set.card);
  for (const [foregroundName, backgroundName, minimum] of pairs) {
    const foregroundToken = set[foregroundName];
    const backgroundToken = set[backgroundName];
    if (!foregroundToken || !backgroundToken) {
      console.log(`MISSING ${foregroundName}/${backgroundName}`);
      failures++;
      continue;
    }
    const background = composite(
      oklchToSrgb(backgroundToken),
      card,
      backgroundToken.alpha,
    );
    const foreground = composite(
      oklchToSrgb(foregroundToken),
      background,
      foregroundToken.alpha,
    );
    const value = ratio(foreground, background);
    const ok = value >= minimum;
    if (!ok) failures++;
    console.log(
      `${ok ? "PASS" : "FAIL"}  ${foregroundName} on ${backgroundName}: ${value.toFixed(2)}:1 (min ${minimum})`,
    );
  }
}

if (failures > 0) {
  console.error(`\n${failures} contrast failures`);
  process.exit(1);
}
console.log("\nEvery colour pair meets its WCAG 2.2 contrast requirement.");
