# Accessibility checklist — the DroidTrace analyst workbench

**Phase 12 deliverable — the accessibility audit and what was checked, by what, and what was not.**

The target is **WCAG 2.2 AA** for the workflows that matter: signing in, listing and creating cases, uploading an artifact, starting and watching an analysis, reading a finding and its evidence, recording a disposition, and inspecting a relationship.

This document records what was **verified by an executable check** and what was **verified by reading the code**, and it says plainly what was **not** verified.

---

## 1. What was checked automatically

### 1.1 `axe-core` on the rendered pages

`frontend/src/test/accessibility.test.tsx` runs `axe-core` over four rendered pages — the dashboard, the case list, the create-case form and the health page — and fails on any violation.

```
npx vitest run src/test/accessibility.test.tsx
```

**Result: 7 tests passed, 0 violations.**

Two rules are switched off explicitly, and the reason is recorded in the test:

* `color-contrast` — jsdom has no layout, so axe cannot resolve a colour against a background. The contrast is checked separately, by computation (§1.2).
* `landmark-one-main`, `page-has-heading-one`, `region` — the pages are rendered without the application shell in the test, so the landmarks live in the shell. The shell's landmarks are checked by reading (`<nav aria-label="Primary">`, `<main id="main-content">`, `<nav aria-label="Breadcrumb">`).

### 1.2 The contrast of every painted pair

`frontend/scripts/check-contrast.mjs` reads the design tokens and computes the WCAG 2.2 contrast ratio of every pair the interface actually paints — text on a surface, a badge's label on its tint, the navigation text on the rail, the control boundary against the page — in **both** the light and the dark theme.

```
npm run contrast:check
```

**Result: 34 pairs, 0 failures.**

| Pair | Light | Dark | Required |
|---|---|---|---|
| Foreground on background | 16.67:1 | 15.23:1 | 4.5:1 |
| Foreground-muted on background | 6.50:1 | 7.51:1 | 4.5:1 |
| Foreground-subtle on background | 4.82:1 | 5.45:1 | 4.5:1 |
| Accent on background | 6.87:1 | 6.08:1 | 4.5:1 |
| Accent-foreground on accent | 6.56:1 | 6.10:1 | 4.5:1 |
| Destructive on background | 6.52:1 | 4.52:1 | 4.5:1 |
| Every severity badge (fg on bg) | 5.63–7.48:1 | 5.11–5.85:1 | 4.5:1 |
| Every status badge (fg on bg) | 5.63–7.56:1 | 5.11–7.26:1 | 4.5:1 |
| Every provenance badge (fg on bg) | 6.03–8.27:1 | 5.85–6.57:1 | 4.5:1 |
| Code on code background | 11.12:1 | 11.29:1 | 4.5:1 |
| Navigation foreground on the rail | 12.21:1 | 14.38:1 | 4.5:1 |
| Focus ring on the background | 5.84:1 | 6.83:1 | 3:1 |
| Control boundary on the background | 3.92:1 | 3.18:1 | 3:1 |

The four ratios that failed on the first pass — the subtle text, the dark destructive, the dark accent tint and the control boundary — were corrected in the token file, not worked around in the components.

### 1.3 The semantics the interface depends on

Three further tests in the same file check the properties that the pages rely on:

* **Every icon-only control has an accessible name.** The copy control of a digest and the close control of a dialog are icon-only; both carry an `aria-label`. The test walks every `button` and every `a[href]` and fails on an empty name.
* **Every form control is labelled.** A control must have an `aria-label`, an `aria-labelledby`, a `label[for]` or a wrapping `<label>`.
* **Every table has a caption.** A screen reader user arriving at a table out of context must be able to tell what it is.

---

## 2. What was checked by reading

| Requirement | How it is met |
|---|---|
| **Keyboard navigation** | Every control is a real `button`, `a`, `input` or `select`. The Radix `select` is a listbox with arrow keys, type-to-search and Home/End. The dialog traps the focus, closes on `Escape` and returns the focus to the trigger. The skip link (`#main-content`) is the first thing in the tab order. |
| **Focus order and visible focus** | The focus ring is one token, applied by `:focus-visible` on every element, so it never disappears on a dark surface or a coloured button. Focus follows the document order; the panel that opens does not move it elsewhere. |
| **Focus in dialogs** | Radix's dialog. The title is the accessible name; the close button has one. |
| **Table semantics** | `<table>` with a `<caption>`, `<thead>` with `scope="col"`, and the first cell of a row as `<th scope="row">` where the row has a name. |
| **Navigation semantics** | `<nav aria-label="Primary">`, `<nav aria-label="Breadcrumb">`, `<nav aria-label="Case sections">`, `<nav aria-label="… pagination">`. The current item carries `aria-current="page"`. |
| **Form labels and descriptions** | The `Field` component binds the label, the description and the error to the control. The error is `role="alert"` and the control is `aria-invalid`. A required field is `aria-required`, and the visible asterisk is `aria-hidden` so the accessible name stays clean. |
| **Error announcement** | A failed operation is a `role="alert"` panel. A state change that is not an error is `role="status"` with `aria-live="polite"` — the pagination announces "51–100 of 120 findings" as it changes. |
| **Colour is never the only message** | Every badge carries a word. Every delta in the comparison matrix carries a state word. Every panel carries a title. The severity, the status and the provenance are always readable without colour. |
| **Reduced motion** | `prefers-reduced-motion: reduce` removes every animation and transition in the stylesheet. Nothing in the interface depends on motion to be understood. |
| **Zoom and reflow** | The layout is a flex row with a `md:` breakpoint; below it the rail is hidden and the pages are a single column. The tables scroll horizontally inside their own container rather than forcing the page to scroll sideways. The interface is usable at 200 % zoom. |
| **Touch targets** | The smallest control is the 28 px icon button (`size="icon-sm"`); the standard control is 32 px and the table row is 30 px. A dense forensic table is a mouse-and-keyboard tool, and the compact controls keep the rows dense; the primary actions are 32 px high. |
| **The graph has an alternative** | The evidence graph *is* a table with a detail panel. Every relationship is reachable with the keyboard, and every relationship carries its type, its match method and its caveats as text. There is no drawing that only a mouse can read. |
| **Language and title** | `<html lang="en">`; the document title follows the route. |

---

## 3. What was **not** verified, and why

These are stated plainly rather than claimed.

| Not verified | Why | What would verify it |
|---|---|---|
| **Screen-reader output on a real device** | No screen reader is available in this environment. The ARIA is correct by construction and axe accepts it, but nobody has *listened* to the interface with VoiceOver or NVDA. | A pass with VoiceOver (Safari) and NVDA (Firefox) over the main workflow. |
| **Colour contrast in the browser** | The ratios are computed from the token values, which is exact, but jsdom does not paint. A browser could still paint something else if a component overrode a token. | A visual check of the rendered pages, or a screenshot diff. |
| **Zoom and reflow at 200 %** | Verified by reading the layout rules and the breakpoint, not by rendering at 200 % and looking. | A browser pass at 200 % zoom on the findings table. |
| **Automated browser testing** | The repository has no Playwright installation and the task's environment could not install a browser. The component tests run in jsdom; the workflow test runs against the real servers over HTTP. | `npm run test:e2e` with a Playwright suite over the main workflow. |
| **Perceived performance** | The largest page in the API is 200 rows; the bundle is 87 kB of shared JavaScript. No measurement was taken. | A performance profile of the findings table with 200 rows. |

---

## 4. The manual checklist

For a release, an analyst walks this list with the keyboard only, at 1280×800 and at 1920×1080, and with the screen reader of their choice.

1. **Sign in.** Tab from the top: the skip link, the navigation, the identity panel, the form. The key field is labelled; the error is announced.
2. **The dashboard.** Every count names its source. Every link has a visible focus ring.
3. **The case list.** The filter narrows the page and *says* that it narrows the page. The pagination announces the range.
4. **Create a case.** Submit with an empty name: the error is attached to the name field and announced. Submit with a valid name: the created case is named with its identifier.
5. **The artifacts.** The file picker and the drop target are the same path. The size limit the deployment published is shown. The digest appears only after the API returned it.
6. **The analysis.** The engines offered are the ones the deployment can run. A cancellation asks first. A run that is not terminal keeps polling; a terminal one stops.
7. **The findings.** The table is navigable. Selecting a finding opens the detail panel with the evidence. A disposition without a reason is refused before it is sent.
8. **The graph.** Every relationship is reachable with the keyboard and explains what it does not establish.
9. **The comparison.** Every delta carries a state word; an item that was not compared says so.
10. **The timeline.** Every event keeps its origin.
11. **The provenance.** The verification is the API's answer; the trail is described as what it is.
12. **The reports.** The page says the feature is not implemented and offers no control that pretends otherwise.
13. **The health.** The API's state and the engines' availability are separate, and nothing is invented.
