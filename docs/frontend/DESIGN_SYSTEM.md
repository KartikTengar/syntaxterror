# The DroidTrace forensic design system

**Phase 12 deliverable — the visual tokens, the component catalogue and the rules the interface obeys.**

The interface is for an analyst who reads tables of technical evidence for hours. It is light-first, neutral, dense and quiet: the only things allowed to be loud are the facts that carry a judgement — a severity, a state, a caveat.

---

## 1. The direction

| Principle | What it means in practice |
|---|---|
| Light-first | White and near-white work surfaces. The navigation rail is the only dark surface. A dark theme exists (`<html class="dark">`) and it is the same tokens inverted — a severity is a severity in both. |
| Neutral | The palette is greys with a single cool accent. Nothing is tinted "for decoration". |
| Dense | The row height is a token (30 px, 38 px comfortable). A finding table shows twenty-five rows on a laptop screen. |
| Purposeful borders | Thin (1 px) separators and a strong line for the boundary of a control. No shadows except on overlays. |
| Monospaced evidence | A digest, an identifier, a package name, a rule id, a path: monospace, and usually selectable so it can be copied. |
| Word before colour | Every status, severity and provenance badge carries a **word**. Colour reinforces the word; it never replaces it. |
| Restrained rounding | 2–4 px. A rounded card reads as a consumer interface; a forensic table does not. |

### What is deliberately absent

No gradients, no glassmorphism, no neon. No fake 3D globes, no animated network diagrams, no charts of invented data. No card grid of six identical tiles on the dashboard: the dashboard shows counts with their sources, and a tile that cannot say where its number came from does not exist.

---

## 2. The tokens

The tokens live in **`frontend/src/styles/tokens.css`** and are projected into Tailwind by **`frontend/tailwind.config.ts`**. A component never writes a colour: it asks for a semantic name.

```
--dt-<group>-<role>
```

| Group | Roles | Notes |
|---|---|---|
| Surface | `background`, `surface`, `surface-raised`, `surface-sunken`, `surface-muted`, `surface-hover`, `surface-selected` | Work surfaces. `muted` is for a recessed area; `hover` and `selected` are interaction states. |
| Text | `foreground`, `foreground-muted`, `foreground-subtle`, `foreground-inverted` | `muted` is body metadata, `subtle` is a caption. |
| Navigation | `nav`, `nav-raised`, `nav-foreground`, `nav-foreground-muted`, `nav-border` | The charcoal rail. |
| Line | `border`, `border-strong`, `border-subtle` | `border-strong` is the boundary of a control and meets the 3:1 non-text contrast requirement; `border-subtle` separates the rows of a table. |
| Interactive | `accent`, `accent-hover`, `accent-foreground`, `accent-subtle`, `focus`, `focus-ring` | One accent. The focus ring is always the same. |
| Destructive | `destructive`, `destructive-foreground`, `destructive-subtle` | Only for operations that destroy evidence. |
| Severity | `severity-{critical,high,medium,low,info,none}-{fg,bg}` | A badge is a tinted background with a dark foreground of the same hue. |
| Status | `status-{succeeded,partial,failed,running,pending,skipped,unknown,timeout}-{fg,bg}` | The lifecycle of a job or an engine run. |
| Provenance | `provenance-{observed,inferred,imported,synthetic,heuristic}-{fg,bg}` | How a piece of evidence came to exist. |
| Code / evidence | `code-fg`, `code-bg`, `code-border`, `evidence-fg`, `evidence-bg` | Monospace panels. |
| Geometry | `--dt-radius*`, `--dt-row-height`, `--dt-row-height-comfortable`, `--dt-sidebar-width`, `--dt-header-height` | Density is decided in one place. |
| Motion | `--dt-transition` | 120 ms. Everything respects `prefers-reduced-motion`. |

### Typography

`IBM Plex Sans` and `IBM Plex Mono` are used **if the workstation has them**; the stack falls through to the system faces. Nothing is fetched from a font CDN: the deployment is local-first and air-gapped (ADR-007), and a page that renders after a failed font request is a page that fails.

```
sans:  IBM Plex Sans, Inter, ui-sans-serif, system-ui, …, sans-serif
mono:  IBM Plex Mono, ui-monospace, SFMono-Regular, Menlo, Monaco, …, monospace
```

Sizes: `text-2xs` (11 px, captions), `text-xs` (12 px, metadata and table headers), `text-sm` (14 px, body), `text-base` (16 px, page titles), `text-xl`/`text-3xl` (figures). Numbers are `tabular-nums` so a column of them lines up.

---

## 3. The component catalogue

Every component lives in `frontend/src/components/` and has a stated purpose. A component that is used once and does not improve consistency or testability does not exist.

### 3.1 The primitives (`components/ui/`)

| Component | Purpose | Accessibility notes |
|---|---|---|
| `button` | Six variants (default, secondary, outline, ghost, destructive, link) and four sizes. `asChild` renders another element as the button. | A disabled button must be accompanied by the reason it is disabled — the caller renders it. The focus ring is the token ring. |
| `badge` | A small status word. The variant names *what the badge is about*, never a colour. | The label is the accessible name; the colour is decoration. |
| `card` | A panel with a header, a body and a footer. | `CardTitle` is an `h2` — the page has a real heading hierarchy. |
| `input`, `textarea` | The text controls. | The border uses the strong line, so the control boundary meets 3:1. |
| `label` (+ `Field`) | The label, the control, the description and the error as one unit. | The error is `role="alert"`, associated through `aria-describedby`, and the control is `aria-invalid`. A required field is `aria-required` and keeps the accessible name clean. |
| `select` | Radix's listbox. | Real keyboard behaviour: arrows, type to search, Home/End. The value is announced. |
| `dialog` | The confirmation and the focused task. | Radix provides the focus trap, the escape key, the scroll lock and `aria-modal`. The title is the accessible name. |
| `table` | The workhorse. | A real `<table>` with a `<caption>` (visually hidden), `scope` on the headers, and a sticky header row. |

### 3.2 The forensic components (`components/forensic/`)

| Component | Purpose |
|---|---|
| `status-badge` | The status of a job, an engine run, an outcome, a severity or a provenance. Three ways of carrying the meaning: a shape (the icon), a colour (the tint) and a **word**. An unknown state is shown as itself, never mapped onto a known one. |
| `state-panel` | The thirteen states of a screen: loading, empty, error, partial, offline, unauthorized, not-found, unavailable, not-implemented, stale. Each looks different, because each is a different fact. A failure is `role="alert"`. |
| `callout` | A caveat, a limitation or an interpretation. It is rendered *next to the number it qualifies*. |
| `pagination` | Offset, limit and total. It computes the page numbers; it never fetches. The range it shows is the range it actually holds (`itemCount`), because the last page is usually short. It is a named `<nav>`. |
| `identifiers` | `HashValue` (a digest, in full, with a copy button), `Identifier` (a case/artifact/job id chip), `DetailList` (a definition list of technical metadata), `MetricTile` (a number **and the source it came from**). |
| `analysis-surface` | The triage priority, the opacity and the coverage, side by side and never merged. A value that was not computed says "Not computed", never zero. |
| `score-contributions` | What the priority is made of, paginated, with the API's own truncation warning. |
| `page-header` | The title, the description and the identifier of the thing the page is about. |

### 3.3 The shell (`components/shell/`)

| Component | Purpose |
|---|---|
| `app-shell` | The charcoal rail, the breadcrumb header and the identity panel. |
| `case-workspace` | The header of a case — its name, its identifier, its owner, its tags — and the state every section shares when the case is not the caller's. |
| `case-tabs` | The sections of a case. They are **links**, so every section has its own URL and can be bookmarked, shared and reloaded. |

---

## 4. The rules the interface obeys

These are the rules that make the interface trustworthy. They are enforced by the tests, not only by convention.

1. **A number always has a source.** A count that the API cannot supply is shown as "Unavailable", never as zero.
2. **An unknown value is not a zero.** `null` is rendered as "Not recorded" or "Not computed", never as `0`.
3. **A failure is never an empty result.** The empty state and the error state look different and say different things.
4. **A failed engine is never green.** `succeeded_no_findings` (the engine worked) and `tool_failure` (the engine did not) are different badges.
5. **A triage score is not a probability.** The number travels with the band, the interpretation and the limitations.
6. **Opacity is not maliciousness; coverage is not benignness.** Three panels, three meanings.
7. **A missing engine is a gap, not a clean result.** The coverage matrix names the module that did not run.
8. **A shared indicator is not a common author.** The graph says what a relationship does *not* establish.
9. **The interface never writes canonical state.** A disposition is recorded through the API; the finding itself is never rewritten.
10. **Nothing is claimed that was not observed.** The digest is shown after the API returned it; the integrity is verified by the API; the identity comes from the API's session endpoint.
11. **No dead controls.** A control that is disabled says why, next to it.
12. **No dead ends.** Every failure that can be retried offers the retry; a failure that cannot be retried does not.

---

## 5. The checks that keep the system honest

| Check | Command | What it proves |
|---|---|---|
| Contract | `npm run contract:check` | Every TypeScript model declares exactly the fields of its OpenAPI schema. 26 models compared. |
| Contrast | `npm run contrast:check` | Every painted colour pair meets its WCAG 2.2 ratio, in both themes. 34 pairs checked. |
| Accessibility | `npx vitest run src/test/accessibility.test.tsx` | `axe-core` finds no violation on the dashboard, the case list, the create-case form and the health page. |
| Types | `npm run typecheck` | Strict TypeScript, including `noUncheckedIndexedAccess` and `noPropertyAccessFromIndexSignature`. |
| Lint | `npm run lint` | No ESLint warning, including the exhaustive-deps rule. |
| Format | `npm run format:check` | Prettier, including the Tailwind class order. |
| Build | `npm run build` | The production bundle compiles. |

---

## 6. What is deliberately not built

* **A drawn graph.** The evidence graph is a table of relationships with a detail panel. A drawn network would be prettier and less useful: the analyst needs the relationship *type*, the *match method*, the observations and the caveats, and all of that is text. The table is also the accessible alternative — nothing on the page needs a mouse.
* **A dark theme as a second design.** It is the same tokens inverted. It changes no meaning.
* **A chart of the queue over time.** The API does not hold that history, and a chart of invented history is worse than no chart.
* **Virtualised tables.** The largest table the API serves in one page is 200 rows (the API's own limit), which is comfortably readable without virtualization. Introducing it "for scale" would be guesswork.
* **A global state library.** React Query holds the server state; a store for the client's own state would be a second source of truth. The one piece of client state that is shared — the session — is a query.
