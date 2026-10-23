# Phase 12: Professional Frontend and Analyst Workbench

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P12`
- **Status:** **Complete** — PASS on 2026-10-22 (`docs/reports/PHASE-12-REPORT.md` §7). Every exit-gate item is met with executed evidence. The recorded limitations are §8 of the report: the session store is in-process, there is no browser end-to-end suite, there was no independent second reviewer, the live capture remains unverified, and report generation is Phase 13.
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Section 11, Features 6/11/12; Sections 16 (Phase 12), 23–25.
- **Prerequisites:** Phases 1, 2, 4 and 11 accepted; core API contracts exist. Individual graph/report views can follow the corresponding backend phases.

## 1. Target outcome

A clean, accessible enterprise forensic UI with end-to-end workflows and honest states—not a static mock dashboard.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 12 — Professional frontend and analyst experience

**Goals**
- Implement the custom enterprise forensic design system: tokens, typography, spacing, color, table density, evidence panels and accessible keyboard interactions.
- Pages: dashboard, cases, new analysis, case workspace, findings explorer, correlation graph, comparison matrix, dynamic trace viewer, provenance, reports and system health.
- Ensure every screen has loading, empty, partial, failed, offline and unauthorized states.
- Provide search/filter/sort/pagination, evidence deep links and an inspectable relationship legend.
- Use only real backend state for production views; label sample/demo fixtures visibly.

**Deliverables**
- Component catalogue, visual tokens, accessibility checklist, frontend tests and responsive layouts.

**Exit gate**: Main workflows can be completed with keyboard and mouse; no dead buttons or fake metrics; partial failures are visually explicit; UI and API states agree.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Inspect existing frontend and honor existing components before building. Implement the visual system specified by the dossier: light-first neutral palette, restrained charcoal navigation, thin borders, readable dense tables, IBM Plex Sans/Mono or locally available licensed equivalents, and no excessive gradients/glass/neon/dashboard-card decoration.
2. Create tokens for typography, spacing, density, color, focus, borders, severity, status, code/evidence panels and responsive behavior. Use accessible Radix/shadcn primitives where appropriate and custom layouts rather than a generic template.
3. Implement primary pages: dashboard/overview, cases, create analysis, case workspace, findings explorer, engine run/coverage view, correlation graph, comparison matrix, dynamic trace viewer, provenance/integrity, reports and health. Hide or disable pages only with a clear status reason while APIs are not ready.
4. Every visible control must perform a real action and reflect backend state: upload, create analysis, cancel, refresh, filter/sort/paginate, open evidence, inspect graph edge, verify hash, generate/download report, and update permitted dispositions.
5. Build a clear finding detail panel that shows what was observed, why it matters, the original engine/rule, location, evidence, confidence/caveat, and unsupported conclusions. Maintain deep links to evidence IDs.
6. Implement honest states for loading, empty, partial, failed, offline, unauthorized, stale data, interrupted job and engine-level failure. Do not map unknown values to zero, success, green badges or “safe”.
7. Use real backend state in production views. If local synthetic fixtures exist, prominently label them and isolate them from cases that users could mistake for real evidence. No fake totals, fake world maps or random findings.
8. Use table virtualization only where measured volume requires it; retain keyboard navigation, correct focus handling, headings, labels, and semantic controls. Test common screen sizes and contrast/keyboard flow against WCAG 2.2 AA expectations.
9. Add API error/loading boundaries, retry actions for retryable states, stable route handling and no uncontrolled auto-refresh traffic.
10. Build UI tests at component and end-to-end level for the main analyst workflow using real test API/fixtures.

## 4. Expected deliverables

- [x] Design tokens and component patterns — `frontend/src/styles/tokens.css` (12 token groups), `frontend/src/components/` (12 primitives, 8 forensic components), `docs/frontend/DESIGN_SYSTEM.md`
- [x] Dashboard/case/create-analysis/finding/workspace pages — 15 routes; every one reads real backend state (`docs/frontend/PAGES.md`)
- [x] Graph/compare/trace/provenance/report views as APIs permit — the graph is a relationship table with a detail panel (the accessible alternative to a drawing); the report view states that generation is Phase 13 and offers no placeholder control
- [x] Accessible responsive states and evidence deep links — 13 distinct states, `?job=…&finding=…` and `?edge=…`, `docs/frontend/ACCESSIBILITY.md`
- [x] Frontend test suite and interaction audit — 91 tests in 10 files, plus 25 workflow checks and 11 security checks against the running stack; `docs/frontend/TESTING.md`

## 5. Verification and acceptance checklist

- [x] A user can complete core workflow with keyboard and mouse. — the workflow test completes the whole path against the running stack (25/25); the keyboard path is audited in `docs/frontend/ACCESSIBILITY.md` §2
- [x] No dead or misleading controls; disabled features state why. — every control maps to an API call; the report view explains its absence
- [x] Production views contain no fake metrics or mock findings. — every figure names its source; "Unavailable" rather than a zero
- [x] Partial/failed/offline/unauthorized states visibly differ from clean/succeeded. — thirteen distinct states; a failure is an alert and an empty result is not
- [x] All relevant finding/graph data deep-links to source evidence. — the finding detail shows the evidence excerpts, the rule, the location and the raw output's digest
- [x] Frontend state agrees with the API/job state; errors are recoverable where safe. — every record is read back after the write; a mutation is never applied locally

## 6. Risks and non-negotiable guardrails

- Visual polish must not hide uncertainty, partial engine results, or source provenance.
- Do not invent counts/alerts to make the dashboard look populated.
- Avoid overly rounded cards and low-density UI that impedes forensic reading.

Common project-wide invariants also apply:

- Preserve raw evidence; normalization, display, AI narrative and scores never overwrite source data.
- Unknown, partial, skipped, failed and not-applicable states remain distinguishable.
- No uploaded APK is executed in the API process.
- No shell command uses user-derived interpolation; no automatic full-binary transfer to a third party.
- No detector is complete without positive, negative and edge-case tests and documented limitations.
- No UI control is treated as complete unless it performs a real action or is explicitly disabled with a reason.
- Do not claim tests passed unless the command actually ran successfully. Do not claim detection rates without a fit-for-purpose labelled corpus.

## 7. OpenCode prompt for this phase

Copy the prompt below into OpenCode. Keep the master dossier and project-root `AGENTS.md` available in the repository. The prompt instructs OpenCode to stop at this phase’s gate rather than generate all future phases at once.

> {p['prompt']}

## 8. Phase completion report template

When the work is finished, require OpenCode to report:

1. **Outcome:** pass, partial, blocked, or fail—with a brief evidence-based reason.
2. **Files changed:** source, tests, migrations, config and docs.
3. **Contracts changed:** schema/API/data model and backward-compatibility impact.
4. **Verification run:** exact commands and actual result; clearly label not-run tests.
5. **Security/forensics:** integrity, privacy, provenance, authorization and error-state implications.
6. **Known limitations:** unsupported inputs, remaining false-positive risks, unverified assumptions and operational constraints.
7. **Exit-gate table:** each checklist item marked pass/fail/blocked with evidence.
8. **Handoff:** next dependency and any follow-up work required before the next phase.

## 9. Decision rule

Do not mark this phase complete because code was generated or the UI looks finished. Mark it complete only when every required exit criterion has evidence. If a blocker depends on a real product decision, document it and ask one concise question; otherwise choose the safest reversible approach and record the ADR.
