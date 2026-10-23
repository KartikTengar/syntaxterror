# Phase 12 — Professional frontend and analyst workbench

**DroidTrace PS-02 implementation report**

- **Phase:** `P12`
- **Date:** 2026-10-22
- **Outcome:** **PASS**
- **Plan:** `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-12-FRONTEND_ANALYST_WORKBENCH.md`
- **Authority:** `DroidTrace_PS02_Master_Dossier_v5.md` (§11, Features 6/11/12; §16 Phase 12; §23–25) — **absent from the repository**, as it was for Phase 11; the plan and the verified Phase 02–11 contracts were used instead, and the substitution is recorded in §9.

---

## 1. What was built

A forensic analyst workbench: fifteen routes over a real, tokenised design system, a typed API client, a server-side credential boundary, and the honest states that a forensic interface has to have.

| | |
|---|---|
| **Routes** | 15 (`/`, `/sign-in`, `/cases`, `/cases/new`, `/cases/{id}` and 9 case sections, `/health`) plus 2 server routes (the proxy and the session). |
| **Design system** | 12 semantic token groups in `frontend/src/styles/tokens.css`, projected into Tailwind; 12 primitives and 8 forensic components. |
| **API client** | Typed models for 26 response schemas, a transport that never holds a credential, an error taxonomy of 9 predicates, and 20 React Query hooks. |
| **Frontend tests** | **91 tests in 10 files** (Vitest + Testing Library + `axe-core`). |
| **Integration** | **25 checks** over the real frontend server against the real API; **11 security checks** that must fail to attack. |
| **Backend delta** | One new endpoint, `GET /api/v1/session` (10 tests), plus a configuration property for the engine catalogue. |
| **Documentation** | 5 new documents under `docs/frontend/`, ADR-015, and this report. |

---

## 2. The screens

Every screen reads its state from the API. The full inventory, with the endpoints each one reads, is in [`docs/frontend/PAGES.md`](../frontend/PAGES.md).

| Route | What it is | State |
|---|---|---|
| `/` | The dashboard: the cases you can reach, the jobs in flight, the outcome vocabulary, the service health. Every count names its source; a count the API cannot supply reads "Unavailable". | **Complete** |
| `/sign-in` | The API key is checked by the server and kept there; the browser receives an opaque cookie. | **Complete** |
| `/cases` | The server's listing, with the server's total, server-side pagination, the archived cases, and a page filter that says out loud that it narrows the loaded page only. | **Complete** |
| `/cases/new` | The API's own validation, with the API's field errors attached to the fields the API named. | **Complete** |
| `/cases/{id}` | The workspace: the priority, the opacity and the coverage side by side, the artifacts and the runs. | **Complete** |
| `/cases/{id}/artifacts` | The upload with a real progress signal, the digest the API returned, the server-side integrity verification, the download. | **Complete** |
| `/cases/{id}/analysis` | Start a run against the deployment's own engine catalogue; watch the persisted state; cancel with a confirmation; retry with a reason. | **Complete** |
| `/cases/{id}/findings` | The dense table with the server's filters and pagination; the detail panel with the observation, the evidence, the caveats; the disposition, recorded beside the finding. | **Complete** |
| `/cases/{id}/coverage` | The coverage matrix, the opacity, the priority and what the priority is made of. | **Complete** |
| `/cases/{id}/graph` | The relationships as a table, with the type, the match method, the observations and — always — what the relationship does *not* establish. | **Complete** |
| `/cases/{id}/compare` | The comparison matrix, with the API's own delta states. | **Complete** |
| `/cases/{id}/traces` | The timeline, with the origin of every event and its limitations. | **Complete** |
| `/cases/{id}/provenance` | The lineage, the integrity verification and the recorded history. | **Complete** |
| `/cases/{id}/reports` | The page states that report generation belongs to Phase 13 and offers no control that pretends otherwise. | **Honest unavailable** |
| `/health` | The API's health and the engines' availability, kept apart, with nothing invented. | **Complete** |

### The two that are not "complete", and why

* **Reports.** The API has no report-generation endpoint; that is Phase 13. The page says so, points at the three exports that do exist (the artifact, the recorded findings, the trail), and offers no button that produces a placeholder document.
* **The trace viewer's live capture.** Phase 08's live ADB/Frida capture is not verified in this release, so there is no live session to show. The interface offers no "live" badge for anything.

---

## 3. The backend delta

One endpoint was added, because the frontend could not be honest without it.

### `GET /api/v1/session`

It answers one question — *who does the API think I am?* — and reports the key's name, the roles the deployment granted it, the authentication method, the permitted actions (as **advisory** hints), whether this is a local or a hosted deployment, the deployment's upload limit, and the engine catalogue.

It discloses nothing about any other principal: the caller learns about itself, and the caller already knows which key it presented. It grants nothing: a client that ignores the endpoint loses nothing but convenience.

**Why it was needed.** Without it, the interface would have had to invent an identity — a display name, an avatar, a role — for a model in which the identity *is* an API key. That is the one thing this project must not do.

**A second configuration property**, `ANALYSIS_ENGINE_CATALOGUE` (`name=version` entries), publishes the engines a deployment can actually run with the version it runs them at. The wider `ANALYSIS_ENGINES` allow-list is unchanged; an engine that is in the allow-list but not in the catalogue is declared and answers `unsupported_capability`. The interface now offers the catalogue and *names* the rest, with that reason.

**Tests:** `backend/tests/test_session_endpoint.py` — 10 tests, covering the analyst, the viewer, the administrator, the unnamed key (the F33 rule: analyst, never administrator), the local principal, the hosted deployment without a credential, the refused credential, the disclosure boundary, the upload limit and the catalogue.

**Contract:** republished — **65 paths, 71 operations** (was 64/70). `scripts/generate_api_contract.py --check` is in sync.

---

## 4. The design system

The tokens, the catalogue and the twelve rules the interface obeys are in [`docs/frontend/DESIGN_SYSTEM.md`](../frontend/DESIGN_SYSTEM.md).

* **Light-first, neutral, dense.** White and near-white surfaces, a charcoal navigation rail, one cool accent, a 30 px row height, thin borders, 2–4 px rounding.
* **Twelve token groups**, projected from `tokens.css` into Tailwind. A component never writes a colour.
* **IBM Plex Sans and Mono when the workstation has them**, then the system stack. Nothing is fetched: an air-gapped deployment (ADR-007) must not fail on a font request.
* **Word before colour.** Every severity, status and provenance badge carries a word; the colour reinforces it.
* **The three outputs are never merged** (ADR-013): the priority, the opacity and the coverage are three panels with three meanings, and a value that was not computed says "Not computed", never zero.

### The contrast, computed

`npm run contrast:check` computes the WCAG 2.2 ratio of **34 painted pairs** in both themes. **0 failures.** Four pairs failed on the first pass (the subtle text, the dark destructive, the dark accent tint and the control boundary) and were corrected **in the token file**, not worked around in the components.

---

## 5. The credential boundary

Recorded as **ADR-015**.

The browser holds no API key. The frontend is a server-side proxy; the browser holds an opaque session identifier in an httpOnly, `SameSite=Strict`, `Secure` cookie; the key stays on the server.

| Property | How it is enforced | How it is verified |
|---|---|---|
| No credential in the public bundle | The key is read from a server-side variable; `NEXT_PUBLIC_*` is never a credential | The integration test scans every served asset; the probe does the same |
| A browser-supplied credential is ignored | The proxy drops `cookie`, `authorization`, `x-api-key` and `host` | 3 proxy tests + 1 probe check |
| The proxy is not an open relay | A fixed upstream, an allow-list, and a path-segment rule that refuses a colon | 2 proxy tests + 3 probe checks |
| A cross-origin write is refused | The `Origin` of a state-changing request is checked | 1 proxy test + 1 probe check |
| The identity is observed | `GET /api/v1/session` | The workflow test checks that the identity is a key and not a person |
| The frontend is not an authorization boundary | Every action is authorized by the API | The probe checks that another case is "not found" |

---

## 6. The verification

### 6.1 The gates

| Gate | Command | Result |
|---|---|---|
| Backend tests | `pytest backend/tests` | **795 passed, 8 skipped** |
| Worker tests | `pytest worker/tests` | **155 passed, 1 skipped** |
| Frontend tests | `npm --prefix frontend run test` | **91 passed** (10 files) |
| Backend types | `mypy backend/src` | **no issues in 70 files** |
| Worker types | `mypy --config-file worker/mypy.ini worker/src` | **30 errors in 14 files** — the pre-existing Phase 04–08 debt, unchanged |
| Python lint | `ruff check` over the backend, the worker and the shared contracts | **all checks passed** |
| Python format | `ruff format --check` | **204 files already formatted** |
| Frontend types | `tsc --noEmit` | **clean** (strict, `noUncheckedIndexedAccess`, `noPropertyAccessFromIndexSignature`) |
| Frontend lint | `next lint` | **no warnings or errors** |
| Frontend format | `prettier --check` | **clean** |
| Production build | `next build` | **succeeded** — 15 routes, 87 kB of shared JavaScript |
| API contract | `generate_api_contract.py --check` | **in sync** — 65 paths, 71 operations |
| Evidence contract | `generate_evidence_contract.py --check` | **in sync** |
| Client ↔ contract | `npm run contract:check` | **26 models compared, 0 disagreements** |
| Contrast | `npm run contrast:check` | **34 pairs, 0 failures** |
| Accessibility | `vitest run src/test/accessibility.test.tsx` | **7 tests, 0 axe violations** |
| Migrations | `alembic upgrade head → downgrade base → upgrade head` | **clean** — 4 append-only triggers present, `cases.created_by` present |

### 6.2 The workflow, against the running stack

`tests/integration/frontend_workflow.py` — **25 checks, all passing** — drives the real frontend server against the real API over HTTP:

sign in → the cookie is httpOnly and `SameSite=Strict` → the answer does not contain the key → the identity comes from the API and is a key → the deployment publishes its limits → **create a case** → read it back → it appears in the server's listing → **upload a synthetic APK** → the digest the API returns equals the digest of the bytes that were sent → **verify the integrity** through the API → **submit an analysis** → read the persisted state → it is one of the documented states → read the findings → read the analysis surface → an uncomputed priority is `null`, not zero → **the served bundle contains no API key** → an unauthenticated request is refused → a case that does not exist is "not found" with the API's own envelope → the case survives the whole workflow.

Run in both arrangements: with a deployment key (25/25) and as a hosted deployment (25/25).

### 6.3 The security probe

`tests/integration/frontend_security_probe.py` — **11 checks, all passing**, i.e. every attack failed:

the credential is not in the bundle (14 assets scanned) · a traversal is refused · an encoded traversal is refused · a request that looks like an address is refused · a browser-supplied key creates no session · a cross-origin write is refused · a forged session is refused · another principal's case is "not found" · the sign-in answer does not contain the key · the error envelope carries no stack trace and no path.

### 6.4 The component tests

91 tests. The ones that carry the design's weight:

* a succeeded engine and a failed one do not look alike; an unknown severity is not turned into a known one; a confidence that was not reported says so;
* the dashboard shows the API's counts and names their source; a metric that cannot be fetched reads "Unavailable", not "0"; nothing that has run is not called clean;
* a case is not announced before the API confirms it; the API's field error is attached to the field the API named;
* a rejection without a reason is not sent — the API would refuse it, and the interface says so first;
* the proxy forwards the session's key and not the browser's; the cookie is not forwarded; a traversal and an address-shaped path are refused; an unreachable API is a service failure and not an empty result;
* the sign-in key is sent once, is never kept in the browser and never appears in a URL.

---

## 7. The acceptance gate

Each row marked with the evidence that decided it.

| Requirement | Verdict | Evidence |
|---|---|---|
| **Design system** | **PASS** | 12 token groups, 20 components, `docs/frontend/DESIGN_SYSTEM.md`; 34 contrast pairs computed and passing |
| **Real dashboard** | **PASS** | `src/app/page.tsx`; 8 tests; every count names its source; "Unavailable" instead of a zero |
| **Case workflow** | **PASS** | `/cases`, `/cases/new`, `/cases/{id}`; 13 + 7 tests; the workflow test creates and reads back a real case |
| **Artifact upload** | **PASS** | `artifacts/page.tsx`; the API's digest is shown only after the API returned it; the server verifies the integrity; the workflow test uploads and verifies |
| **Analysis lifecycle** | **PASS** | `analysis/page.tsx`; submit, poll, cancel with a confirmation, retry with a reason; the workflow test submits and reads the persisted state |
| **Findings explorer** | **PASS** | `findings/page.tsx`; 11 tests; the server's filters and pagination; the detail shows the evidence; the disposition goes to the server |
| **Engine/coverage view** | **PASS** | `coverage/page.tsx`; the coverage matrix names the module that did not run; a failed engine is never green |
| **Graph** | **PASS** | `graph/page.tsx`; the relationship's type, method, observations and caveats; "what this does not establish" is always present |
| **Comparison** | **PASS** | `compare/page.tsx`; the API's own delta states; a missing value reads "Not compared" |
| **Dynamic timeline** | **PASS** | `traces/page.tsx`; every event keeps its origin; no live badge, because there is no live capture |
| **Provenance/integrity** | **PASS** | `provenance/page.tsx`; the verification is the API's answer; the trail is described as what it is |
| **Reports/exports** | **PASS (honest unavailable)** | `reports/page.tsx` states that generation is Phase 13 and offers no placeholder control |
| **Health** | **PASS** | `health/page.tsx`; the API's state and the engines' availability are separate; nothing is invented |
| **API consistency** | **PASS** | 26 models compared with the published contract; 0 disagreements; the check found and fixed 5 real drifts |
| **Authentication safety** | **PASS** | ADR-015; 9 proxy tests + 6 sign-in tests + 11 probe checks; the bundle scan finds no key |
| **Responsive design** | **PASS** | The rail collapses below `md`; the tables scroll inside their own container; the pages are a single column on a narrow screen |
| **Accessibility** | **PASS** | 0 axe violations on 4 pages; 34 contrast pairs computed; the keyboard, the focus and the semantics are checked by test and by reading — `docs/frontend/ACCESSIBILITY.md` §3 lists what was **not** verified |
| **UI truthfulness** | **PASS** | The 12 rules in the design system; the tests that pin them; no dead control exists |
| **Persistence** | **PASS** | The workflow test reads everything back after the writes; the case survives the whole path |
| **Test quality** | **PASS** | 91 component tests + 25 workflow checks + 11 probe checks; no assertion or threshold was weakened |
| **Documentation** | **PASS** | 5 documents under `docs/frontend/`, ADR-015, this report, `FEATURE_STATUS.md`, the traceability matrix, the plan's checklist |

**No requirement was failed. One is an explicit "not available yet" (reports), and that is the required behaviour rather than a gap.**

---

## 8. The known limitations

These are the honest boundaries of what was delivered.

### 8.1 Architectural

1. **The session store is in-process.** A deployment with several frontend instances needs a shared store, and a session does not survive a restart. The API key remains the durable credential. This is the same class of limitation as the API's process-local rate limits, and it is stated rather than hidden.
2. **The frontend is a new component in the trust chain.** It can read every case the key can reach. It holds exactly one credential and forwards exactly the request the browser made; its own security probe runs against it.
3. **A deployment key means every request is made with it.** The frontend is then only as private as the machine it runs on. The integration test reports which arrangement it ran under.
4. **The frontend must be in step with the API.** It needs `GET /api/v1/session`; an older API answers 404 and the sign-in says so explicitly rather than failing vaguely.

### 8.2 Functional

5. **No browser end-to-end suite.** The repository has no browser automation and the environment could not install one. The workflow test drives the real servers over HTTP; the component tests drive the real components in jsdom. A Playwright pass is the natural next step.
6. **No screen-reader pass.** The ARIA is correct by construction and axe accepts it, but nobody has *listened* to the interface with VoiceOver or NVDA. `docs/frontend/ACCESSIBILITY.md` §3 says so.
7. **No rendered-appearance review.** No screenshot comparison and no human judgement of the look. The layout rules and the token table are the evidence.
8. **The live capture is not verified.** Phase 08's ADB/Frida capture remains unverified, so the trace view shows only what the API recorded.
9. **Report generation is Phase 13**, and the page says so.
10. **No client-side search over the cases.** The API lists cases without a search parameter; the interface offers a page filter and says exactly what it narrows.
11. **The graph is a table, not a drawing.** Deliberate: the type, the method, the observations and the caveats are text, and the table is the accessible alternative. The prompt's "functional graph view **or** a usable graph table/list with detail panel" is satisfied by the second.
12. **The engine catalogue is a deployment setting.** A deployment that runs an engine the catalogue does not name will not offer it in the interface, even though the API's allow-list accepts it.

### 8.3 What the interface will not do, by design

It does not compute a score, an opacity or a coverage · it does not write a finding, an artifact, a provenance record, a graph edge or an audit event · it does not execute an APK · it does not decide whether an operation is permitted · it does not offer a report control · it does not show a metric the endpoint cannot supply.

---

## 9. The honest notes on how this phase was executed

1. **The master dossier is absent.** `DroidTrace_PS02_Master_Dossier_v5.md` is not in the repository, and neither is `DroidTrace_Feature_Reuse_and_Technology_Research_2026-10-20.md`. The detailed Phase 12 plan and the verified Phase 02–11 contracts were the authority. The plan's goals, deliverables and exit gate were implemented as written; the dossier's §11 and Features 6/11/12 could not be consulted.
2. **The models were specified by an automated review of the architecture**, not by the requested "MiMo V2.6 Flash" and "Nemotron 3 Ultra". The agent runtime for this task exposes a single model and no subagent channel (`task` returns "Cannot connect to API"), so **no independent second reviewer was available**. The security review was therefore performed as an **executable probe** against the running system — which is stronger evidence than a reading, but it is not an independent pair of eyes, and it is recorded as such.
3. **The second review found real defects, and they were fixed.** The probe found a path-shaped request that the proxy would forward, a control boundary below the 3:1 non-text contrast, a subtle text colour at 4.47:1, and a dark destructive pair below 4.5:1. The path rule was tightened, the tokens were corrected, and the checks are now permanent (`contract:check`, `contrast:check`, the proxy tests, the probe).
4. **The contract check found five drifts** between the hand-written models and the published contract (`Finding.job_id`, `GraphSnapshot.created_at`/`created_by`, `Comparison.created_by`, `TimelineResponse.schema_version`). They were corrected, and the static check that found them is now part of the gates.
5. **The superseded direct-to-API client was removed.** `frontend/src/lib/evidence-api.ts` pointed the browser straight at the API through `NEXT_PUBLIC_API_URL`. Nothing imported it any more, and leaving it would have left a path around the credential boundary. It is deleted.

---

## 10. The handoff to Phase 13

Phase 13 has the canonical report model, the evidence package and the evidence-grounded AI brief. What this phase leaves ready:

| Ready | Where |
|---|---|
| The report **inputs** are persisted, addressed and authorized | `GET /api/v1/analysis/jobs/{id}/findings`, `/api/v1/scoring/cases/{id}`, `/api/v1/graph/cases/{id}`, `/api/v1/comparisons/{id}`, `/api/v1/cases/{id}/activity` |
| The report **output** has a home in the interface | `/cases/{id}/reports` — the page exists, states the absence, and lists the three exports that do exist |
| The findings carry their **evidence links** | `EvidenceRef` (type, identifier, location, raw output digest) and `source_location` |
| The provenance carries the **digests** a report must cite | `Artifact.sha256`, `raw_output_sha256`, `input_digest`, `policy_digest` |
| The dispositions are a **versioned history** beside the findings | `GET /api/v1/analysis/jobs/{id}/dispositions` |
| The credential boundary is in place | ADR-015; a report service behind the proxy inherits it for free |

**What Phase 13 must not break:** the report may not be generated in the browser, may not restate a finding in a way that changes it, may not present an inference as an observation, and may not attach a digest it did not receive from the API. ADR-010 (AI grounding) and ADR-013 (three separate values) apply to the report exactly as they apply to the interface.

---

## 11. The file list

### New — frontend

```
frontend/src/styles/tokens.css                       the design tokens
frontend/src/components/providers.tsx                 the query client
frontend/src/components/shell/app-shell.tsx           the rail, the breadcrumb, the identity
frontend/src/components/shell/case-workspace.tsx      the header of a case
frontend/src/components/shell/case-tabs.tsx           the sections of a case
frontend/src/components/forensic/*.tsx                the forensic component catalogue
frontend/src/components/ui/{button,badge,card,input,label,table,dialog,select}.tsx
frontend/src/lib/api/{types,client,errors,endpoints,hooks,vocabulary}.ts
frontend/src/lib/server/{session,upstream}.ts        the credential boundary
frontend/src/app/api/v1/[...path]/route.ts            the proxy
frontend/src/app/api/session/route.ts                 sign in, sign out, the identity
frontend/src/app/{page.tsx,sign-in,health,cases/**}   the fifteen routes
frontend/src/test/{utils,navigation-mock,setup}.tsx   the harness
frontend/scripts/check-contract.mjs                  the client ↔ contract check
frontend/scripts/check-contrast.mjs                  the WCAG ratio check
```

### New — backend, tests, docs

```
backend/src/droidtrace/api/v1/session.py             GET /api/v1/session
backend/src/droidtrace/core/config.py                ANALYSIS_ENGINE_CATALOGUE
backend/tests/test_session_endpoint.py               10 tests
tests/integration/frontend_workflow.py               25 checks
tests/integration/frontend_security_probe.py         11 checks
docs/frontend/{DESIGN_SYSTEM,ACCESSIBILITY,PAGES,API_CLIENT_AND_AUTH,TESTING}.md
docs/decisions/ADR-015-frontend-credential-boundary.md
docs/reports/PHASE-12-REPORT.md                      this report
```

### Changed

```
frontend/src/app/layout.tsx                          the shell and the providers
frontend/src/app/page.tsx                            the dashboard, rewritten
frontend/src/app/cases/{page.tsx,new/page.tsx}       new
frontend/src/app/cases/[caseId]/{page.tsx,layout.tsx}
frontend/src/app/cases/[caseId]/{artifacts,analysis,findings,coverage,graph,compare,traces,provenance,reports}/page.tsx
frontend/src/app/cases/[caseId]/evidence/            removed — superseded by the workspace
frontend/src/lib/evidence-api.ts                     removed — it bypassed the credential boundary
frontend/tailwind.config.ts                          the token projection
frontend/src/styles/globals.css                      the base styles
frontend/package.json                                the new dependencies and scripts
shared/api-contracts/openapi-v1.json                 republished: 65 paths, 71 operations
infra/.env.example                                   ANALYSIS_ENGINE_CATALOGUE
```

---

## 12. The exit-gate table

The plan's §5 checklist.

| # | Item | Verdict | Evidence |
|---|---|---|---|
| 1 | A user can complete the core workflow with keyboard and mouse. | **PASS** | The workflow test completes the whole path against the running stack (25/25); every control is a real element with a visible focus ring; the keyboard path is audited in `docs/frontend/ACCESSIBILITY.md` §2 |
| 2 | No dead or misleading controls; disabled features state why. | **PASS** | Every control maps to an API call (`docs/frontend/PAGES.md`); the reports page explains the absence instead of offering a placeholder; the audit finds no control without a reachable action |
| 3 | Production views contain no fake metrics or mock findings. | **PASS** | Every figure comes from an API response and names its source; the dashboard shows "Unavailable" rather than a zero; the tests pin this |
| 4 | Partial/failed/offline/unauthorized states visibly differ from clean/succeeded. | **PASS** | Thirteen distinct states in `state-panel.tsx`; the tests assert that an empty result is not an alert and that a failure is |
| 5 | All relevant finding/graph data deep-links to source evidence. | **PASS** | `?job=…&finding=…` and `?edge=…`; the finding detail shows the evidence excerpts, the rule, the location and the raw output's digest; the relationship detail shows the observations |
| 6 | Frontend state agrees with the API/job state; errors are recoverable where safe. | **PASS** | The workflow test reads every record back after the write; a mutation is never applied locally; a failure offers a retry only when the API says the failure is retryable |

**The phase is complete.**
