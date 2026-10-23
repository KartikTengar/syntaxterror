# The pages of the analyst workbench

**Phase 12 deliverable — the page inventory, what each screen reads, and what each screen can do.**

Every route below is a real route of the frontend, and every one of them reads its state from the DroidTrace API. The column "Reads" names the endpoints; the column "Can do" names the operations that are backed by a real API call. A control that is not backed by a call does not exist.

---

## 1. The routes

| Route | Screen | Reads | Can do |
|---|---|---|---|
| `/sign-in` | Sign in | `GET /api/v1/session` | Present an API key; end the session. The key is checked by the server and kept there. |
| `/` | Dashboard | `/api/v1/cases`, `/api/v1/analysis/jobs`, `/api/v1/analysis/queue`, `/api/v1/health` | Open a case; open the case list; create a case; open the health page. |
| `/cases` | Case list | `GET /api/v1/cases` | Filter the loaded page; include the archived cases; page with the server; open a case; create a case. |
| `/cases/new` | New case | — | Create a case with the API's own validation. |
| `/cases/{caseId}` | Case overview | `/api/v1/scoring/cases/{id}`, `/api/v1/artifacts`, `/api/v1/analysis/jobs` | Open every section of the case. |
| `/cases/{caseId}/artifacts` | Artifacts | `/api/v1/artifacts` | Upload an artifact (with a real progress signal); verify the integrity; download the stored bytes. |
| `/cases/{caseId}/analysis` | Analysis | `/api/v1/analysis/jobs`, `/api/v1/analysis/jobs/{id}` | Start an analysis against the deployment's engine catalogue; watch the persisted state; cancel a run; retry a failed one. |
| `/cases/{caseId}/findings` | Findings | `/api/v1/analysis/jobs/{id}/findings`, `/finding-groups`, `/dispositions` | Filter by engine and severity (server-side); page (server-side); open a finding's evidence; record a disposition. |
| `/cases/{caseId}/coverage` | Coverage | `/api/v1/scoring/cases/{id}`, `/scores/{id}/contributions` | Read the coverage matrix, the opacity, the priority and what the priority is made of. |
| `/cases/{caseId}/graph` | Evidence graph | `/api/v1/graph/cases/{id}`, `/graph/edges/{id}/evidence` | Filter by relationship type; open a relationship and read its observations and its caveats. |
| `/cases/{caseId}/compare` | Comparison | `/api/v1/comparisons/`, `/comparisons/{id}` | Choose a comparison; read the categories and the deltas. |
| `/cases/{caseId}/traces` | Dynamic traces | `/api/v1/graph/cases/{id}/timeline` | Read the timeline and each event's origin and limitations. |
| `/cases/{caseId}/provenance` | Provenance | `/api/v1/artifacts`, `/api/v1/cases/{id}/activity` | Verify an integrity; download a stored artifact; read the recorded history. |
| `/cases/{caseId}/reports` | Reports | — | Nothing. The page states that report generation belongs to Phase 13 and points at the exports that do exist. |
| `/health` | System health | `/api/v1/health`, `/api/v1/analysis/queue`, `/api/v1/analysis/workers` | Read the health of the API and of the engines. |
| `/api/v1/[...path]` | The proxy | — | Not a page: the server-side transport between the browser and the API. |
| `/api/session` | The session | `GET /api/v1/session` | Sign in, sign out, read the identity. |

---

## 2. The states every screen can be in

The thirteen states are implemented once, in `components/forensic/state-panel.tsx`, and every screen uses them.

| State | What it means | What it offers |
|---|---|---|
| `loading` | The request is in flight. | Nothing; the panel is polite. |
| `empty` | The API answered and there is nothing. | The way forward, if there is one. |
| `error` | The operation failed. | A retry, **only** when the API said the failure is retryable. |
| `partial` | Some of the answer is there and some of it is not. | The context that says what is missing. |
| `offline` | The request did not reach the API. | A retry. It is never shown as a failed *operation*. |
| `unauthorized` | The caller may not do this. | The way to authenticate, or the way back. |
| `not_found` | The object does not exist, or it belongs to another case. | The way back to the list. |
| `unavailable` | The thing has not been computed or does not exist. | The reason it has not. |
| `not_implemented` | The feature belongs to a later phase. | The reason, and what does exist. |
| `stale` | The data is older than the analyst thinks. | Its age. |

---

## 3. The findings explorer in detail

It is the analyst's main working surface, so it is described in full.

**The table** shows, for every finding: the title and the rule id, the severity and the confidence (or that the confidence was not reported), the engine and its version, the evidence classification and the evidence strength, and the analyst's disposition.

**The filters** — the run, the engine and the severity — are sent to the API. The total under the table is the count of the *matching* findings, computed by the API.

**The detail panel** shows: what the engine observed, the rule and its version, the issue key, the confidence or that it was not reported, the source artifact's digest, the source location or the reason there is none, the supporting evidence excerpts with their identifiers and locations, the remediation when the engine recorded one, the raw output's digest, the contract and normalizer versions, and the disposition history.

**The triage action** records the analyst's conclusion *beside* the finding. The finding is never rewritten. A rejection or an acceptance has to be justified, and the interface refuses to send it without a reason — the API would refuse it anyway.

**The deep link.** The run and the selected finding live in the URL (`?job=…&finding=…`), so a finding can be bookmarked, sent to a colleague and reloaded.

---

## 4. What the interface deliberately does not do

| It does not | Why |
|---|---|
| Compute a triage priority, an opacity or a coverage | The score is the API's. The interface would have to reproduce the policy, the caps, the corroboration factors and the normalizer version — and would get them wrong. |
| Write a finding, an artifact, a provenance record, a graph edge or an audit event | The canonical state is the backend's. The interface records a *disposition*, which the API stores beside the finding. |
| Execute an APK, or analyse anything in the browser | The API and the worker do that, in a sandbox, with the raw evidence preserved. |
| Decide whether an operation is permitted | The API decides. The interface offers a control; the API refuses it if it must, and the refusal is shown. |
| Offer a report control | There is no report endpoint. A button that produced a placeholder document would be the worst outcome available. |
| Show a "live" badge on a trace | Phase 08's live capture is not verified in this release, and there is no live session to badge. |
| Show a metric the endpoint cannot supply | The dashboard shows "Unavailable" rather than a zero. |
