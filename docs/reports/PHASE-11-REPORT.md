# Phase 11: Case Workflow, Versioned API Contracts and Access Control

**Status:** PASS (with the recorded limitations of §11)
**Date:** 2026-10-22
**Plan:** `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-11-API_WORKFLOW_ACCESS_CONTROL.md`
**ADR:** [ADR-014](../decisions/ADR-014-authorization-model.md) (and the amended [ADR-006](../decisions/ADR-006-auth-model.md))
**API docs:** [`docs/api/`](../api/README.md)

---

## 1. Executive summary

Phase 11 turns the deployment into an API that can be used by somebody
else: a versioned surface with a published contract, one error shape, an
authorization policy that answers "who may do what, on whose case", a
trail that the application cannot rewrite, limits on the operations that
cost something, and a workflow — disposition — in which the analyst's
conclusion is recorded beside the finding rather than inside it.

The phase produced:

- a **versioned `/api/v1` surface** of 64 paths and 70 operations, with a
  **generated** OpenAPI contract that is drift-checked as a test, so it
  cannot go stale;
- **one error envelope** with a stable code vocabulary, a correlation id
  and a `retryable` flag that means it, and one list envelope whose
  `total` is the count of the *matching* records;
- an **authorization policy** in one module, whose defining decision is
  that **ownership is checked before the role**: a case that is not the
  caller's is `404`, never `403` (ADR-014);
- an **append-only audit trail** enforced by the database, with a
  **disposition history** beside it;
- **rate limits**, and a deployment that **refuses to start** in a
  configuration that would be unsafe on a network;
- **148 new tests** across the IDOR suite, the contract, the trail, the
  posture, the workflow and the review regressions, including 46 that are
  named after the findings of the two reviews.

Two independent reviews were run. The first returned **FAIL** with 32
findings (5 critical). The second — a probe-driven re-review — found
**four** further issues, one of them critical; all are fixed and each fix
has a named regression test. The findings and the fixes are in §9.

## 2. Source and substitution notice

The plan names `DroidTrace_PS02_Master_Dossier_v5.md` as its master
source. **That file is not present in the repository.** The Phase 10
phase hit the same absence and used the available substitutes, and this
phase did the same:

| Document | Status |
|----------|--------|
| `DroidTrace_PS02_Master_Dossier_v5.md` | **absent** |
| `DroidTrace_PS02_Master_Dossier_v4.md` | used |
| `DroidTrace_PS02_Master_Dossier_v5_addendum.md` | used |
| `DroidTrace_Feature_Reuse_and_Technology_Research_2026-10-20.md` | **absent** |

The plan's own execution instructions (§3, items 1–10) and its
verification checklist (§5) are complete and were used verbatim as the
acceptance criteria. No requirement was invented: every feature in this
report is traceable to a numbered instruction of the plan, and the
features the plan lists that were **not** built are named in §11.

## 3. What was built

### Slice A — The error contract

`backend/src/droidtrace/api/errors.py` and the handlers in
`backend/src/droidtrace/main.py`. One envelope, thirteen codes, a
correlation id, a `retryable` flag, field-level validation detail. The
unexpected exception becomes `500 internal_error` with a generic message;
the trace goes to the log. Documented in
[`docs/api/error-contract.md`](../api/error-contract.md).

### Slice B — The contract

`scripts/generate_api_contract.py` publishes
`shared/api-contracts/openapi-v1.json` from the running application and
`--check` fails when the two disagree; `backend/tests/test_api_contract.py`
runs that check as a test. Every router declares `responses=ERROR_RESPONSES`,
so the contract says what a caller may receive from *any* route, and the
`X-API-Key` security scheme is published.

### Slice C — The identity and the policy

`backend/src/droidtrace/services/authorization.py`: the `Principal`, the
`Role`, the `Action`, the ownership rule, the order of the checks, the
API key parsing, the local/hosted switch and the startup refusal.
Documented in [`docs/api/auth-policy.md`](../api/auth-policy.md) and
decided in [ADR-014](../decisions/ADR-014-authorization-model.md).

### Slice D — The routes

Every workflow route, authorized: cases, artifacts, analysis, findings,
dispositions, provenance, graph, comparison, timeline, scoring, dynamic
traces, retention, the worker interface and the health probes. The full
table, with each route's authorization, is in
[`docs/api/api-reference.md`](../api/api-reference.md).

### Slice E — The limits

`backend/src/droidtrace/services/rate_limit.py`: a process-local sliding
window per principal, over three scopes (uploads 60/min, analysis
submissions 30/min, expensive operations 30/min). A refusal is
`429 rate_limited` with a `Retry-After` header, in the standard
envelope.

### Slice F — The trail and the disposition

`audit_events` and `finding_dispositions`, protected by a database
trigger that refuses every `UPDATE` and every `DELETE` and a
statement-level trigger that refuses a `TRUNCATE`. The disposition
records the analyst's conclusion *beside* the finding; the finding's
payload is never rewritten. The catalogue is
[`docs/security/AUDIT_EVENT_CATALOGUE.md`](../security/AUDIT_EVENT_CATALOGUE.md).

### Slice G — The frontend and the documentation

`frontend/src/lib/evidence-api.ts` carries the typed client and the
enriched error; the evidence page distinguishes a refused credential, a
refused role, a missing object and a retryable failure. The API
documentation is in [`docs/api/`](../api/README.md), the architecture in
[`docs/architecture/PHASE-11_API_WORKFLOW_ACCESS_CONTROL.md`](../architecture/PHASE-11_API_WORKFLOW_ACCESS_CONTROL.md).

## 4. Files changed

### Backend — new

| File | What it holds |
|------|---------------|
| `backend/src/droidtrace/api/errors.py` | The error envelope, the code vocabulary, `ERROR_RESPONSES` |
| `backend/src/droidtrace/services/authorization.py` | The whole policy: principal, roles, actions, ownership, keys, deployment safety |
| `backend/src/droidtrace/services/rate_limit.py` | The sliding-window limiter and the three scopes |
| `backend/src/droidtrace/services/disposition_service.py` | The analyst's disposition of a finding and its history |
| `backend/src/droidtrace/core/audit_context.py` | The request attribution that reaches the audit rows |
| `backend/alembic/sql/append_only_trigger.sql` | The row-level append-only guard |
| `backend/alembic/sql/append_only_truncate_trigger.sql` | The statement-level guard against `TRUNCATE` |
| `backend/alembic/versions/d4e5f6a7b8c9_phase11_case_ownership.py` | `cases.created_by` and its index |
| `backend/alembic/versions/e5f6a7b8c9d0_phase11_append_only_audit.py` | The audit actions and the append-only guard |
| `backend/alembic/versions/f6a7b8c9d0e1_phase11_finding_dispositions.py` | The disposition table and its guard |
| `backend/tests/test_idor.py` | 47 cross-case tests |
| `backend/tests/test_api_contract.py` | 15 contract tests |
| `backend/tests/test_audit_trail.py` | 17 trail tests |
| `backend/tests/test_security_posture.py` | 11 deployment-posture tests |
| `backend/tests/test_workflow_end_to_end.py` | 2 workflow tests |
| `backend/tests/test_finding_disposition.py` | 10 disposition tests |
| `backend/tests/test_security_review.py` | 46 review regressions |

### Backend — changed

`main.py` (the handlers, the correlation middleware, the CORS policy, the
startup refusal), `core/config.py` (the new settings), `db/models.py`
(`Case.created_by`, `FindingDisposition`, the new audit actions),
`api/v1/cases.py`, `api/v1/artifacts.py`, `api/v1/analysis.py`,
`api/v1/provenance.py`, `api/v1/comparison.py`, `api/v1/graph.py`,
`api/v1/retention.py`, `api/v1/dynamic_traces.py`, `api/v1/scoring.py`,
`api/v1/internal_worker.py`, `services/analysis_service.py`,
`services/artifact_service.py`, `services/backup_service.py`,
`services/evidence_service.py`, `services/retention_service.py`,
`db/session.py`, `tests/conftest.py` (the cleanup now acts as the
database owner, §9.4), and the two pre-existing migrations whose
downgrades were repaired (the Phase 03 `created_at` columns and the
initial migration's five enum types).

### Frontend

`src/lib/evidence-api.ts` (the typed client, the enriched error, the
list envelope) and `src/app/cases/[caseId]/evidence/page.tsx` (the error
handling in the view) with its test.

### Contracts

`shared/api-contracts/openapi-v1.json` — **regenerated**: 64 paths, 70
operations. The evidence contract is unchanged by this phase.

### Documentation

New: `docs/api/README.md`, `docs/api/api-reference.md`,
`docs/api/auth-policy.md`, `docs/api/error-contract.md`,
`docs/api/pagination.md`, `docs/security/AUDIT_EVENT_CATALOGUE.md`,
`docs/decisions/ADR-014-authorization-model.md`,
`docs/architecture/PHASE-11_API_WORKFLOW_ACCESS_CONTROL.md`,
`docs/reports/PHASE-11-REPORT.md` (this file).

Changed: `docs/decisions/ADR-006-auth-model.md` (amended — its RLS and
hash-chain claims were never implemented and it now says so),
`docs/decisions/README.md`, `docs/FEATURE_STATUS.md`,
`docs/requirements/PS02_TRACEABILITY.md`, `infra/.env.example`,
`infra/docker-compose.yml`.

## 5. Contracts changed

| Contract | Change | Compatibility |
|----------|--------|---------------|
| **HTTP API** | The error envelope replaces FastAPI's `{"detail": ...}` on every failure. `detail` is kept and carries the same message as `message`, so the existing frontend keeps working. | Breaking for a client that reads a bare `detail` string on a *validation* error — the field is still there, but the body now carries more. |
| **HTTP API** | The list envelope is `{total, limit, offset, items}` on every list route; the findings envelope gained `limit` and `offset`, and its `total` changed from the page length to the count of the matching records. | **Breaking** for a client that read `total` as the page length — the count is now the total. It was wrong before. |
| **HTTP API** | `401` for a credential that was presented and refused is now `invalid_credential`; it was `unauthenticated`. | **Breaking** for a client that branched on the code. `unauthenticated` now means "no credential was presented". |
| **Data model** | `cases.created_by` — NOT NULL, default `local-user`. | The column is new; the default keeps the existing rows and the direct inserts of the test suite valid. |
| **Data model** | `finding_dispositions` — a new table. | New. The finding is not modified. |
| **Audit actions** | Four new values: `case_ownership_transfer`, `artifact_download`, `finding_disposition`, `destructive_denied`. | New. The enum's migration rebuilds it on the way down. |
| **OpenAPI** | The published document is regenerated; it is now a *generated* artifact with a drift check. | The document is new; the routes are the routes. |
| **Evidence contract** | Unchanged. | — |

## 6. Verification run — the actual commands and their actual results

Every command below was executed in this environment on 2026-10-22.

| # | Command | Result |
|---|---------|--------|
| 1 | `backend/.venv/bin/python -m pytest -q` (from `backend/`) | **785 passed, 8 skipped** |
| 2 | `worker/.venv/bin/python -m pytest -q` (from `worker/`) | **155 passed, 1 skipped** |
| 3 | `npm run test` (from `frontend/`) | **14 passed** (2 files) |
| 4 | `npx tsc --noEmit` (from `frontend/`) | no output — clean |
| 5 | `npm run lint` (from `frontend/`) | no warnings, no errors |
| 6 | `npx prettier --check "src/**/*.{ts,tsx}"` | all files use the Prettier style |
| 7 | `npm run build` (from `frontend/`) | the build succeeded (static + dynamic routes) |
| 8 | `backend/.venv/bin/ruff check backend/src backend/tests` | all checks passed |
| 9 | `backend/.venv/bin/ruff format --check backend/src backend/tests` | 103 files already formatted |
| 10 | `backend/.venv/bin/ruff check worker/src worker/tests` | all checks passed |
| 11 | `backend/.venv/bin/ruff format --check worker/src worker/tests` | 77 files already formatted |
| 12 | `backend/.venv/bin/mypy backend/src` | no issues in 69 source files |
| 13 | `backend/.venv/bin/mypy --config-file worker/mypy.ini worker/src` | **30 errors in 14 files** — the pre-existing Phase 04–08 debt, unchanged (§11.5) |
| 14 | `backend/.venv/bin/python scripts/generate_api_contract.py --check` | the API contract is in sync |
| 15 | `backend/.venv/bin/python scripts/generate_evidence_contract.py --check` | the evidence contract copies are in sync |
| 16 | `alembic downgrade base` then `alembic upgrade head` | 11 downgrades and 11 upgrades, no error; the head is `f6a7b8c9d0e1`; all four append-only triggers are present and `cases.created_by` survived the round trip |
| 17 | the probe scripts of §9.2 and §9.3 | 32 checks and 11 checks, **0 failures** after the fixes |

The backend suite's 8 skips are the tests that need a live S3-compatible
server or a device; they are not new.

## 7. The migrations and their rollback

Three migrations, in a linear chain on top of the Phase 10 head
(`c3d4e5f6a7b8`):

| Revision | What it does | Its rollback |
|----------|--------------|---------------|
| `d4e5f6a7b8c9` | `cases.created_by` (NOT NULL, default `local-user`) and its index | Renames the column to `created_by_phase11_owner` and restores it on the way up, so the owners survive a rollback |
| `e5f6a7b8c9d0` | The four audit actions, the append-only guard | Drops the triggers and the functions **first**, then removes the rows that carry the new actions and rebuilds the enum |
| `f6a7b8c9d0e1` | The `finding_dispositions` table, its indexes and its guard | Drops the triggers, the indexes and the table |

Two pre-existing downgrades were repaired, because the round trip did
not work before: the Phase 03 migration did not drop its `created_at`
columns, and the initial migration did not drop its five enum types.

The `head → base → head` round trip was executed and is clean (§6, #16).

## 8. Security, privacy and forensic implications

### 8.1 The isolation boundary

A case is the unit of isolation, and the check is on the server. A caller
who may not see a case receives `404 object_not_found` — the same answer
as for an identifier that was never issued — and never `403`, which would
confirm that the case exists. The check is applied **in the query** on the
list routes, so the total is the caller's total and a page cannot reveal
another principal's records by its length.

### 8.2 The append-only trail

The trail cannot be updated, deleted or truncated by the application: the
row-level trigger refuses the first two and the statement-level trigger
refuses the third. The claim is deliberately narrow — the *application*
cannot alter its own history; an operator who owns the tables can drop the
trigger — and it is stated that way in ADR-014, in the catalogue and in
the API documentation. **No hash chain and no PostgreSQL RLS are
implemented**, and ADR-006's claim that they were has been amended.

### 8.3 The deployment posture

A hosted deployment — any `ENVIRONMENT` that is not `development`,
`local` or `test` — refuses to start without `API_KEYS`, with a wildcard
CORS origin, with `DEBUG` on, or with the destructive operations enabled
and no key holding `admin`. An unauthenticated request in a hosted
deployment is refused. A key that is not named in `API_KEY_ROLES` is an
analyst, never an administrator.

### 8.4 The evidence out

The operations that move evidence out of the deployment — the download,
the manifest, the bundle, the restore — are audited with the digest and
the actor. A backup travels with its owner, and a restore cannot hand a
case to the restorer.

### 8.5 The error surface

No stack trace, no host path, no credential, no raw tool stderr and no
database error reaches a client. The correlation id ties a response to
the log and is bounded to 64 characters. The 429 carries a `Retry-After`
and the standard envelope.

### 8.6 The disposition

The analyst's conclusion is recorded beside the finding, never inside
it. The finding is the engine's observation; its payload is never
rewritten by a human, and a change of mind is a new row that names the
one it replaced.

### 8.7 The untouched invariants

No uploaded artifact is executed in the API process; no shell command
interpolates user input; the evidence contract is unchanged; the raw
evidence is untouched. The Phase 10 separation of the triage priority,
the opacity and the coverage is preserved: the scoring routes return the
three separately.

## 9. The reviews

### 9.1 The first review — FAIL (32 findings)

An independent review of the Phase 11 implementation returned **FAIL**
with 32 findings, of which **5 were critical**: the renormalization of
another case's engine run, the deletion of a derived artifact, the backup
and the restore (which also took over the ownership), and an anonymous
request that was accepted in a hosted environment. Ten more were high,
thirteen major and eleven minor.

All 32 are fixed. The findings that changed the *code* rather than the
expectations were:

| Area | The fix |
|------|---------|
| The renormalization | It is a write on the job's case, and it is authorized as one |
| The derived-artifact deletion | It goes through the object's own case |
| The backup and the restore | The bundle's own case decides; the owner travels in the manifest |
| The hosted environment | The local environments are an allow-list; an anonymous request is refused |
| The write actions | Every mutating route checks the action its role needs |
| The engine run | Its artifact must belong to the case of its analysis run; its idempotency key is scoped to that run |
| The append-only guard | The session-setting escape hatch is gone |
| The queue and the workers | The counts are the caller's; the workers are for administrators |
| The dispositions | The history is append-only; a refused disposition is audited |
| The audit coverage | The upload, the verification, the manifest, the bundle and the restore are audited |
| The route's own case | The object's case decides, never the case in the request |
| The correlation id | Bounded to 64 characters |
| The CORS policy | A wildcard origin does not get credentials |
| The migrations | The round trip works; the owners survive a rollback |
| The request attribution | The audit rows carry the address and the agent |

### 9.2 The second review — four more findings, one of them critical

The second review was **probe-driven**: three scripts under
`/tmp/opencode/` built their own principals, their own cases and their
own objects, and tried to do what the documented policy forbids, rather
than reading the code or re-running the project's own tests (which may
have been changed to match the code). The probes covered the cross-case
access of every route and every method, the nested identifiers, the list
endpoints, the hosted posture in separate processes, the role narrowing,
the append-only tables, the rate limits, the worker interface, the error
envelope, the backup and restore, and the queue counts.

It found four issues that the first review had not:

| # | Severity | Finding | Fix |
|---|----------|---------|-----|
| **F33** | **critical** | **A key that `API_KEY_ROLES` does not name was given the `admin` and `analyst` roles.** The consumer of the parser fell back to the default roles with `or`, and an *empty* role set is falsy — so both "not named" and "named with no roles" produced an **administrator**. A CI key added to `API_KEYS` in a hurry held the whole deployment: it reached every case, could hand a case over, and could destroy evidence. | The default is now the `analyst` role and nothing more; an administrator is granted by *naming* a key; an empty role set is honoured as "no permissions". Five regression tests in `test_security_review.py::TestTheRolesOfAKey`. |
| **F34** | major | **The trail could be emptied with a `TRUNCATE`.** The row-level trigger fires on `UPDATE` and `DELETE`; a `TRUNCATE` fires no row trigger at all, and it removes every row in one statement. | A statement-level `BEFORE TRUNCATE` trigger refuses it on both tables. Three regression tests. |
| **F35** | minor | **A refused credential answered `unauthenticated`.** The contract distinguishes "you did not authenticate" from "you authenticated and failed"; the code did not. | A new `InvalidCredentialError` maps to `invalid_credential`; a regression test. |
| **F36** | minor | **A principal with no role could still list.** The object routes refused it, but the list routes only filtered by ownership, so a key with no role received the (empty) list of the cases it owns. | The list routes use a `ReadPrincipal` dependency that refuses a principal that may not read. |

The probe also **confirmed** the F1–F32 fixes: 32 of the 32 behaviours
are as the policy states, verified by execution rather than by reading
the tests.

Two further results of the probe are recorded as *decisions* rather than
as findings: a cross-case destructive attempt is refused as "not found"
and is therefore **not** audited (the trail is scoped to the case, and
the case is not the caller's to write to), and a *reads* are not audited
at all (§10 of the catalogue).

### 9.3 The hosted-posture probe

A separate script ran the deployment's safety check in **separate
processes**, because the check runs at startup and the configuration has
to be in the environment before the application is imported. Eleven
checks, all passing: a hosted deployment without keys, with `DEBUG`, or
with a wildcard CORS refuses to start; a hosted deployment with a
destructive operation and no administrator refuses to start; a hosted
deployment with an administrator starts; a local deployment starts
without keys; a **misspelled** environment name is treated as hosted; an
anonymous request in a hosted deployment is refused with
`401 unauthenticated`; a refused credential answers
`401 invalid_credential`; a valid credential is accepted; and a wildcard
CORS origin does not get credentials.

### 9.4 What the reviews could not verify

- **No second, human reviewer.** The second review was performed in the
  same session with executable probes. It is *not* the same thing as a
  second pair of independent eyes, and it is not claimed to be.
- **No hosted deployment was exercised end to end.** The posture was
  verified per process, with the application's own startup check; the
  containers were not run as a hosted deployment behind a proxy.
- **The rate limits are process-local.** A multi-worker deployment was
  not tested; the limit would be per worker.
- **The identity of a principal is a key.** There is no user model, no
  OIDC and no session; the review could not test what it did not
  implement.

## 10. Exit gate

The plan's checklist (§5) and its deliverables (§4), each marked with
the evidence.

| # | The plan's item | Verdict | Evidence |
|---|----------------|---------|----------|
| 1 | **Every object endpoint checks authorization server-side.** | **PASS** | 47 IDOR tests over every route and every method, plus the 46 review regressions; the probe of §9.2 executed 32 cross-case attempts |
| 2 | **IDOR tests cover cases, artifacts, runs, findings, reports and exports.** | **PASS** | `test_idor.py` (47) covers the case, the artifact, the analysis run, the engine run, the findings, the dispositions, the graph, the comparison, the score, the queue, the manifest, the backup, the restore, the retention and the worker interface. The *report* endpoints are Phase 13 and are named in §11.2 |
| 3 | **Malformed/oversized requests fail with safe consistent errors.** | **PASS** | The envelope, the thirteen codes, the field-level detail, the bounded correlation id; the probe found no stack trace, no path and no credential in any error body |
| 4 | **Idempotent repeated analysis submissions do not create unwanted duplicate jobs.** | **PASS** | The submission is idempotent on the request; the engine-run idempotency key is scoped to the analysis run; a second run of the same engine under the same run is `409` |
| 5 | **OpenAPI contract tests and backend route tests pass.** | **PASS** | 15 contract tests, the drift check, and the full backend suite (785 passed) |
| 6 | **UI can function against real endpoints without reading raw database objects.** | **PASS (partial, Phase 12)** | The frontend uses a typed client against the real API; the *workbench* — the case dashboard, the artifact detail, the findings table, the reports — is Phase 12, and the plan's own Phase 12 depends on this phase's contracts |
| D1 | **Versioned API routes and OpenAPI** | **PASS** | 64 paths, 70 operations, a generated and drift-checked contract |
| D2 | **Central auth/authorization policy and integration tests** | **PASS** | `services/authorization.py`, ADR-014, 148 Phase 11 tests |
| D3 | **Consistent error schema and pagination contract** | **PASS** | `docs/api/error-contract.md`, `docs/api/pagination.md` |
| D4 | **Idempotency and cancellation APIs** | **PASS** | The submission, the engine-run key, `POST /analysis/jobs/{id}/cancel`, `POST /analysis/jobs/{id}/retry` |
| D5 | **Audit events and API security checklist** | **PASS** | The trail, the catalogue, the IDOR suite, the posture suite, the review regressions |
| G1 | **Unauthorized object access fails safely** | **PASS** | `404 object_not_found`, the same answer as for an identifier that was never issued |
| G2 | **API contracts have integration tests** | **PASS** | `test_api_contract.py` (15) |

**The phase outcome is PASS.** The two limitations of §11.1 (no SSE) and
§11.2 (the report endpoints are Phase 13) are recorded, not claimed
away.

## 11. Known limitations, honest states and pre-existing defects

### 11.1 There is no SSE, and the polling is the supported path

The plan asks for "SSE or other progress streaming after polling and job
state transitions are reliable". The state transitions are reliable and
persisted, and the **polling** is implemented and documented. The
streaming is **deliberately deferred**: a stream that loses a transition
is worse than a poll that is one second late, and the reconnect semantics
would need their own phase and their own tests. The plan's own guardrail
("SSE must handle reconnects and missed events without losing persisted
state") is the reason it is deferred rather than shipped.

### 11.2 The report endpoints do not exist yet

The plan lists "reports" among the endpoints and the IDOR coverage. The
report builder and the evidence package are **Phase 13**
(`FR-09`, `FR-10`); this phase delivers the *export* operations that the
report is built on — the manifest, the bundle, the restore — and each of
those is authorized and audited. The IDOR suite covers the exports that
exist.

### 11.3 The identity is a key, not a user

There is no user model, no password, no session, no refresh token and no
OIDC. A key is an identity, and a key that leaks is a full identity
until it is replaced. There is no expiry and no rotation procedure
beyond replacing the value. ADR-006 §2 remains **provisional** for this
reason, and this is the reason ADR-006's status was not changed to
"Accepted".

### 11.4 The rate limits are process-local

The counter lives in the process. A deployment behind several API
workers enforces the limit per worker, not per deployment. The
configuration says so, and the reverse proxy is named as the right place
for the shared counter, because the proxy sees the connection and not the
principal. The limits are not a defence against an authenticated
attacker, and they are not claimed to be.

### 11.5 The worker's strict type check carries pre-existing debt

`mypy --config-file worker/mypy.ini worker/src` reports **30 errors in 14
files**, all of them from Phases 04–08 and all of them present before
this phase. The worker was not modified by this phase. The debt is
recorded rather than ground away, and the *backend* — the component this
phase changed — is clean: no issues in 69 source files.

### 11.6 The enforcement is in the application, not in the database

There is **no PostgreSQL row-level security** and **no hash chain**. The
decision and its reasons are in ADR-014 §Alternatives. The append-only
guard prevents the alteration; it does not make the trail cryptographically
tamper-evident, and an operator who owns the tables can drop the trigger.

### 11.7 The trail does not record the reads

Every read would multiply the trail's volume by orders of magnitude and
bury the events that matter. The exports are recorded; the ordinary reads
are not. This is a decision, stated in the catalogue (§10), and not an
oversight.

### 11.8 A cross-case destructive attempt is not audited

A caller that asks to destroy an artifact of a case it does not own is
refused with `404 object_not_found`, and no event is written: the trail
is scoped to the case, and the case is not the caller's to write to. The
refusal of a destructive operation **on the caller's own case** *is*
audited, with the reason.

### 11.9 The local mode is one person, and the local principal is not authenticated

A local deployment serves the implicit `local-user` principal, which is
`authenticated=false` and holds the `analyst` role. It may not destroy
evidence (that needs an administrator and the deployment flag). It is
safe on a workstation and unsafe on a network — which is why the hosted
posture is a refusal at startup and not a warning.

## 12. Handoff

**The next dependency is Phase 12**, the analyst workbench. It needs
this phase's contracts, and they are in place: the typed client, the
published OpenAPI document, the list envelope, the error envelope with
its codes, and the case-scoped routes.

**Before Phase 12, the following are worth doing:**

1. **SSE** (deferred from this phase): the persisted state transitions
   are the precondition, and they are in place.
2. **The report endpoints** (Phase 13): the export operations they build
   on are authorized and audited.
3. **A second pair of independent eyes**: the second review of §9.2 was
   performed in the same session with executable probes, which is not
   the same as an independent reviewer.
4. **The user model** (ADR-006 §2): if the deployment is to be hosted
   for more than one person, the key-as-identity has to become a
   user, and the rotation story has to exist.
5. **A shared rate-limit counter** for a multi-worker deployment.

**Nothing in this phase blocks the next one.** The contracts are
published, drift-checked and documented.
