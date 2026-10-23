# Phase 11: Case Workflow, Versioned API Contracts and Access Control

**DroidTrace PS-02 implementation plan — OpenCode edition**

- **Phase ID:** `P11`
- **Status:** **Complete** — PASS on 2026-10-22 (`docs/reports/PHASE-11-REPORT.md` §10). The exit gate is met with executed evidence; the recorded limitations are §11 of the report (no SSE, the report endpoints are Phase 13, the identity is a key rather than a user, the rate limits are process-local).
- **Calendar:** No date or duration assigned; proceed by dependency and evidence gates
- **Master source:** `DroidTrace_PS02_Master_Dossier_v5.md`
- **Relevant source sections:** Features 6–7, 12–13; Sections 10, 12, 14, 16 (Phase 11), 23–25.
- **Prerequisites:** Phases 2–5 accepted; score/graph/report routes may be added as their contracts stabilize.

## 1. Target outcome

A documented API that supports real workflows, consistent errors, object-level authorization, stable pagination and auditability.

## 2. Source roadmap baseline

The following goal/deliverable/gate statements are carried forward from the v5 master dossier. The execution instructions later in this file operationalize them; they do not silently replace the dossier’s intent.

### Phase 11 — Case workflow, API contracts and access control

**Goals**
- Finalize case creation, artifact upload, analysis initiation/cancellation, status polling, findings pagination, graph, comparison, provenance, verification and report endpoints.
- Document schemas through OpenAPI and use consistent machine-readable error responses.
- Implement backend authorization for every object endpoint, ownership/role checks, safe export handling and audit events.
- Add idempotency to analysis submission and stable pagination/order semantics.
- Add SSE or other progress streaming after polling and job state transitions are reliable.

**Deliverables**
- Versioned `/api/v1` routes, schema docs, authorization policy and API integration tests.

**Exit gate**: Unauthorized object access fails safely; API contracts have integration tests; frontend can operate entirely against the real backend and handle all run states.

## 3. Detailed execution instructions

Implement this phase as small, reviewable slices. For each slice: inspect current code; state the design; identify touched files/contracts/migrations; implement; add tests; run tests; inspect the diff; update documentation; and report the actual results. Adapt suggested paths to the repository instead of creating duplicate modules.

1. Finalize versioned `/api/v1` endpoints for authentication/session, cases, artifact upload, artifact validation, analysis creation/cancellation/status, per-engine outcomes, findings/search, graph, comparisons, provenance, integrity verification, reports, retention and health.
2. Generate and review OpenAPI schemas. Keep request/response DTOs explicit; avoid serializing ORM objects directly. Define stable sort keys and cursor/offset pagination contracts with hard limits.
3. Use consistent machine-readable errors with code, safe message, correlation ID, retryable flag where appropriate, and field-specific validation details. Never leak stack traces, host paths, credentials or raw tool stderr publicly.
4. Implement authentication fit for local/hosted modes, then centralize authorization policies. Enforce owner/case/tenant checks on every object path, nested resource and export route (IDOR protection).
5. Apply rate/size limits to uploads and expensive operations; add CSRF/CORS/session policies appropriate to actual auth mechanism. Keep authorization in backend services, not UI-only logic.
6. Add idempotency to analysis creation and safe retry. Add status polling and cancellation first; add SSE only once persisted state transitions and reconnect behavior are correct.
7. Audit case access, upload/deletion, analysis execution, external lookup consent, configuration changes, export, and disposition actions. Protect audit data from ordinary users altering records.
8. Validate access across all HTTP methods and nested paths. Test anonymous, authenticated non-owner, owner, reviewer/admin (if defined), deleted case, guessed ID, stale session and export retrieval.
9. Keep frontend integration driven by generated/typed API clients or shared schemas as feasible; prevent schema drift in CI.
10. Document local development auth mode versus deployment-safe auth, and refuse unsafe production config instead of silently defaulting.

## 4. Expected deliverables

- [x] Versioned API routes and OpenAPI — 64 paths, 70 operations; the contract is generated and drift-checked (`shared/api-contracts/openapi-v1.json`)
- [x] Central auth/authorization policy and integration tests — `droidtrace.services.authorization`, ADR-014, 148 Phase 11 tests
- [x] Consistent error schema and pagination contract — `docs/api/error-contract.md`, `docs/api/pagination.md`
- [x] Idempotency and cancellation APIs — the submission, the engine-run key scoped to the analysis run, cancel and retry
- [x] Audit events and API security checklist — `audit_events`, `finding_dispositions`, the append-only guard, `docs/security/AUDIT_EVENT_CATALOGUE.md`

## 5. Verification and acceptance checklist

- [x] Every object endpoint checks authorization server-side. — 47 IDOR tests over every route and every method, plus 46 review regressions
- [x] IDOR tests cover cases, artifacts, runs, findings, reports and exports. — the case, the artifact, the analysis run, the engine run, the findings, the dispositions, the graph, the comparison, the score, the queue, the manifest, the backup, the restore, the retention and the worker interface. The *report* endpoints are Phase 13 and are named in the report's §11.2
- [x] Malformed/oversized requests fail with safe consistent errors. — one envelope, thirteen codes, field-level detail, a bounded correlation id; no stack trace, path or credential in any error body
- [x] Idempotent repeated analysis submissions do not create unwanted duplicate jobs. — the submission is idempotent; a second run of the same engine under the same run is `409`
- [x] OpenAPI contract tests and backend route tests pass. — 15 contract tests and the drift check; the backend suite is 785 passed, 8 skipped
- [x] UI can function against real endpoints without reading raw database objects. — the frontend uses a typed client against the real API; the *workbench* is Phase 12, which depends on this phase's contracts

## 6. Risks and non-negotiable guardrails

- A random/unpredictable UUID is not a substitute for authorization.
- Local convenience mode must not be accidentally deployed as an unauthenticated hosted service.
- SSE must handle reconnects and missed events without losing persisted state.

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
