# Phase 13 — Reports, Evidence Package and AI-Assisted Investigation Brief

- **Phase:** P13
- **Date:** 2026-10-22 (updated 2026-10-25)
- **Status:** **PARTIAL** — all executable criteria pass, but the local-model
  path is still unverified and no human has reviewed the claim-support packet,
  so the required local-model and human-support evidence cannot be reported.
  One **opt-in external** NVIDIA run was verified on 2026-10-25 (ADR-023); it
  does not satisfy the local-Ollama gate. Closure decisions are ADR-016
  (backward slicing deferred) and ADR-017 (packages explicitly unsigned).

> **Reconciliation note (updated 2026-10-25).** The two closure blockers in
> this report are unchanged: there is still no live **local** Ollama model and
> all 8 claim-review records are pending. The broader “no live model at all”
> wording below is historical: on 2026-10-25 an operator supplied an external
> NVIDIA endpoint and one opt-in probe, generation, HTTP workflow and browser
> run passed (ADR-023). Current gates are **1003 backend passed/8 skipped**,
> **136 frontend tests**, **103 backend mypy files with 0 issues**, ruff and
> format clean, and the API contract in sync. The Phase 13 brief/package
> remediation is recorded in §11. Phase 05 is complete; Phases 06/07 are
> PARTIAL. Remediation steps are in
> `docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md` §4.3.

> **Phase 14 sequencing note (2026-10-26).** The owner explicitly waived the
> project phase-order rule for Phase 14, which closed **PASS** on live
> MalwareBazaar/URLhaus evidence. This did **not** close Phase 13: the
> authoritative packet still reports 8 pending / 0 reviewed / 0 unresolved
> human claim reviews, and the “not ready to begin Phase 14” statements below
> are historical sequencing commentary, not a current Phase 14 status.

- **Plan:** [`DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-13-REPORTS_EVIDENCE_PACKAGE_AI_BRIEF.md`](../../DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-13-REPORTS_EVIDENCE_PACKAGE_AI_BRIEF.md)

---

## 1. Outcome

Phase 13 is implemented end to end: a versioned report is built only from persisted evidence and saved with a SHA-256 digest; a PDF is rendered from that report and stored as a derived artifact; a portable ZIP carries the report, its PDF, the case's committed artifacts and a per-file manifest; an offline verifier checks the package without extracting it; and an optional, read-only AI brief can be generated with deterministic citation checking.

The phase is **not PASS** because two criteria are not evidenced:

1. **No live local model.** At closure no Ollama endpoint or external provider
   was available. On 2026-10-25 an operator supplied an external NVIDIA
   endpoint and one opt-in run passed (ADR-023), so “no live provider at all”
   is now historical; the local-Ollama path remains unverified. Providers are
   covered by tests with fake transports, so the request/parse/refusal paths
   are exercised, but a real local model response, a real local timeout and a
   real local provider failure are unverified.
2. **No human-reviewed claim-support set.** The harness, annotation schema, export CLI, versioned review packet and review guide exist, but all 8 packet records remain `pending`. No human-reviewed annotation has been exported and no support rate, accuracy or model comparison is claimed.

One planned deliverable is deliberately deferred: **no backward-slice call/reference-graph context** is sent to the model. ADR-016 records that the current graph is a record-relationship graph, the static API-reference extractor does not produce a call graph or taint path, and a method-level slice requires a separately gated capability. The brief receives bounded persisted finding metadata and report summaries only.

**Decision:** `PARTIAL`. The report and export gate passes; the AI quality-measurement gate is blocked on human review data and a running **local** model. One external provider run is recorded as opt-in evidence in ADR-023, but it does not close either gate.

---

## 2. What was built

### 2.1 Versioned report and deterministic digest

- `report_schema.py` defines report schema `1.0`: case and artifact identity, analysis run and timestamps, engine outcomes and versions, findings with evidence and source locations, graph nodes/edges when a snapshot exists, triage score/opacity/coverage with their interpretations and limitations, and the package section.
- `canonical_payload()` recursively orders keys; `report_digest()` hashes the canonical payload; `report_payload()` is the exact persisted form.
- Export metadata (`export_id`, `export_at`, PDF/package fields) is excluded from the content digest.
- Absent values are `null`, never zero. A report with a failed engine preserves the failure; it never becomes a clean scan.
- Bounds: at most 5,000 findings, 2,000 graph nodes and 2,000 graph edges per report.

### 2.2 Saved reports

- `ReportRecord.payload` stores the exact canonical report. Reading a saved report rehydrates that payload instead of rebuilding from evidence that may have changed.
- The row digest is re-verified on read; a tampered payload is refused.
- Regeneration over an unchanged evidence snapshot returns the same report/digest; changed evidence produces a new digest. Rows are never overwritten.
- Generation is restricted to a terminal analysis run that belongs to the case.

### 2.3 PDF

- `pdf_service.py` renders only the report model, using ReportLab. There is no HTML template, browser engine or arbitrary markup path.
- Analyst-controlled strings are escaped/neutralized, length-bounded and page-bounded. Output is capped at 50 MiB, 50 pages, 200 findings and 200 table rows; omitted content is stated in the PDF.
- The PDF is stored as a derived artifact with `transform="report-pdf:1.0"` and its own digest. A stored PDF is integrity- and digest-checked before reuse; a corrupt object is rebuilt from the saved report.
- Every PDF download is audited, including a cached download.

### 2.4 Portable evidence package and verifier

- Deterministic ZIP with fixed 1980 entry timestamps: `report.json`, `report.pdf`, `artifacts/<sha256>` and `manifest.json`.
- The manifest records the package/report identity, case, analysis summary, artifact selection and exclusions, per-artifact metadata, a sorted file inventory and the manifest digest.
- Export re-verifies every artifact digest before writing and refuses unreadable or changed bytes. Limits: 1,000 artifacts, 512 MiB and 2,000 files by default.
- The package is verified against itself before it is stored; a failed self-check refuses the export.
- A stored-package download re-verifies the bytes against the report's recorded package digest and refuses a missing or mismatched digest instead of serving changed bytes under the old digest.
- `verify_package_bytes()` checks structure, manifest digest, inventory, per-file digests, report/manifest agreement, finding-id agreement, duplicate names, symlinks, path traversal, encryption, entry size, compression ratio, total size and file count. Malformed artifact `path_in_package` values and non-string analysis finding-id entries are reported as named failures, not crashes.
- The in-process verifier never extracts an entry.
- `python -m droidtrace.tools.verify_package <zip>` provides offline verification with JSON output and exit codes `0` (verified), `1` (failed verification) and `2` (unreadable/unusable package). It needs no database, network or case access.
- The package is **unsigned** and every surface says so: the manifest has `signed=false`/`signature=null`, the verification API response and offline verifier carry `signed=false`, `signature_verified=false` and an integrity-scope statement, and the reports page shows an unsigned-package notice. A digest establishes integrity relative to the recorded package digest, not authenticity or signer identity (ADR-017).

### 2.5 Read-only AI brief

- Providers: local Ollama, OpenAI-compatible chat completions, and `disabled`. Local is the default; `AI_BRIEF_ENABLED=false`.
- External use additionally requires `EXTERNAL_CALLS_ENABLED=true`, `AI_EXTERNAL_PROVIDER_ENABLED=true`, per-request `consent=true` and a consent reference. Consent is never sticky.
- A non-local URL is refused for the local Ollama provider; an unknown provider is refused.
- `ai_capability_status()` reports `enabled=false` with a reason when the feature is off, the provider is disabled, an external provider is not enabled, or a local provider points at a non-local URL.
- The context is built from persisted finding metadata and report summaries: title, rule, category, severity, evidence strength/classification, source location and short description. It contains no artifact bytes, evidence payloads, provenance blobs or raw engine output.
- The context is bounded by finding count, context bytes and prompt characters; findings are dropped from the tail with a stated limitation when over budget.
- The capability status, context, stored brief and UI state that no call/reference/data-flow graph is available. The brief cannot establish a backward slice or source-to-sink path (ADR-016).
- The response is schema-validated. Claims must cite finding ids present in that report context. Unknown citations, missing citations on factual claims and classification-incompatible claims are rejected and retained in `rejected_claims` with a reason; they are never silently rewritten. Rejected text stays in the stored record for audit but is withheld from ordinary generate/list/read responses; the single-brief read route discloses it only with `disclose_withheld=true`.
- A passing citation check is labelled `citation_resolved`, not `supported`: the citation resolves against the report and its evidence classification is compatible, but the server does not prove semantic entailment. Pre-2026-10-25 stored values of `supported` are read as `citation_resolved` without rewriting the stored payload.
- A recommendation may cite findings but is not evidence. `insufficient_evidence` is a first-class status.
- All artifact/model-visible text is wrapped as untrusted data with explicit instructions not to follow embedded instructions.
- The brief service only inserts `ai_briefs` and audit rows. It has no update path to findings, scores, coverage, opacity, graph or artifact storage; a regression test snapshots those tables before and after generation.
- The Audit action set gained `report_generate`, `report_export`, `package_export`, `package_verify`, `brief_generate` and `brief_rejected`.

### 2.6 Claim-support evaluation and human-review workflow

- `brief_eval.py` evaluates claims against versioned annotation records. A human annotation must name its reviewer and review timestamp; a synthetic annotation cannot claim human-review fields.
- The CLI (`python -m droidtrace.tools.evaluate_claims`) reports supported/unsupported counts and exits non-zero on a mismatch. The fixture contains 8 **synthetic** annotations; the output sets `human_reviewed_dataset_available=false` and calls the result a check, not a model benchmark or support rate.
- `claim_review.py` and `python -m droidtrace.tools.review_claims` implement the auditable human workflow: prepare a versioned packet, inspect status, record a judgment with reviewer/timestamp/rationale, adjudicate a disagreement, and export only a fully reviewed packet.
- The checked-in packet is `docs/ai/brief-claim-review-packet-v1.json` (`phase13-brief-claim-support`, dataset `2026-10-22.1`, schema `1.0`). It has **8 pending, 0 reviewed, 0 unresolved**; the candidate labels are machine suggestions and are never exported as human labels.
- The packet states its gaps: the source fixture has no evidence excerpts, no resolving-but-misstated relationship, no conflicting evidence, no coverage-specific claim, and fewer than the preferred 30 records. No record was invented to reach the target.
- `docs/ai/BRIEF_CLAIM_REVIEW_GUIDE.md` documents the rules and exact commands. Export refuses pending or unresolved records and refuses to overwrite without `--force`.

No human reviewed the packet during closure. The workflow is ready; the metric gate remains blocked.

### 2.7 API

Eleven routes under `/api/v1/reports`:

| Method | Path | Purpose |
|---|---|---|
| GET | `/ai/status` | Whether AI is enabled and why not |
| POST | `/cases/{case_id}/generate` | Build and save a report from a terminal run |
| GET | `/cases/{case_id}` | List saved reports |
| GET | `/cases/{case_id}/{report_id}` | Read a saved report |
| GET | `/cases/{case_id}/{report_id}/pdf` | Download (and audit) the PDF |
| POST | `/cases/{case_id}/{report_id}/package` | Build and store a package |
| GET | `/cases/{case_id}/{report_id}/package/download` | Download the stored package |
| POST | `/cases/{case_id}/{report_id}/package/verify` | Verify the stored package |
| POST | `/cases/{case_id}/{report_id}/briefs` | Generate a brief |
| GET | `/cases/{case_id}/{report_id}/briefs` | List briefs |
| GET | `/cases/{case_id}/{report_id}/briefs/{brief_id}` | Read a brief |

Every route resolves the case first through the Phase 11 authorization service; a report id from another case is `404`. Package build and brief generation are rate-limited as expensive operations.

A verification failure is `200` with `verified: false` and named failures, not an error to retry and not a clean result.

### 2.8 Frontend

- `frontend/src/app/cases/[caseId]/reports/page.tsx` is the real workbench: generate from a terminal run, saved report list, report detail (digest, triage, coverage, opacity, findings, engine outcomes and caveats), PDF download, package build/download/verify and AI brief generation.
- AI is hidden behind capability status. When disabled, the reason is shown and no generate control is offered. When an external provider is available, consent and a reference are required before the request.
- A package verification failure is shown as a failure with its reasons.
- A passing brief claim is labelled “citations resolved” and the page states that this is structural, not a fact-check. Rejected items show their reason, claimed type and citations; their model text is not rendered and the page explains that it is withheld.
- No placeholder or dead control remains.
- Typed client models are checked against the published OpenAPI document by `scripts/check-contract.mjs` (67 models, 0 disagreements on 2026-10-25).

---

## 3. Contracts, data model and configuration

| Contract | Version | File |
|---|---|---|
| Report | `1.0` | `shared/evidence-contracts/report-contract-v1.schema.json` |
| Package manifest | `1.0` | `shared/evidence-contracts/package-manifest-v1.schema.json` |
| Brief claim annotation | `1.0` | `shared/evidence-contracts/brief-claim-annotation-v1.schema.json` |
| Brief claim review packet | `1.0` | `shared/evidence-contracts/brief-claim-review-packet-v1.schema.json` |
| Human review guide | `1.0` | `docs/ai/BRIEF_CLAIM_REVIEW_GUIDE.md` |
| Brief output | `1.0` | `brief_schema.py` |
| OpenAPI | generated | `shared/api-contracts/openapi-v1.json` — 101 paths / 110 operations (2026-10-25) |

Database migrations:

- `13a1b2c3d4e5_phase13_reports.py` — `reports` table and the six new audit actions.
- `f7a8b9c0d1e2_phase13_saved_payloads_and_briefs.py` — `reports.payload` and `ai_briefs` with indexes.
- Head is `f7a8b9c0d1e2`; the chain is linear. Downgrade removes both.

Configuration added/documented: `AI_BRIEF_ENABLED`, `AI_PROVIDER`, `AI_PROVIDER_BASE_URL`, `AI_PROVIDER_MODEL`, `AI_PROVIDER_API_KEY(_FILE)`, `AI_EXTERNAL_PROVIDER_ENABLED`, `AI_BRIEF_TIMEOUT_SECONDS`, `AI_BRIEF_MAX_FINDINGS`, `AI_BRIEF_MAX_CONTEXT_BYTES`, `AI_BRIEF_MAX_CLAIMS`, `PACKAGE_MAX_ARTIFACTS`, `PACKAGE_MAX_BYTES`, `PACKAGE_MAX_FILES`. Safe defaults keep AI off and external calls off.

Backward compatibility: additive tables/column/routes. The brief `support_state` enum changed from `supported` to `citation_resolved` on 2026-10-25 to stop overstating the check; stored briefs with the old value are coerced on read, but API clients that compare against the literal `supported` must accept the new value. The rejected-item `text` field is now nullable and withheld by default; clients must not treat its absence as an empty claim. No existing response or table was changed destructively.

---

## 4. Verification actually run (closure run, 2026-10-23)

All commands below were executed in this workspace at closure. `8 skipped` are the live object-store tests that require an endpoint, unchanged from earlier phases. **These counts are historical; the current 2026-10-25 re-run is in §11.**

| Check | Command | Actual result |
|---|---|---|
| Ruff lint | `backend/.venv/bin/ruff check backend/src backend/tests` | **All checks passed** |
| Ruff format | `backend/.venv/bin/ruff format --check backend/src backend/tests` | **126 files already formatted** |
| Strict mypy | `backend/.venv/bin/mypy backend/src` | **Success: no issues in 83 source files** |
| Backend full suite + coverage | `cd backend && <test env> .venv/bin/python -m pytest tests -q --cov=src/droidtrace --cov-report=term --cov-fail-under=80` | **896 collected: 888 passed, 8 skipped**; **83.83%**, above the 80% gate |
| Phase 13 focused tests | `cd backend && <test env> .venv/bin/python -m pytest tests/test_brief_service.py tests/test_brief_eval.py tests/test_claim_review.py tests/test_pdf_service.py tests/test_report_export_service.py tests/test_report_schema.py tests/test_report_service.py tests/test_reports_api.py -q` | **93 passed** |
| Review workflow tests | `cd backend && <test env> .venv/bin/python -m pytest tests/test_claim_review.py tests/test_brief_eval.py -q` | **15 passed** |
| Package-verification API/result regression | `cd backend && <test env> .venv/bin/python -m pytest tests/test_reports_api.py tests/test_report_export_service.py tests/test_api_contract.py -q` | **46 passed** after exposing `signed`, `signature_verified` and `integrity_scope` |
| Frontend tests | `npm --prefix frontend run test` | **98 passed in 11 files** (reports page: 7) |
| Frontend types | `cd frontend && npm run typecheck` | **Pass, no output** |
| Frontend lint | `cd frontend && npm run lint` | **No ESLint warnings or errors** |
| Frontend format | `cd frontend && npm run format:check` | **All matched files use Prettier code style** |
| Frontend production build | `cd frontend && npm run build` | **Compiled successfully**; 15 analyst routes; reports route 11.5 kB / 126 kB first load |
| Contract check | `cd frontend && npm run contract:check` | **44 models compared, 0 disagreements** |
| Contrast check | `cd frontend && npm run contrast:check` | **34 pairs in two themes, 0 failures** (carried from the Phase 13 implementation run) |
| Alembic | `cd backend && .venv/bin/alembic heads` | **`f7a8b9c0d1e2 (head)`**, single linear chain (carried from the implementation run) |

Coverage of the new modules: report schema 99%, brief schema 100%, brief evaluation 94%, claim review 87%, review CLI 97%, package export 85%, PDF 83%, report service 81%, brief service 75%, package verifier 84%, claim evaluation CLI 91%.

**Not run / not evidenced:**

- No live Ollama, OpenAI-compatible or external provider call.
- No live end-to-end run through the running Compose API/frontend for this phase; the automated tests use the real test database and local artifact store.
- No browser end-to-end test of the reports page; Vitest + build only.
- No human review of claim support; the packet is still pending.
- No hosted CI (no git remote); the directory is not a git repository, so staged/diff checks cannot run.

---

## 5. Security and forensics

| Property | Evidence |
|---|---|
| Integrity | Report digest over canonical content; saved payload re-verified on read; PDF digest re-verified before reuse; package verifies itself before storage; stored-package download re-verifies the recorded package digest and refuses a mismatch; independent offline verifier; every artifact digest re-checked before packaging |
| Provenance | Report names the analysis run, artifact sha256, engine/rule/adapter versions, raw-output object ids/digests and generation actor; package inventory is sorted and digest-addressed |
| Authorization | Every route resolves the case through Phase 11 authorization; cross-case report ids are `404`; cross-principal reads are refused (`test_another_principal_cannot_read_a_report`, `test_another_case_cannot_address_the_report`) |
| Auditability | Report generation, PDF export/download, package build/download/verify, brief generation and rejection are audit events; the table remains append-only at the database level |
| AI cannot mutate canonical data | `test_the_brief_cannot_modify_canonical_findings_or_scores`; the service has no update path to canonical tables |
| AI grounding | Unknown citations, missing citations and classification-incompatible claims are rejected and auditable, with model text withheld from ordinary responses; the status `insufficient_evidence` is distinct from success; a passing citation check is labelled `citation_resolved`, not `supported` |
| Prompt injection | Artifact-visible strings are delimited and labelled untrusted; `test_apk_embedded_instructions_are_delimited_as_untrusted_data`; no model instructions are executed server-side |
| Privacy / egress | Local-only by default; external requires separate config + per-request consent + reference; prompt includes finding metadata only; no artifact bytes/evidence payloads/provenance; external transfer is recorded |
| PDF/HTML injection | ReportLab only, no HTML/browser engine; analyst strings neutralized; `test_analyst_controlled_strings_render_without_markup_injection` and hostile-value tests |
| Hostile archives | Verifier refuses traversal, symlinks, duplicates, encryption, size/ratio violations and malformed manifests without extracting |
| Error honesty | AI disabled is a stated reason, provider failure is a 502-class error with no brief row, verification failure is `verified: false`, and no failure is reported as a clean result |

No uploaded APK is executed; no shell is used. The package verifier opens entries in memory only.

---

## 6. Known limitations

1. **No live local model.** One opt-in external NVIDIA configuration was verified once on 2026-10-25 (ADR-023); local Ollama, real local latency, context-truncation behavior, refusal behavior, malformed real responses and live local timeouts remain untested.
2. **No human-reviewed support metric.** The 8 annotations are synthetic. The harness deliberately reports `human_reviewed_dataset_available=false`; no support rate is claimed.
3. **Citation checking is structural, not semantic.** A claim that cites a real finding of a compatible classification can still misdescribe it. The brief labels this limitation explicitly.
4. **No backward-slice graph context.** The record-relationship graph and API-reference extractor do not provide a method-level call graph or taint path. ADR-016 defers a real slice to a separately gated extension.
5. **Packages are unsigned.** Digest integrity is not signer authenticity; ADR-017 accepts explicit unsigned packages until key lifecycle, trust roots and revocation exist.
6. **Heavy exports run in the API process.** Size limits and rate limiting bound memory/CPU, but a very large package still consumes API memory. A worker-side export is a future hardening option.
7. **PDF is abbreviated.** It shows at most 200 findings and 50 pages; the JSON report is authoritative and the PDF says what was omitted.
8. **Report/package bounds.** 5,000 findings, 2,000 nodes/edges, 1,000 artifacts, 512 MiB and 2,000 files. Exceeding a bound is refused, never silently truncated, except the stated PDF/context abbreviations.
9. **ReportLab deviation.** The phase plan named WeasyPrint; ReportLab avoids a system HTML renderer and has a permissive licence (BSD), at the cost of a less flexible template.
10. **Closure verification was local.** At closure there was no git remote or hosted CI. The workspace now has Git history and GitHub Actions, but the evidence in §4 is still local; `8` live-store tests are skipped without an endpoint.
11. **External provider path** was live-verified once against one operator-supplied NVIDIA endpoint on 2026-10-25, but other providers and vendor-specific failures remain fake-tested; no third-party DPA, data-transfer review or multi-provider egress test is recorded.
12. **Audit trail is application-append-only, not cryptographically tamper-evident** (inherited from ADR-014).
13. **PKI/identity** is the Phase 11 key/local-principal model; there are no user accounts or OIDC.

---

## 7. Files changed

**Backend source**

- `backend/src/droidtrace/services/report_schema.py`
- `backend/src/droidtrace/services/report_service.py`
- `backend/src/droidtrace/services/pdf_service.py`
- `backend/src/droidtrace/services/report_export_service.py`
- `backend/src/droidtrace/services/brief_schema.py`
- `backend/src/droidtrace/services/brief_service.py`
- `backend/src/droidtrace/services/brief_eval.py`
- `backend/src/droidtrace/services/claim_review.py`
- `backend/src/droidtrace/tools/verify_package.py`
- `backend/src/droidtrace/tools/evaluate_claims.py`
- `backend/src/droidtrace/tools/review_claims.py`
- `backend/src/droidtrace/api/v1/reports.py`
- `backend/src/droidtrace/api/v1/__init__.py`
- `backend/src/droidtrace/main.py`
- `backend/src/droidtrace/db/models.py`
- `backend/src/droidtrace/core/config.py`
- `backend/src/droidtrace/services/rate_limit.py` (expensive-operation limiter use)

**Migrations**

- `backend/alembic/versions/13a1b2c3d4e5_phase13_reports.py`
- `backend/alembic/versions/f7a8b9c0d1e2_phase13_saved_payloads_and_briefs.py`

**Contracts**

- `shared/evidence-contracts/report-contract-v1.schema.json`
- `shared/evidence-contracts/package-manifest-v1.schema.json`
- `shared/evidence-contracts/brief-claim-annotation-v1.schema.json`
- `shared/evidence-contracts/brief-claim-review-packet-v1.schema.json`
- `shared/api-contracts/openapi-v1.json`

**Backend tests**

- `backend/tests/test_report_schema.py` (13)
- `backend/tests/test_report_service.py` (9)
- `backend/tests/test_pdf_service.py` (7)
- `backend/tests/test_report_export_service.py` (20)
- `backend/tests/test_brief_service.py` (18)
- `backend/tests/test_brief_eval.py` (7)
- `backend/tests/test_claim_review.py` (8)
- `backend/tests/test_reports_api.py` (11)
- `backend/tests/conftest.py` (rate-limiter reset; Phase 13 tables in cleanup)
- `backend/tests/fixtures/brief_claim_annotations.jsonl`

**Frontend**

- `frontend/src/lib/api/types.ts`
- `frontend/src/lib/api/endpoints.ts`
- `frontend/src/lib/api/hooks.ts`
- `frontend/scripts/check-contract.mjs`
- `frontend/src/app/cases/[caseId]/reports/page.tsx`
- `frontend/src/app/cases/[caseId]/reports/page.test.tsx`
- `frontend/src/test/utils.tsx` (mock `fetch` now exposes `init`)

**Configuration and documentation**

- `infra/.env.example`
- `docs/ai/BRIEF_CLAIM_REVIEW_GUIDE.md`
- `docs/ai/brief-claim-review-packet-v1.json`
- `docs/decisions/ADR-016-backward-slice-context.md`
- `docs/decisions/ADR-017-package-signing.md`
- `docs/decisions/README.md`
- `docs/security/AUDIT_EVENT_CATALOGUE.md`
- `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md`
- `docs/FEATURE_STATUS.md`
- `docs/requirements/PS02_TRACEABILITY.md`
- `DroidTrace_Detailed_Phase_Plans/CHECKLIST.md`
- this report

---

## 8. Exit gate and acceptance checklist

### 8.1 Plan exit gate

| Gate | Status | Evidence |
|---|---|---|
| Reports can be regenerated from saved data | **PASS** | `test_regenerating_from_the_saved_row_reproduces_the_digest`, `test_regenerated_report_shares_digest_with_original` |
| Their checksums verify | **PASS** | report digest on rehydration, PDF digest before reuse, package self-verification and offline verifier tests |
| Every key factual claim links to existing evidence | **PASS (structural)** | findings carry evidence records and source artifact sha256; score contributions carry finding ids; graph edges carry supporting ids; package manifest and report finding ids must agree. “Key factual claim” is limited to these references; no semantic entailment is proven |
| AI generation cannot alter findings or scores | **PASS** | `test_the_brief_cannot_modify_canonical_findings_or_scores`; read-only service boundary |

### 8.2 Verification and acceptance checklist

| # | Criterion | Status | Evidence / limit |
|---|---|---|---|
| 1 | JSON/PDF can be regenerated from saved data and digest verified | **PASS** | Saved payload rehydration; PDF built from payload and digest-verified; tests above |
| 2 | Every key factual report claim resolves to stored evidence | **PASS (structural)** | Evidence refs, raw-output digests, score contribution ids and graph support; no independent semantic audit |
| 3 | AI claims cite evidence IDs in the same authorized case; invalid/unsupported claims are removed or flagged | **PASS** | Unknown, uncited and classification-incompatible claims rejected; cross-case ids cannot appear in context; 22 brief-service tests; rejected text withheld by default and disclosed only explicitly |
| 4 | AI cannot alter canonical findings, score, rule configuration or artifact storage | **PASS** | Read-only service; regression test snapshots canonical tables |
| 5 | Prompt injection from artifacts is treated as untrusted data | **PASS** | Delimited/labelled untrusted; injection test with APK-embedded instructions; no server-side instruction following |
| 6 | No external AI transfer unless enabled and disclosed; disabled/failing AI does not block core analysis | **PASS** | Disabled by default; separate external enablement + per-request consent/reference; external transfer audited; report/package routes independent of AI; provider failure tested |
| 7 | Human-reviewed support metric and known limitations are reported | **BLOCKED** | No human-reviewed dataset. The versioned packet has 8 pending records; `human_reviewed_dataset_available=false`; limitations and packet gaps are reported above |

### 8.3 Deliverables

| Deliverable | Status | Note |
|---|---|---|
| Versioned JSON report schema and stable serializer | **PASS** | Schema `1.0`, canonical ordering, digest |
| PDF template/rendering service with sanitization | **PASS** | ReportLab, no HTML engine, escaped/bounded |
| Portable case manifest/export/verifier | **PASS** | Deterministic ZIP, manifest, in-process and offline verifier |
| Evidence retrieval and optional backward-slice context service | **DECIDED / DEFERRED** | Bounded persisted-evidence retrieval implemented; ADR-016 defers a real method-level backward slice because no call/data-flow graph exists |
| Read-only brief service and structured-output verifier | **PASS** | Providers, consent, schema validation, server-side citation checker; no-graph limitation stated |
| Human-reviewed claim-support benchmark and model-provider controls | **BLOCKED** | Controls and review workflow pass; the packet is fully pending, so no human-reviewed benchmark can run |

---

## 9. Handoff

Phase 14 is **not ready**. Phase 13 remains **PARTIAL** until a live **local** model completes a real call and a real person completes the review packet. The 2026-10-25 external NVIDIA run is real evidence for one opt-in provider, but it does not verify the local-first path and does not satisfy the human-review gate.

The two remaining blockers are precise:

1. Install/start Ollama with `llama3.1:8b` (or an approved equivalent), enable the local brief path, and record a real generation plus timeout/refusal/malformed-output behavior. The current environment has no `ollama` binary, no model, no `127.0.0.1:11434` service and no Ollama container image.
2. Have a real reviewer complete all 8 packet records in `docs/ai/brief-claim-review-packet-v1.json`, export the annotations, run `evaluate_claims`, and publish the result as human-reviewed agreement — not model accuracy.

The scope questions are now decided: ADR-016 defers backward slicing; ADR-017 accepts explicitly unsigned packages and defers signing to a scoped trust-anchor capability. These decisions do **not** turn the blocked quality gates into passes.

The core reporting, package and read-only brief functionality is complete and can be consumed, with the stated limitations. Moving large package builds out of the API process remains a future hardening item.

---

## 10. Closure audit and Phase 14 readiness (2026-10-22)

### 10.1 Closure gate table

| Gate | Status | Actual evidence |
|---|---|---|
| A. Live local-model verification | **BLOCKED (local) / EXTERNAL PASS** | At closure: `command -v ollama` found nothing; `curl http://127.0.0.1:11434/api/tags` was refused (HTTP `000`); `docker images` contained no Ollama image; `ai_capability_status()` reported `enabled=false`, provider `ollama`, model `llama3.1:8b`, reason `AI_BRIEF_ENABLED=false`. On 2026-10-25 an operator-supplied external NVIDIA endpoint passed a direct probe, generation, HTTP workflow and browser run (ADR-023). The local path and its timeout/refusal/malformed-output behavior remain unverified. The deterministic provider path is covered: `pytest tests/test_brief_service.py tests/test_brief_eval.py -q` → **25 passed** (historical) |
| B. Human-review workflow and dataset | **WORKFLOW READY / GATE BLOCKED** | Checked-in packet validates against its schema; `review_claims status` → `claim_count=8`, `pending=8`, `reviewed=0`, `unresolved=0`, `human_reviewed_dataset_available=false`. The packet records five known gaps and the shortfall from the preferred 30 records. No human identity or judgment was supplied. The guide and 15 workflow/harness tests exist |
| C. Backward-slice scope | **DECISION PASS / CAPABILITY DEFERRED** | ADR-016. `apiref.py` reports invoked references and caller methods but explicitly has no call graph, taint analysis or source-to-sink claim; the Phase 09 graph has record-relationship edges, not call edges; Quark normalizes behavioural rule evidence, not a method path. Context, capability status and stored brief limitations now state the absence |
| D. Package-signing scope | **DECISION PASS / SIGNING DEFERRED** | ADR-017. Manifest records `signed=false`, `signature=null`; both verifiers refuse a signature claim; the API verification response and offline CLI carry `signed=false`, `signature_verified=false` and an integrity-scope sentence; the reports page shows an unsigned-package notice with a test. No signing key or fake trust root was added |

Final closure re-verification on 2026-10-23, after exposing the three unsigned/integrity fields through `PackageVerification` and the API: **896 collected, 888 passed, 8 skipped, 83.83% coverage**; **46 passed** in the package-verification API/result and published-contract regression; **98 frontend tests**; ruff, format, mypy, typecheck, lint, production build and both contract checks pass. **These are historical counts; the current 2026-10-25 results are in §11.**

### 10.2 Phase 14 readiness

Phase 14's stated prerequisites are the accepted Phase 02 retention/storage foundation and the Phase 11 authorization/API/provenance model. Those prerequisites exist. Phase 13 closure, however, is a gate before starting new implementation, and its live-model and human-review gates are unresolved.

| Readiness criterion | State | Evidence | What would change it |
|---|---|---|---|
| Phase 13 live local model | **NOT READY** | Local gate blocked; no Ollama binary, service, model or image. External NVIDIA path passed once on 2026-10-25 (ADR-023) | Run the real local model and record success/failure/timeout/refusal behavior |
| Phase 13 human-reviewed support metric | **NOT READY** | 8 packet records pending; zero human-reviewed annotations | Complete, export and evaluate the packet with a real reviewer |
| Backward-slice omission resolved | **READY (decision)** | ADR-016; explicit limitation in status/context/brief | A future method-level graph and gated slice implementation |
| Unsigned-package omission resolved | **READY (decision)** | ADR-017; manifest, verifier and UI all state unsigned | A scoped signing/trust-anchor capability |
| Phase 13 regression | **READY** | 1003 backend tests passed, 8 skipped, 82.88% coverage; 136 frontend tests; ruff/mypy/typecheck/lint/format/build/contract/contrast pass | Re-run after any further code change |
| Phase 02 retention/storage prerequisite | **READY** | Phase 02 accepted: retention policy foundation, content-addressed store, provenance and backup/restore (`PHASE-02-REPORT.md`) | — |
| Phase 11 authorization/API/provenance prerequisite | **READY** | Phase 11 accepted: ownership-before-role authorization, versioned API and append-only audit (`PHASE-11-REPORT.md`) | — |
| Phase 14 implementation | **NOT STARTED** | Deliberately untouched | Start only after the two Phase 13 quality gates are genuinely evidenced |

**Overall: NOT READY to begin Phase 14.** The repository's core Phase 13 execution is done, but the phase's own AI-quality gate is blocked by unavailable live-model and human-review evidence. Starting Phase 14 now would violate the phase-order rule and would present a partial phase as complete.

### 10.3 Constraints affecting this closure

- At original closure the workspace was **not a git repository**. It now has Git history and GitHub Actions, but the §4 runs remain local; no reviewed commit or hosted run is claimed for this addendum.
- `DroidTrace_PS02_Master_Dossier_v5.md` is absent from the repository and nearby directories. The full official PS-02 statement remains unavailable under OQ-001, so the ADR decisions rely on the available phase plans and verified code, not a newly discovered official mandate.
- No uploaded APK was executed. The only live external model call recorded here is the operator-supplied NVIDIA run in ADR-023; no TI provider was contacted. No Docker socket, signing key, reviewer identity or hidden consent was created.

---

## 11. 2026-10-25 remediation addendum

This addendum records the brief/package remediation performed after the Phase 13 closure report. It does not change the phase verdict: the local-model and human-review gates are still unresolved.

### 11.1 Defects fixed

| Defect | Fix | Regression evidence |
|---|---|---|
| A passing citation check was labelled `supported`, which overstated a structural check as semantic support | The enum is now `citation_resolved`; stored pre-change briefs with `supported` are coerced on read without rewriting the payload. The UI says “citations resolved” and explains the limitation | `test_brief_service.py` schema/validation tests; `test_a_legacy_supported_state_is_read_as_citation_resolved`; frontend “withholds rejected brief text and labels support as structural” |
| Rejected brief text was rendered in ordinary responses and the UI, so a refusal could read as a weaker claim | Rejected text remains in the stored payload for audit but is withheld from generate/list/read responses. The single-brief read route discloses it only with `disclose_withheld=true`; the UI shows reason, claimed type and citations without the model sentence | `test_rejected_text_is_withheld_from_the_returned_and_read_brief`; `test_rejected_brief_text_is_withheld_until_explicitly_disclosed`; frontend test above |
| A citation from another case could reach the checker as an allowed reference if the caller supplied the wrong allowed set | `check_claim` resolves against the current report's finding ids; a cross-case id is rejected with the citation reason | `test_a_finding_from_another_case_cannot_be_cited` |
| A malformed package artifact path or finding-id list could raise instead of producing a named verification failure | `verify_package_bytes()` checks the path is a string before using it and reports malformed finding-id entries as failures | `test_an_artifact_with_a_non_string_path_is_a_failure_not_a_crash`; `test_a_malformed_finding_id_list_is_a_failure_not_a_crash` |
| The stored-package download did not re-verify the bytes against the recorded package digest | `read_stored_package()` refuses a missing or mismatched digest; the API returns the documented export error instead of changed bytes | `test_a_stored_package_download_refuses_a_digest_mismatch`; `test_a_stored_package_whose_digest_changed_is_not_downloaded` |
| Overlong model citations could grow the refusal record without a bound | Refs are cleaned and capped at 20 entries / 128 characters; reasons and claimed types are length-bounded | `test_an_overlong_model_citation_is_bounded_in_the_refusal_record` |

The human-review packet itself was **not** edited. `docs/ai/BRIEF_CLAIM_REVIEW_WORKSHEET.md` was added as reviewer material: it extracts all 8 pending claims, citations, allowed findings, machine candidate labels (clearly labelled non-human), blank verdict fields and the exact CLI workflow. It is not a review.

### 11.2 Current gate results

All commands below were executed on 2026-10-25 in this workspace. The backend suite used the PostgreSQL `droidtrace_test` database; the 8 skipped tests are the live object-store tests that require an endpoint.

| Check | Command | Actual result |
|---|---|---|
| Backend full suite + coverage | `cd backend && .venv/bin/python -m pytest tests -q --cov=src/droidtrace --cov-report=term --cov-fail-under=80` | **1003 passed, 8 skipped** (1011 collected); **82.88%** coverage, above the 80% gate |
| Phase 13 focused suite | `cd backend && .venv/bin/python -m pytest tests/test_brief_service.py tests/test_brief_eval.py tests/test_claim_review.py tests/test_pdf_service.py tests/test_report_export_service.py tests/test_report_schema.py tests/test_report_service.py tests/test_reports_api.py -q` | **103 passed** |
| Package-verification API/result + contract | `cd backend && .venv/bin/python -m pytest tests/test_reports_api.py tests/test_report_export_service.py tests/test_api_contract.py -q` | **52 passed** |
| Ruff lint (backend + shared) | `backend/.venv/bin/ruff check backend/src backend/tests shared/evidence-contracts/python` | **All checks passed** |
| Ruff format check (backend + shared) | `backend/.venv/bin/ruff format --check backend/src backend/tests shared/evidence-contracts/python` | **176 files already formatted** |
| Strict mypy (backend) | `backend/.venv/bin/python -m mypy backend/src` | **Success: no issues in 103 source files** |
| API contract | `backend/.venv/bin/python scripts/generate_api_contract.py --check` | **in sync** |
| Frontend tests | `npm --prefix frontend run test` | **136 passed in 18 files** (reports page: 8) |
| Frontend typecheck | `npm --prefix frontend run typecheck` | **pass, no output** |
| Frontend lint | `npm --prefix frontend run lint` | **0 errors, 4 pre-existing `no-img-element` warnings** |
| Frontend format | `npm --prefix frontend run format:check` | **all matched files use Prettier** (after formatting the two edited report files) |
| Frontend contract | `npm --prefix frontend run contract:check` | **67 models compared, 0 disagreements** |
| Contrast | `npm --prefix frontend run contrast:check` | **every colour pair meets WCAG 2.2 (70 checks)** |
| Frontend production build | `npm --prefix frontend run build` | **compiled successfully**; 15 static pages generated; reports route builds |
| Review packet status | `cd backend && .venv/bin/python -m droidtrace.tools.review_claims status --packet ../docs/ai/brief-claim-review-packet-v1.json` | **8 pending, 0 reviewed, 0 unresolved**; `human_reviewed_dataset_available=false` |

**Not run in this addendum:** the worker suite, worker lint/format/mypy, the cross-component quality suite, Docker image builds and a browser end-to-end suite. No worker code was changed by this remediation. The 2026-10-25 NVIDIA live run is recorded in ADR-023; it was not repeated for this addendum.

### 11.3 Live-provider and human-review status

- **External NVIDIA evidence (2026-10-25):** genuine operator-supplied evidence for one opt-in configuration. The direct probe, generation, HTTP workflow and browser flow passed. It is recorded in ADR-023 and is not a claim about local Ollama, other vendors or production reliability.
- **Local Ollama:** still unverified. No binary, service, model or container image was found; the local path remains fake-tested.
- **Human claim review:** still blocked. All 8 records are pending; no reviewer identity, timestamp, rationale or verdict has been invented. Phase 13 remains **PARTIAL**.
- **Phase 14 readiness:** unchanged and **NOT READY** until the local-model and human-review gates are genuinely evidenced.

The next exact action is for a real reviewer to open `docs/ai/BRIEF_CLAIM_REVIEW_WORKSHEET.md`, verify each claim against the saved report or finding record named by the allowed id, and record decisions through `review_claims record`. A separate operator action is required to install and run a local Ollama model for the local-provider gate.
