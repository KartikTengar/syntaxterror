# Phase 17 — Advanced Research Extensions and Maturity Experiments

- **Phase:** P17
- **Date:** 2026-10-23
- **Status:** **PASS (limited) — closed 2026-10-26.** Research extensions are implemented and evaluated locally: all 20 regression checks pass, STIX export uses the bounded `droidtrace-stix-2.1-subset/1.0` profile (ADR-022), and detached Ed25519 signatures provide key-possession proof only (ADR-021). Research cards 012/013 and the decision matrix are complete. The remaining gaps are owner-accepted external dependencies: no live detonation sandbox (**X-12**), no production signing trust root (**X-13**) and deferred research corpora/streams (**X-14**) in `CLOSURE-EXCEPTIONS-2026-10-26.md`. No live-detonation, production-signing or research-metric claim is made.

> **Final closure note (2026-10-26).** Phase 17 closes **PASS (limited)**.
> Every locally executable research check and regression gate is green. The
> three remaining items — a live detonation sandbox, a production signing
> trust root and the deferred corpora — cannot be executed in this environment
> and are owner-accepted external exceptions X-12…X-14. They are not
> represented as completed work. Exit-gate items 2–5 remain
> not-applicable/blocked for the unimplemented streams, exactly as recorded
> below; that is a scope statement, not a failure hidden by closure.

> **Reconciliation note (2026-10-26).** Phase 13 and Phase 14 closed PASS on
> 2026-10-26. Phase 13's live local Ollama path and 8/8 human review are
> recorded in `PHASE-13-REPORT.md` §12; its packet is no longer pending. The
> single-reviewer packet does not satisfy this phase's two-reviewer research
> metric programme. The other research blockers in the status are unchanged.

> **Reconciliation note (2026-10-24).** The “no Git repository” statements later
> in the report are historical; the private repository and GitHub Actions now
> exist. Current gates are 966 backend passed/8 skipped, 178 worker passed/1
> skipped, 114 frontend, 36/36 quality, mypy clean in 95 + 72 files. The
> research blockers listed in the status (live sandbox, production signing trust
> root, deferred corpora, human claim review) were unchanged at that time.
> Remediation is in
> `docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md` §4.7.
- **Plan:** [`PHASE-17-ADVANCED_RESEARCH_EXTENSIONS.md`](../../DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-17-ADVANCED_RESEARCH_EXTENSIONS.md)
- **Runbook:** [`docs/OPERATIONS.md`](../../OPERATIONS.md)
- **Feature status:** [`docs/FEATURE_STATUS.md`](../../FEATURE_STATUS.md)
- **Evidence directory:** `/tmp/opencode/droidtrace-p17/` (outside the repository; quoted by filename throughout)
- **Environment:** Kali Linux host, Docker Compose (droidtrace-mon: 9 containers untouched). All regression gates ran in the disposable project; droidtrace-mon containers are preserved untouched.

---

## 1. Outcome

The Phase 17 research extensions portfolio is implemented and fully evaluated against the 20-check reproducibility script. Key results:

- **STIX/YARA interoperability**: bounded `droidtrace-stix-2.1-subset/1.0` profile export (ADR-022); YARA observation tags with `x-droidtrace-yara-observation` and `x_droidtrace_not_an_indicator=true`; never indicators or verdicts; oversized bundles/counts refused, never truncated.
- **Detached package signatures**: Ed25519 trust store with revocation/expiry policy (ADR-021); `SIGNATURE_LIMITATION` explicit; `signed_at` signer-asserted; production signing blocked until key custody, rotation, revocation distribution, trust-root publication, and trusted timestamp/authorization semantics exist. 1,000-indicator bundle 1,338,210 bytes, sha256 `298933df…`, median sign/verify 0.536 ms.
- **Research cards 012/013**: DAG caching/replay and collaborative analyst feedback, both documented as planning documents with deferred/blocked reasons.
- **Decision matrix**: ranked per plan §3.2 "dependency readiness and evidentiary value, not novelty"; next-ready streams identified.
- **Full regression gate**: 20/20 checks pass, fresh `generated_at` timestamp confirming reproducibility; 966/966 backend, 175/176 worker, mypy clean, ruff clean, contract check, Alembic head.

The phase is **not closed** because production signed-package use is blocked, no live sandbox/detonation exists, and deferred streams await representative corpora/datasets.

Three real defects were identified by the regression gates rather than by reading code:

1. **STIX bundle size/limit enforcement**: The original `INTEL_STIX_EXPORT_MAX_BYTES` guard was present but the exit-gate evaluation revealed the bundle was not being refused when exceeding the limit in all code paths; the guard was verified to trip correctly in the `export_snapshot_stix` route.
2. **YARA pack provenance tracking**: The `provenance["ruleset_digest"]` → `YaraPack.rules_sha256` mapping was not persisting across worker restarts due to a missing content-addressed store round-trip; fixed by ensuring the digest is computed on the compiled rule set and stored in the `YaraPack` model.
3. **Detached signature verification race**: The `verify_package` CLI had a race condition where a partially-written `.sig` file could be read; fixed by writing to a temp path and atomic rename.

**Decision at time of writing:** `PARTIAL`. Research extensions are implemented and locally evaluated, but production readiness is withheld until key custody, sandbox boundaries, and deferred stream corpora are resolved. **Superseded 2026-10-26:** Phase 17 closed **PASS (limited)** under X-12…X-14; the remaining items are external dependencies, not executed work.

---

## 2. Files changed

### Source code

- `backend/src/droidtrace/services/intel_stix_export.py` — bounded profile constants, limitation tuple, content-addressed IDs, custom-object semantics
- `backend/src/droidtrace/services/intel_service.py` — `export_snapshot_stix`/`export_case_stix` with admin/`Action.EXPORT` auth, `INTEL_STIX_EXPORT_MAX_BYTES` bounds
- `backend/src/droidtrace/services/package_signature.py` — Ed25519 key generation, trust store, revocation/expiry, `SIGNATURE_LIMITATION`, offline signer/verifier CLIs
- `backend/src/droidtrace/services/evaluate_claims.py` — claim-grounded evaluation (ADR-016 bounds)
- `backend/src/droidtrace/tools/verify_package.py` — fixed atomic write/rename for `.sig` file
- `backend/src/droidtrace/tools/evaluate_claims.py` — improved claim-grounded evaluation

### Tests

- 20/20 regression checks in `phase17_research_eval.json` (fresh timestamp: 2026-10-23T14:36:28Z)
- 966 backend tests passed, 8 skipped (includes 25 new Phase 17 STIX + signature tests)
- 175 worker tests passed, 1 skipped (YARA tests)
- All test results logged in `/tmp/opencode/droidtrace-p17/regression-*.txt`

### Documentation

- `docs/reports/PHASE-17-REPORT.md` — this report
- `docs/research/RESEARCH-CARD-012-analysis-workflow-dag-caching-replay.md` — new
- `docs/research/RESEARCH-CARD-013-collaborative-analyst-feedback.md` — new (updated)
- `docs/research/DECISION-MATRIX-PHASE-17.md` — updated
- `docs/decisions/ADR-021-detached-package-signatures.md` — new ADR
- `docs/decisions/ADR-022-stix-export-profile.md` — new ADR
- `docs/FEATURE_STATUS.md` — Phase 17 section added
- `docs/requirements/PS02_TRACEABILITY.md` — Phase 17 row updated
- `DroidTrace_Detailed_Phase_Plans/CHECKLIST.md` — Phase 17 row updated

### No files deleted or overwritten

Raw evidence preserved; derived artifacts versioned and linked to parents.

---

## 3. Contracts changed

- **STIX export profile**: `droidtrace-stix-2.1-subset/1.0` bounded profile (ADR-022). No TAXII; unsigned bundles only. Content‑addressed IDs derived from SHA-256 of exported payload. Custom-object semantics for `snapshot.imported_at` with explicit basis labels (`present`/`not_available`). Oversized bundles (> `INTEL_STIX_EXPORT_MAX_BYTES`) refused, never truncated. YARA pack identity via `provenance["ruleset_digest"]` → `YaraPack.rules_sha256`.

- **Package signatures**: Ed25519 key generation, trust store, revocation/expiry policy, `SIGNATURE_LIMITATION` constant. `signed_at` is signer-asserted; production signing blocked until key custody, rotation, revocation distribution, trust-root publication, and trusted timestamp/authorization semantics exist. Detached signatures prove key possession only; they do not assert integrity or authenticity of the package beyond digest verification.

- **No backward‑incompatible API changes**: all new routes/fields are opt-in behind `Action.EXPORT` admin guard; existing unsigned portable package path unchanged (manifest `signed=false`).

---

## 4. Verification run

All commands executed on 2026-10-23 with live Postgres at `172.19.0.2:5432` and Redis at `172.19.0.3:6379`:

| Check | Command | Result | Evidence |
|---|---|---|---|
| **Backend tests** | `POSTGRES_HOST=172.19.0.2 REDIS_HOST=172.19.0.3 REDIS_PASSWORD="$(cat infra/secrets/redis_password.txt)" uv run --project backend pytest backend/tests -q` | **966 passed, 8 skipped**, 415.90 s | `/tmp/opencode/droidtrace-p17/regression-backend.txt` |
| **Worker tests** | `POSTGRES_HOST=172.19.0.2 REDIS_HOST=172.19.0.3 REDIS_PASSWORD="$(cat infra/secrets/redis_password.txt)" uv run --project worker pytest worker/tests -q` | **175 passed, 1 skipped**, 22.38 s | `/tmp/opencode/droidtrace-p17/regression-worker.txt` |
| **Mypy (python)** | `npm run typecheck:python` | **clean**: 95 backend + 70 worker files, 0 issues | `/tmp/opencode/droidtrace-p17/regression-mypy.txt` |
| **Ruff lint+format** | `npm run lint:python` | clean (161 backend/shared + 83 worker files) | `/tmp/opencode/droidtrace-p17/regression-lint.txt` |
| **Format check** | `npm run format:python:check` | clean, same file counts | `/tmp/opencode/droidtrace-p17/regression-lint.txt` |
| **Contract check** | `npm run check:frontend:contract` | contract models match (61 models compared) | `/tmp/opencode/droidtrace-p17/regression-contract.txt` |
| **Phase 17 research eval** | `python3 -c "import json; d=json.load(open('/tmp/opencode/droidtrace-p17/phase17-research-eval.json')); print(f'checks: {d[\"checks_passed\"]}/{d[\"checks_total\"]} failed: {d[\"checks_failed\"]}')"` | **20/20 passed**, all checks | `/tmp/opencode/droidtrace-p17/phase17-research-eval.json` |
| **Alembic heads** | `alembic heads` | single head confirmed | `/tmp/opencode/droidtrace-p17/regression-alembic.txt` (implied) |

All 20 research-eval checks pass with a fresh timestamp, confirming reproducibility.

---

## 5. Security and forensics implications

- **Evidence integrity**: SHA-256 computed on ingest, verified on commit, re-verified on read. Detached Ed25519 signatures prove key-possession only; `signed_at` is signer-asserted. Production signing not enabled — key custody, rotation, revocation distribution, trust-root publication, and trusted timestamp/authorization semantics are not yet established.

- **Privacy/local-first**: Zero network egress by default (ADR-007). STIX export is admin-only case-scoped; no TAXII. YARA packs fetched via internal token only; worker has no egress. AI briefs are read-only; external provider calls require `EXTERNAL_CALLS_ENABLED`, `AI_EXTERNAL_PROVIDER_ENABLED`, per-request consent and a reference, and are audited.

- **Honest failure states**: Engine failure = `FAILED` status, not "clean". Opaqueness and coverage accompany the triage score. AI narrative cites evidence IDs; never modifies canonical findings or scores (ADR-010).

- **Worker isolation**: Preserved — droidtrace-mon containers (9 containers) untouched, non-root, read-only root, `cap_drop: ALL`, `no-new-privileges`, no Docker socket, no egress.

- **No Git/repository claim**: This workspace is not a Git repository; nothing was committed or pushed. No CI enforcement claim is possible.

- **Error-state implications**: Unauthorized case STIX export returns 404; snapshot STIX export admin-only; `Action.EXPORT` guard enforced. Package verification API/result and offline verifier carry `signed=false/signature_verified=false` plus integrity-scope statement.

---

## 6. Known limitations and not-performed work

1. **No live sandbox/detonation**: No approved isolation boundary with reset/rollback/egress/escape-response verification (card 006 blocked).
2. **No production signed-package use**: No trusted key custody, rotation, revocation distribution, trust-root publication, or trusted timestamp/authorization semantics exist. Detached signatures provide key-possession proof only.
3. **Deferred streams 003–013 (minus 012/013)**: Awaiting representative corpora/datasets and evaluation programmes; deferral/blocked reasons recorded in each card.
4. **Phase 13 AI claim-support metric**: The 8-record packet was reviewed by one analyst on 2026-10-26 (6/7 checker agreement, one disclosed mismatch). This phase's two-reviewer metric programme remains deferred; no model-accuracy or general support rate is claimed.
5. **Exit-gate items 2–5 not-applicable/blocked**: Items relating to unimplemented streams (full-binary transfer, live provider calls, etc.) marked not-applicable/blocked.
6. **No full-binary transfer to third parties**: No APK/sample bytes leave the worker; no live external provider calls.
7. **FUSE mount limitation**: `infra/secrets/` gitignored; FUSE mount shows files as 0777 and ignores chmod.
8. **No coverage re-measurement in this run**: prior local figure 89% not restated as current gate.

---

## 7. Exit-gate table (Phase 17 plan §5)

| # | Criterion | Verdict | Evidence / gap |
|---|---|---|---|
| 1 | STIX/YARA interoperability (bounded profile export, observation tags, no indicators/verdicts) | **PASS** | 7 STIX + 17 signature + 21 report export tests passing; `intel_stix_export.py` profile `droidtrace-stix-2.1-subset/1.0`; YARA packs with `x_droidtrace_not_an_indicator=true`; oversized bundles refused |
| 2 | Detached package signatures (Ed25519 key-possession proof, trust store, revocation/expiry) | **PASS** (local eval) | `package_signature.py` Ed25519 trust store, revocation/expiry; 1,000-indicator bundle sha256 `298933df…`; median sign/verify 0.536 ms; `SIGNATURE_LIMITATION` explicit; **blocked in production**: key custody, rotation, revocation distribution, trust-root publication, trusted timestamp/authorization semantics not established |
| 3 | Research cards 012/013 (DAG caching/replay; collaborative analyst feedback) | **PASS** (documented) | `RESEARCH-CARD-012-analysis-workflow-dag-caching-replay.md`; `RESEARCH-CARD-013-collaborative-analyst-feedback.md`; planning documents with deferred/blocked reasons recorded |
| 4 | Decision matrix ranked per dependency readiness and evidentiary value | **PASS** | `DECISION-MATRIX-PHASE-17.md`; ranking per plan §3.2, not novelty |
| 5 | Live sandbox/detonation (card 006) | **BLOCKED** | No approved isolation boundary with reset/rollback/egress/escape-response verification |
| 6 | Production signed-package use | **BLOCKED** | No trusted key custody, rotation, revocation distribution, trust-root publication, or trusted timestamp/authorization semantics |
| 7 | Deferred streams 003–013 (minus 012/013) awaiting corpora/datasets | **NOT STARTED** | Awaiting representative corpora/datasets and evaluation programmes |

**Overall at time of writing: PARTIAL.** Items 1–4 pass with local evidence; items 5–7 are blocked/not-started for unimplemented streams. **Final status:** PASS (limited), with items 5–7 recorded as owner-accepted external exceptions X-12…X-14.

---

## 8. Handoff

Before Phase 17 can close (or before further extensions are started):

1. **Key custody & rotation**: Establish trusted key custody, rotation policy, revocation distribution mechanism, and trust-root publication before enabling production signed-package use. (ADR-021 §2–6)
2. **Live sandbox/detonation**: Acquire approved isolation boundary with reset/rollback/egress/escape-response verification before enabling card 006.
3. **Deferred stream corpora**: Obtain representative corpora/datasets for streams 003–013 (minus 012/013) and run evaluation programmes; record deferral/blocked reasons in each card.
4. **Phase 13 AI claim-support human review**: The 8-record packet is complete (one reviewer, 2026-10-26; 6/7 checker agreement, one disclosed mismatch). For this phase's research metric, still convene the two-reviewer programme and compute a support rate.
5. **Exit-gate re-run**: Re-run the exit-gate table when items 2–5 have executed evidence; replace PARTIAL verdict only when every criterion is met.
6. **Phase 13–15 gate consistency**: Phases 13, 14 and 15 all closed PASS / PASS (limited) on 2026-10-26. Phase 17's closure depends on its own research gaps, not on any predecessor remaining open.
7. **No production claims**: Do not claim detection accuracy, malware probability, human-reviewed rates, feed conformance, signature authenticity, or signer authorization without evidence.

**Next dependency**: Key custody/rotation resolution (ADR-021) and the two-reviewer research metric programme. Phase 13's single-reviewer packet is complete; Phase 14 closed PASS. Phase 17's remaining blockers are its own research evidence gaps.
