# Phase 15 — Security Validation, Benchmarking and Quality Engineering

- **Phase:** P15
- **Date:** 2026-10-23 (technical evidence refreshed 2026-10-25; predecessor gate reconciled 2026-10-26)
- **Status:** **PARTIAL (technical gates green; own closure decision pending)** — the hosted-CI and worker-type-check blockers recorded when this report was written are resolved. GitHub Actions run `40193638691` on `main` at `e0f7571` passed all six jobs, including the Phase 15 quality suite and the coverage gate; backend mypy is clean in 103 files and worker mypy in 72 files. A live local Ollama model was exercised through the existing health, brief and assessment routes, with a negative control proving typed failure and no remote fallback. Phase 13 and Phase 14 both closed PASS on 2026-10-26, so the sequential predecessor gate is satisfied. Phase 15 remains PARTIAL because its own closure decision has not been recorded and the documented limits in §6 remain. Current local results: backend **1023 passed/8 skipped, 87% coverage**, worker **178 passed/1 skipped**, frontend **136 passed**, quality **36 passed**, mypy **103 + 72 files clean**.
- **Plan:** [`DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-15-SECURITY_VALIDATION_BENCHMARK_QUALITY.md`](../../DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-15-SECURITY_VALIDATION_BENCHMARK_QUALITY.md)
- **Threat model:** [`docs/security/THREAT_MODEL.md`](../security/THREAT_MODEL.md)
- **Residual risks:** [`docs/security/RESIDUAL_RISK_REGISTER.md`](../security/RESIDUAL_RISK_REGISTER.md)
- **Protocol:** [`docs/testing/PHASE-15_TEST_AND_BENCHMARK_PROTOCOL.md`](../testing/PHASE-15_TEST_AND_BENCHMARK_PROTOCOL.md)
- **Demo:** [`docs/testing/PHASE-15_CLEANROOM_DEMO.md`](../testing/PHASE-15_CLEANROOM_DEMO.md)

---

## 1. Outcome

Phase 15 has been implemented and exercised locally:

- A 16-fixture synthetic corpus with a versioned manifest, generated from
  source, gitignored, digest-verified and accompanied by two explicitly
  unresolved external entries.
- A deterministic benchmark over six real probes with three iterations, raw
  output retention, environment capture and expected-versus-actual checks.
- Structure-aware fuzz, hostile-archive, package-boundary, STIX/YARA, indicator,
  XML and traversal tests.
- Failure-recovery and idempotency evidence from the existing lifecycle suites.
- A clean-room workflow rehearsal with upload, analysis, findings, report, PDF,
  package, local verification and API verification.
- Threat model, residual-risk register, test/benchmark protocol, demo and
  known-limitations documentation.
- A report/export defect found by the clean-room run and regression-tested.
- A live local Ollama run through the existing API workflows: forced health
  probe, one saved brief, one saved assessment, and a citation check against
  the saved report.
- A negative control: with Ollama stopped, the same routes returned typed
  `AI_UNAVAILABLE` failures, stored no brief or assessment, and did not fall
  back to the configured remote provider.

The technical blockers recorded when this report was first written are
resolved or re-scoped:

1. **Hosted CI exists and passes.** GitHub Actions run `40193638691` on `main`
   at `e0f7571` completed successfully in all six jobs (`Lint & Typecheck`,
   `Dependency Audit`, `Tests`, `License Check`, `Build Images`, `Compose Smoke
   Test`). The `Tests` job runs `pytest tests/quality`, the component suites and
   the `fail_under=80` coverage gate. The run predates the current uncommitted
   diff; that diff was verified locally with the commands in §4. No deliberately
   failing hosted run was produced, so negative CI evidence is limited to the
   local mutation-sensitivity test.
2. **The full Python type gate is green.** Backend mypy reports 0 issues in
   **103 files**; worker mypy reports 0 issues in **72 files** using the locked
   `uv` environment.
3. **A live local model now exists.** Ollama `v0.40.11` served
   `qwen2.5:0.5b` on the Docker bridge gateway with `OLLAMA_NO_CLOUD=true`.
   The successful path used the existing `/ai/health`, brief and assessment
   API routes, not a direct model call.

The predecessor gate is now satisfied:

1. **Phase 13 and Phase 14 both closed PASS on 2026-10-26.** Phase 13 closed
   with a live local Ollama run and an 8/8 human review (7 compared, 6
   agreements, one disclosed mismatch; 6/7 checker agreement, not model
   accuracy). Phase 14 closed with live MalwareBazaar/URLhaus evidence. The
   repository's sequential predecessor rule no longer blocks Phase 15.

Phase 15 remains **PARTIAL** for its own reasons, not because of Phase 13:

1. **Its own closure decision has not been recorded as PASS.** The technical
   gates are green for the tested surfaces, but the limitations in §6 remain
   (synthetic corpus, no real-world detection metric, no coverage-guided
   fuzzing, no soak test, no external penetration test, no browser E2E for the
   Phase 15 clean-room flow, and a point-in-time rather than continuous
   live-provider/live-model evidence base).
2. **Closing the predecessor gate does not close this phase.** The phase needs
   an explicit decision against its own documented limits. This report does not
   make that decision.

**Decision:** `PARTIAL` pending Phase 15's own closure decision. The Phase 15
implementation and technical gates are green for the tested surfaces, and no
unsupported detection rate is claimed. The remaining Phase 15 caveats are
recorded in §6.

---

## 2. What was built

### 2.1 Versioned synthetic corpus

`tests/quality/corpus.py` generates every fixture from source with fixed ZIP
timestamps and deterministic bytes. `tests/quality/corpus-manifest.json` records:

- fixture id, purpose, path, size and SHA-256;
- split (`control`, `evaluation`, `unresolved`);
- expected probe results where deterministic;
- synthetic source, generator, licence and redistribution notes;
- safety flags: no application execution, no host archive extraction, no
  network egress, no real credentials;
- label provenance and contamination notes;
- known limitations.

The corpus contains **18 manifest entries**: 16 generated fixtures (2 controls,
14 evaluation fixtures) and 2 unresolved external entries (OWASP MASTG and
DroidBench). Unresolved entries have no bytes and are excluded from every
denominator.

Current integrity values:

- manifest file SHA-256:
  `cb500339b987a4e2472b45eb6e2cf720d6931857bfa795c2f7753f605a2ffd03`
- corpus digest:
  `2cdb50a15543138ff43d81787f745764720104b2db10e0e9a946201006a44be8`

Every generated label is `human_reviewed=false` and
`source=synthetic_expectation`. The corpus is not a real-world benchmark.

### 2.2 Benchmark harness

`tests/quality/benchmark.py` executes six real probes:

| Probe | Code path |
|---|---|
| `static.analyse` | static-engine runner as a subprocess |
| `zip.inventory` | ZIP inventory adapter |
| `stix.parse` | bounded STIX parser |
| `indicator.normalize` | shared indicator normalizer |
| `yara.normalize` | shared YARA normalizer |
| `trace.replay` | deterministic trace replay |

Default run: three iterations per expected probe, 60-second timeout, raw output
written under `artifacts/phase15/benchmark/raw/`, environment manifest written
separately, deterministic signatures exclude wall-clock time and memory.

The benchmark explicitly sets:

```text
accuracy_claimed = false
real_malware_claimed = false
synthetic_ground_truth = true
unresolved_entries_excluded_from_denominator = true
```

Result from the recorded run:

| Metric | Result |
|---|---:|
| Probe runs | 48 |
| Completed | 39 |
| Rejected (expected invalid/unsupported input) | 9 |
| Failed | 0 |
| Expected checks | 48 |
| Expected checks passed | 48 |
| Deterministic failures | 0 |
| Fixtures available | 16 |
| Fixtures unresolved | 2 |
| Expected-check pass fraction | 1.0 |
| Child max RSS | 61,572 KB |
| Peak traced bytes | 350,807 |

Selected timings (descriptive, not a service-level guarantee):

| Probe | Count | Median | Max |
|---|---:|---:|---:|
| `static.analyse` | 18 | 788.262 ms | 872.791 ms |
| `zip.inventory` | 9 | 1.574 ms | 5.955 ms |
| `stix.parse` | 6 | 0.807 ms | 34.252 ms |
| `trace.replay` | 6 | 1.905 ms | 4.812 ms |
| `indicator.normalize` | 3 | 1.056 ms | 1.287 ms |
| `yara.normalize` | 6 | 0.346 ms | 0.639 ms |

Environment: `local-linux-x86_64`, Kali kernel `7.1.5+kali-amd64`, 8 CPUs,
x86_64, Python 3.11.17, Androguard 3.3.5, APKiD 2.1.3, YARA 3.11.0,
Pydantic 2.7.1, no hostname and no attempted egress.

### 2.3 Fuzz and security regression harnesses

`tests/quality/test_phase15_fuzz.py` covers:

- random/mutated ZIPs with traversal-shaped names and bounded entry counts;
- malformed APK structures through the real static runner;
- random and deeply nested STIX/JSON documents;
- bounded YARA normalization;
- trace replay and indicator normalizer fuzzing;
- deep nesting limits in shared report parsing.

`tests/quality/test_phase15_security.py` covers:

- archive traversal without host writes;
- static-engine refusal to follow archive paths;
- compression-bomb bounds;
- XXE/entity inertness;
- YARA provenance mismatch refusal;
- STIX injection text remaining data;
- STIX byte/object limits;
- URL userinfo/fragment removal;
- malformed DEX remaining a partial result with errors.

`backend/tests/test_phase15_package_guards.py` covers non-ZIP input, traversal,
symlinks, duplicate names, compression ratio and random mutation of package
bytes. The verifier returns a failed verification with named reasons instead of
raising.

`tests/quality/test_phase15_regression_sensitivity.py` mutates a STIX domain
normalization behavior in a test-only module and confirms the expected-check
path detects the change. This is a harness sensitivity check, not proof that
every future regression is covered.

### 2.4 Failure recovery and idempotency

Existing lifecycle tests were run as the Phase 15 recovery evidence:

- `backend/tests/test_analysis_lifecycle.py`: submission idempotency, duplicate
  task claims, lease loss, heartbeat rejection, late-result refusal, result
  replay refusal, retry history, crash reclamation/backoff, bounded attempts,
  deadline timeout, cancellation, operator retry and audit transitions.
- `backend/tests/test_reconciler.py`: queue order/priority, dead-worker
  reclamation, timeout finalisation, cancellation finalisation, idempotent
  reconciliation, transition recording.
- `backend/tests/test_analysis_api.py`: worker claim/heartbeat/complete flow,
  stale token refusal, queue status, raw-output persistence and retry.
- `worker/tests/test_orchestrator.py`, `test_supervisor.py`,
  `test_engine_plan.py`: worker execution, process supervision and engine plan
  selection.

Results: **76 backend tests passed in 46.94s** and **46 worker tests passed in
12.54s**. No new recovery code was required; no failure-to-clean conversion was
observed.

### 2.5 Clean-room workflow rehearsal

`scripts/phase15_cleanroom_demo.py` regenerates and validates the corpus,
requires an empty case store, uploads F-001/F-003/F-005, verifies stored
digests, runs the real local worker with `harness`, `androguard` and `apkid`,
reads findings, generates reports and PDFs, builds and downloads a package, and
verifies the package locally and through the API.

Command:

```bash
PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
  worker/.venv/bin/python scripts/phase15_cleanroom_demo.py \
  --api http://127.0.0.1:8015 \
  --require-fresh \
  --generate-corpus \
  --replace \
  --output artifacts/phase15/cleanroom-demo
```

Result: **36/36 checks passed**, case
`9de470d4-1eb3-479a-b4dd-84b073913269`.

| Fixture | Status | Analysis complete | Findings | Report | PDF |
|---|---|---|---:|---|---:|
| F-001 minimal-benign | `succeeded` | true | 3 | `fbaa66c1e2f84e59a3edcf2dd022e7d1` | 6,960 B |
| F-003 insecure-config | `succeeded` | true | 17 | `3f4298a258354eed8f00dd666115f7f5` | 11,067 B |
| F-005 corrupt-dex | `partial` | false | 3 | `50fe89bbfb344fecb21f07dbc798d4d5` | 6,974 B |

F-005 coverage was `manifest=1.0`, `permissions=1.0`, `archive_members=1.0`,
`engine_report=1.0`, `dex_classes=0.0`, skipped reason
`dex_not_parsed:classes.dex`. The partial result is visible; it is not a clean
scan.

Package: 12 artifacts, 15 ZIP files, 14 inventory entries, 74,464 bytes,
package SHA-256
`074b29d7084ce7a0b966d881239f62ab9d8abe5e1b0c46b795b17289ae32a373`,
manifest digest
`34eb0da54a4d2b5736961e0edb965c8eac9db1dad7a80149c7f3112be6629b76`.
Local and API verification passed; `signed=false` and
`signature_verified=false`.

The live rehearsal used only `harness`, `androguard` and `apkid`.
`droidtrace-static` is declared in the configuration but not registered in the
live worker catalogue. The static runner is exercised directly by the
benchmark and quality tests; this gap is recorded as R-07.

### 2.6 Defect found and fixed

The clean-room run exposed a Phase 13 defect in report generation:

- `_evidence_ref_to_report` passed a structured evidence-location dict to
  `ReportFindingEvidence.location`, which is typed as `str | None`.
- A finding with a structured location caused
  `POST /api/v1/reports/cases/{case_id}/generate` to return HTTP 500.

Fix: `_evidence_location_text` in
`backend/src/droidtrace/services/report_service.py` renders a bounded,
deterministic string, for example:

```text
manifest_element: AndroidManifest.xml <uses-permission> @name
```

Unavailable locations become `null`. `backend/tests/test_reports_api.py` now
seeds a structured location and asserts successful generation. At the time of
the original run, the selected report/package suite passed **57 tests** and the
backend full suite passed **925 tests with 8 skipped**.

**2026-10-25 follow-up defects.** The Phase 15 review also found and fixed:

- **Credential redaction could leak the token it redacted.** Bare `sk-`,
  `nvapi-` and `gsk_` tokens and the credential in `Authorization: Basic ...`
  were not sanitized correctly. `services/ai/provider.py` now replaces the
  whole credential context with a fixed marker; regressions cover bearer,
  basic, digest and bare-key forms (`test_ai_provider.py`, 11 tests).
- **Capability status and provider resolution used the raw provider instead of
  the effective fast/quality profile.** A local fast profile could be reported
  as disabled, or refused, when `AI_PROVIDER` was `disabled`. Status and
  resolution now agree (`test_brief_service.py`, 26 tests).
- **An explicit provider request could inherit the profile's model.** An
  explicit request now clears the profile provider/model so the named
  provider's own configuration is used; the profile remains a fallback only
  when no provider is named.
- **The assessment prompt did not explicitly frame the evidence as untrusted
  data.** The prompt now delimits the evidence and forbids following
  instructions inside it; `ASSESSMENT_PROMPT_TEMPLATE_VERSION` is `1.1`.
  Injection and canonical-immutability regressions were added
  (`test_ai_assessment.py`, 21 tests).
- **The Phase 15 mutation-sensitivity test targeted the removed pre-Phase-14
  inline normalizer.** It now mutates the current shared-normalizer call path
  and still detects the regression (`test_phase15_regression_sensitivity.py`,
  2 tests).
- **AI brief citations were not navigable.** Supported claims now link to the
  exact finding (`analysis_run_id` + `finding_id`); refused claims are rendered
  without a link. The AI page test covers both (`page.test.tsx`, 6 tests).

The OpenAPI document was regenerated after these changes: it now records the
assessment prompt default `1.1` and the brief support state
`citation_resolved`.

### 2.7 Quality gates

| Gate | Result (2026-10-25 unless noted) |
|---|---|
| Python lint | Pass (`ruff check`, backend/worker/shared) |
| Python format | Pass (`ruff format --check`: 176 backend/shared + 86 worker files) |
| Backend mypy | **Pass, 103 source files, 0 issues** |
| Worker mypy | **Pass, 72 source files, 0 issues** |
| Backend tests | **1023 passed, 8 skipped in 463.36s** |
| Backend coverage | **87% total**, fail-under 80% enforced |
| Worker tests | **178 passed, 1 skipped in 21.80s** |
| Worker coverage | **39% lower bound**, informational (`fail_under=0`; retained from the original run) |
| Phase 15 quality suite | **36 passed in 22.05s** |
| Frontend tests | **136 passed in 18 files** |
| Frontend lint/typecheck | 0 errors, 4 pre-existing `<img>` warnings; typecheck and format pass |
| Frontend contract | **67 models**, 0 disagreements |
| Frontend contrast | All pairs pass WCAG 2.2 |
| Frontend production build | Pass (exit 0) |
| Evidence contract sync | Pass |
| OpenAPI contract sync | Pass (`generate_api_contract.py --check`) |
| Compose configuration | Pass |
| Clean-room demo | 36/36 checks (retained from the original run) |

The worker coverage figure is not presented as a component pass. The worker
coverage configuration explicitly declares it informational and lower-bound;
the enforced threshold is the backend's 80%.

---

## 3. Contracts, data model and configuration

The Phase 15 follow-up changed the published OpenAPI contract and records the
Phase 15 assessment table; no existing table or evidence schema was rewritten.

| Area | Change | Compatibility |
|---|---|---|
| OpenAPI | Regenerated: **101 paths / 110 operations**; assessment prompt default `1.1`; brief support state `citation_resolved` | Backward-compatible reads; the stored legacy value `supported` is normalized to `citation_resolved` |
| Database | Migration `b7c8d9e0f1a2` adds `ai_assessments` and two audit enum values; head is `b7c8d9e0f1a2` | Additive only |
| Evidence contract | No schema semantic change; generated copies re-synced after the bounded parser fix | Contract version unchanged |
| Report format | Internal location rendering fix only; no report schema change | Existing saved reports remain readable |
| Test-only corpus contract | New manifest schema 1.0 (`tests/quality/corpus-manifest.json`) | No production impact; generated fixtures gitignored |
| Benchmark protocol | New test-only evidence format | No production impact |
| Configuration | No production provider default changed; the local verification used an explicit Ollama configuration with external switches off | Existing deployments unchanged |

The repository already ignores `tests/fixtures/phase15/`; no APK or sample bytes
are committed.

---

## 4. Verification actually run

All commands below were executed in this workspace on 2026-10-25 unless a row
says the result is retained from the original Phase 15 run. Values are actual
results, not estimates.

| Check | Command | Actual result |
|---|---|---|
| Corpus regeneration/validation | `PYTHONPATH="tests:shared/evidence-contracts/python:shared/static-rules/python:worker/src" uv run --project worker python -m tests.quality.corpus` | 16 fixtures generated; corpus `droidtrace-phase15-corpus v1.0.0` validated |
| Phase 15 quality tests | same `PYTHONPATH`; `uv run --project worker pytest tests/quality -q` | **36 passed in 22.05s** |
| Benchmark | same `PYTHONPATH`; `uv run --project worker python -m tests.quality.benchmark --iterations 3 --output /tmp/opencode/phase15-benchmark-2026-10-25` | **48 probe runs, 39 completed, 9 rejected, 0 failed, 48/48 expected checks, 0 deterministic failures** |
| Backend full suite | `POSTGRES_PASSWORD=$(cat infra/secrets/postgres_password.txt) backend/.venv/bin/python -m pytest backend/tests -q` | **1023 passed, 8 skipped in 463.36s** |
| Backend full suite + coverage | `POSTGRES_PASSWORD=$(cat infra/secrets/postgres_password.txt) backend/.venv/bin/coverage run --source=backend/src/droidtrace -m pytest backend/tests -q`; `backend/.venv/bin/coverage report` | **1023 passed, 8 skipped in 524.12s; 87% total** |
| Focused AI suites | `uv run --project backend pytest backend/tests/test_ai_provider.py backend/tests/test_brief_service.py backend/tests/test_ai_assessment.py -q` | **58 passed in 52.79s** |
| Worker full suite | `worker/.venv/bin/python -m pytest worker/tests -q` | **178 passed, 1 skipped in 21.80s** |
| Backend mypy | `uv run --project backend mypy backend/src` | **Success, 103 source files** |
| Worker mypy | `uv run --project worker mypy --config-file worker/mypy.ini worker/src` | **Success, 72 source files** |
| Python Ruff | `uv run --project backend ruff check backend/src backend/tests shared/evidence-contracts/python`; same for worker | Pass, both components |
| Python format | `ruff format --check` for backend/shared and worker | Pass, **176 + 86 files** already formatted |
| Frontend tests | `npm test -- --run` (frontend) | **136 passed in 18 files** |
| Frontend AI page citation test | `npm test -- --run 'src/app/cases/[caseId]/ai/page.test.tsx'` | **6 passed** |
| Frontend lint/typecheck/format | `npm run lint`, `npm run typecheck`, `npm run format:check` | 0 errors, 4 pre-existing `<img>` warnings; typecheck and format pass |
| Frontend contract | `npm run check:frontend:contract` | **67 models compared**, pass |
| Frontend contrast | `npm run check:frontend:contrast` | Every pair passes WCAG 2.2 |
| Frontend build | `npm run build` (frontend) | **exit 0** |
| OpenAPI contract sync | `backend/.venv/bin/python scripts/generate_api_contract.py --check` | In sync |
| Evidence-contract sync | `backend/.venv/bin/python scripts/generate_evidence_contract.py --check` | Copies are in sync |
| Compose config | `docker compose -f infra/docker-compose.yml -f infra/docker-compose.s3-fallback.yml -f infra/docker-compose.override.yml config --quiet` | **exit 0** |
| Hosted CI | GitHub Actions run `40193638691`, `main` at `e0f7571` | **six jobs succeeded**: Lint & Typecheck, Dependency Audit, Tests, License Check, Build Images, Compose Smoke Test |
| Clean-room demo | `scripts/phase15_cleanroom_demo.py ...` | 36/36 checks (retained from the original run) |

### 4.1 Live local Ollama verification

The one-off API container mounted the working-tree source, stayed on the
Compose `infra_frontend`/`infra_internal` networks, and published only
`127.0.0.1:8011`. Ollama `v0.40.11` was bound to `172.20.0.1:11434` (the
bridge gateway; not a public interface) with `OLLAMA_NO_CLOUD=true` and
`qwen2.5:0.5b`. External AI switches were off:

```text
AI_PROVIDER=ollama            AI_MODE=fast
OLLAMA_BASE_URL=http://172.20.0.1:11434/v1
OLLAMA_MODEL=qwen2.5:0.5b     EXTERNAL_CALLS_ENABLED=false
AI_EXTERNAL_PROVIDER_ENABLED=false
```

| Step | Request | Actual result |
|---|---|---|
| Capability | `GET /api/v1/ai/status` | `enabled=true`, `provider=ollama`, `model=qwen2.5:0.5b`, `local_only=true`, `external_provider_enabled=false`, `connectivity=not_checked`; brief prompt `1.0`, assessment prompt `1.1` |
| Health | `POST /api/v1/ai/health {"force":true}` | HTTP 200, `status=available`, `connectivity_ok=true`, `generation_ok=true`, `model_available=true`, `latency_ms=1687.6`, no error code |
| Brief | `POST /api/v1/reports/cases/{case}/{report}/briefs` (no provider override) | HTTP 201 in **20.905s**; `status=generated`, provider `ollama`, model `qwen2.5:0.5b`; 3 sections, 1 claim, 0 rejected; the claim cites finding `6f297893…e2020a9f`; `external_transfer=false` |
| Assessment | `POST /api/v1/cases/{case}/ai/assessments {"report_id":"8663a3d…"}` | HTTP 201 in **13.210s**; `status=generated`, provider `ollama`, prompt `1.1`; 1 statement, 0 withheld; the statement cites the same finding; `external_transfer=false` |
| Canonical immutability | report fetched before and after | SHA-256 `647c190e…f2cd4` before and after; unchanged |
| Persistence | `ai_briefs`, `ai_assessments`, `audit_events` | saved brief `7975d587…`, assessment `36e89f4b…`; audit rows `BRIEF_GENERATE`/`AI_ASSESSMENT_GENERATE` record `provider=ollama` and `model=qwen2.5:0.5b`; the application log records `external=false` |
| Negative control | stop Ollama, repeat health + both generators | health HTTP 200 with `status=unavailable`, `connectivity_ok=false`, `generation_ok=false`, `error_code=AI_UNAVAILABLE`; brief HTTP 502 and assessment HTTP 503 with `provider_code=AI_UNAVAILABLE`; no brief or assessment row was stored (only a rejection audit row), and no remote provider succeeded |
| Recovery | restart Ollama, forced health | HTTP 200, `status=available`, `generation_ok=true`, `latency_ms=1670.5` |

**Not run / not evidenced:**

- No deliberately failing hosted-CI run. The workflow includes the quality
  suite and the coverage gate, the positive run passed all six jobs, and the
  local mutation-sensitivity test detects a seeded regression; a negative
  hosted run was not produced because this workspace's changes are uncommitted.
- No external AI provider call in this pass. The 2026-10-25 NVIDIA evidence is
  reused as recorded in ADR-023 and the Phase 13 report; no remote call was
  repeated.
- No live MalwareBazaar/URLhaus call in this pass. Phase 14 completed its live
  provider verification separately on 2026-10-26; see
  `docs/reports/PHASE-14-REPORT.md` §4.3.
- No full Compose image rebuild or browser E2E for this phase. The local AI
  run used a one-off Compose API container with the current source bind-mounted.
- No external penetration test.
- No real-world labelled corpus, so no precision/recall/accuracy measurement.
- No coverage-guided fuzzing or sanitizer build.
- No sustained concurrency/soak benchmark on pinned hardware.
- No human review of AI brief claims in this pass. The Phase 13 packet was
  completed separately on 2026-10-26: 8/8 reviewed, 7 compared, 6 agreements,
  one disclosed mismatch, 1 `manual_review` uncertain (6/7 checker agreement;
  see `PHASE-13-REPORT.md` §12).

---

## 5. Security and forensics

| Property | Evidence |
|---|---|
| Original evidence immutable | Uploads are content-addressed; analysis operates on derived data; digest verified at upload/report/package boundaries |
| No API execution of APKs | Upload writes bytes only; worker performs analysis |
| Archive safety | Traversal, symlink, duplicate, bomb and fuzz tests; no host extraction by verifier |
| Worker isolation | Read-only root, no Docker socket, no egress, dropped capabilities, PID/CPU/memory limits |
| Subprocess safety | Argv-only supervised processes, fixed executables, timeouts, bounded output, scratch cleanup |
| Honest partial states | F-005 remains `partial` with `dex_classes=0.0`; failure is not converted to a clean result |
| Authorization | Ownership-before-role, admin gates, worker token, IDOR and security suites |
| Export integrity | Manifest, inventory, report-link and per-file SHA-256 checks; malformed/tampered package refused |
| Package authenticity | Explicitly unsigned; SHA-256 integrity only |
| External transfer | Off by default, fixed endpoints, indicator-only bodies, consent/reference and audit; the live external AI path was verified once against NVIDIA on 2026-10-25 (reused, not rerun); MalwareBazaar/URLhaus remains unverified |
| AI boundary | Read-only, citation-required, rejected claims retained; the live local run left the saved report digest unchanged; assessment evidence is explicitly framed as untrusted data |
| Logs and secrets | No browser API key; secrets in env/Docker secrets; worker token absent from clean-room logs; provider exception text is now sanitized for bearer/basic/digest credentials and bare vendor keys, with regressions |
| Resource bounds | Archive/report/package/engine limits and compression-bomb tests; no formal DoS proof |
| Recovery | 76 backend + 46 worker recovery/idempotency tests pass (retained from the original run; the full suites also pass) |
| Residual risks | 20 entries with owners and status in the residual-risk register |

**Security finding fixed during this pass.** The provider exception sanitizer
did not redact a bare `sk-`/`nvapi-`/`gsk_` token, and it left the credential in
`Authorization: Basic ...` intact. Both would have leaked a credential if a
provider echoed it in an error. `services/ai/provider.py` now replaces the
whole credential context with a fixed marker, and `test_ai_provider.py` covers
bearer, basic, digest and bare-key forms. No such leak was observed in the
recorded logs; the defect was found by review and closed before it could be.

The local run itself was constrained: Ollama listened only on the Docker
bridge gateway, `OLLAMA_NO_CLOUD=true` disabled its hosted feature, the API
container had `EXTERNAL_CALLS_ENABLED=false` and
`AI_EXTERNAL_PROVIDER_ENABLED=false`, and the stored records report
`external_transfer=false`. The temporary API container and Ollama process were
removed after the run; the 380 MB model remains in the external-drive staging
directory for reproducibility.

---

## 6. Known limitations

1. **No real-world corpus.** The corpus is synthetic, small and not human-reviewed.
   No detection, precision, recall, false-positive rate, calibration or malware
   probability is claimed.
2. **MASTG and DroidBench are unresolved.** No licence review, bytes, hashes or
   split exist; they contribute to no denominator.
3. **CI evidence is positive-only.** Hosted run `40193638691` passed all six
   jobs, and the workflow includes the Phase 15 quality suite and the coverage
   gate. The mutation-sensitivity test shows the suite detects a seeded
   regression, but no deliberately failing commit was pushed, so a negative
   hosted run is not evidenced. The current working-tree diff is uncommitted
   and was verified locally.
4. **Coverage is not uniform.** Backend coverage is **87%** and passes the
   enforced 80% threshold. Worker coverage remains a **39% lower bound** and is
   explicitly informational: the worker suite does not execute several
   adapters/programs.
5. **`droidtrace-static` is not in the live worker catalogue.** The clean-room
   live run used `harness`, `androguard` and `apkid`; the static runner is
   benchmarked directly.
6. **Package is unsigned.** Integrity is relative to a recorded digest; no
   signer identity or origin authenticity.
7. **No external penetration test.** The threat review is internal and
   test-assisted.
8. **Live external AI coverage is partial.** Local Ollama `qwen2.5:0.5b` was
   verified through the API. The external-provider evidence is the 2026-10-25
   NVIDIA run, reused rather than repeated; OpenRouter, Groq and generic
   OpenAI-compatible endpoints remain unverified, as do their terms and latency.
9. **No full Compose rebuild/browser E2E for this phase.** Local AI evidence
   used a one-off Compose API container with the current source bind-mounted;
   the Compose configuration was validated separately.
10. **Fuzzing is not coverage-guided.** It is deterministic and structure-aware;
    no sanitizer or corpus minimisation.
11. **Performance is one host, three iterations.** No throughput, concurrency,
    soak, CPU pinning or comparison on a second named environment.
12. **Resource bounds are not a DoS proof.** Limits exist and are tested against
    selected hostile inputs.
13. **Corpus metadata inconsistency.** `probe_versions` lists
    `nested.discovery` but no active benchmark probe exists for it (R-18).
14. **Report/PDF/package generation remains bounded.** Very large cases are
    truncated with stated limits; new evidence-location shapes need regressions.
15. **API keys are the identity model.** No user accounts/OIDC/RLS/hash chain;
    key distribution and rotation are deployment controls.
16. **Secret redaction is pattern-based.** Provider exception text now sanitizes
    bearer/basic/digest Authorization values and bare vendor keys, but there is
    no universal structured-log filter; new credential formats need rules and
    tests.
17. **Phase 13 and Phase 14 are closed PASS (2026-10-26).** Phase 13 closed
    with a live local Ollama path and an 8/8 human review; Phase 14 closed with
    live MalwareBazaar/URLhaus evidence. Phase 15's predecessor gate is
    satisfied. Phase 15 remains PARTIAL on its own closure decision and the
    limitations in this section.

---

## 7. Files changed

### Test and quality infrastructure

- `tests/quality/__init__.py`
- `tests/quality/corpus.py`
- `tests/quality/corpus-manifest.json`
- `tests/quality/benchmark.py`
- `tests/quality/test_phase15_corpus.py`
- `tests/quality/test_phase15_benchmark.py`
- `tests/quality/test_phase15_fuzz.py`
- `tests/quality/test_phase15_security.py`
- `tests/quality/test_phase15_regression_sensitivity.py`
- `backend/tests/test_phase15_package_guards.py`
- `scripts/phase15_cleanroom_demo.py`
- `.gitignore` (generated Phase 15 fixtures remain ignored)
- `tests/fixtures/phase15/` (generated, gitignored; no sample bytes committed)

### Production source fixes

- `backend/src/droidtrace/services/intel_stix.py` (bounded deep-JSON handling)
- `shared/evidence-contracts/python/droidtrace_evidence/normalizers/base.py`
  (bounded deep-JSON handling)
- generated backend/worker evidence-contract copies (re-synced by
  `scripts/generate_evidence_contract.py`)
- `worker/src/droidtrace/static/resources.py` (declared-but-unreadable
  network-security-config path)
- `backend/src/droidtrace/services/report_service.py` (structured evidence
  location rendering)
- `backend/tests/test_reports_api.py` (regression coverage)

### 2026-10-25 follow-up changes

- `backend/src/droidtrace/services/ai/provider.py` (credential redaction)
- `backend/src/droidtrace/services/brief_service.py` (effective-profile status,
  explicit-provider resolution)
- `backend/src/droidtrace/services/ai_assessment_schema.py` and
  `ai_assessment_service.py` (untrusted-evidence prompt framing, version `1.1`)
- `backend/tests/test_ai_provider.py`, `test_brief_service.py`,
  `test_ai_assessment.py` (regressions)
- `frontend/src/app/cases/[caseId]/ai/page.tsx` and `page.test.tsx`
  (navigable citations)
- `tests/quality/test_phase15_regression_sensitivity.py` (current normalizer
  call path)
- `shared/api-contracts/openapi-v1.json` (regenerated)
- `docs/reports/PHASE-15-REPORT.md` and `docs/FEATURE_STATUS.md` (this evidence)

The local model and its evidence were kept outside the repository: models under
`/run/media/ma1nduck/College & Tools1/.droidtrace-ollama/models` (~380 MB) and
the transient request/response captures under `/tmp/opencode/local-ai-evidence`.
No model weights, APK bytes or secrets are committed.

### Documentation

- `docs/reports/PHASE-15-REPORT.md` (this report)
- `docs/security/THREAT_MODEL.md`
- `docs/security/RESIDUAL_RISK_REGISTER.md`
- `docs/testing/PHASE-15_TEST_AND_BENCHMARK_PROTOCOL.md`
- `docs/testing/PHASE-15_CLEANROOM_DEMO.md`
- `docs/FEATURE_STATUS.md`
- `docs/requirements/PS02_TRACEABILITY.md`
- `docs/DEVELOPMENT.md`
- `DroidTrace_Detailed_Phase_Plans/CHECKLIST.md`

### Evidence artifacts (gitignored)

- `artifacts/phase15/cleanroom-demo/summary.json`
- `artifacts/phase15/cleanroom-demo/result.json`
- `artifacts/phase15/cleanroom-demo/evidence-package.zip`
- `artifacts/phase15/cleanroom-demo/F-001-report.pdf`
- `artifacts/phase15/cleanroom-demo/F-003-report.pdf`
- `artifacts/phase15/cleanroom-demo/F-005-report.pdf`
- `artifacts/phase15/benchmark/summary.json`
- `artifacts/phase15/benchmark/environment.json`
- `artifacts/phase15/benchmark/raw.jsonl`
- `artifacts/phase15/benchmark/raw/`

---

## 8. Exit-gate table

### Phase 15 expected deliverables

| Deliverable | Status | Evidence |
|---|---|---|
| Corpus manifest and licence/safety notes | **Pass** | 18-entry manifest, 16 generated, 2 unresolved, synthetic labels and safety flags |
| Test strategy and benchmark protocol | **Pass** | `docs/testing/PHASE-15_TEST_AND_BENCHMARK_PROTOCOL.md` |
| Security regression/fuzz harnesses | **Pass** | 36 quality tests; package guards; 58 focused AI tests; live local-AI positive and negative controls |
| Reproducible raw benchmark results and summaries | **Pass** | 48 probe runs, raw JSONL/JSON, environment manifest, 0 deterministic failures |
| Updated threat model and residual risk register | **Pass** | `docs/security/THREAT_MODEL.md`, `RESIDUAL_RISK_REGISTER.md` |
| Demo scenario and known-limitations page | **Pass** | `docs/testing/PHASE-15_CLEANROOM_DEMO.md` |

### Phase 15 acceptance checklist

| Criterion | Status | Evidence / caveat |
|---|---|---|
| CI catches known regressions and fixtures are reproducible | **Pass, positive-only** | Hosted run `40193638691` passed all six jobs, including the quality suite and coverage gate; fixtures regenerate deterministically; the local mutation test detects a seeded regression. No negative hosted run was produced. |
| Metrics report dataset scope and hardware; claims bounded | **Pass** | Environment manifest, synthetic labels, `accuracy_claimed=false`, no real-malware claim |
| Security tests cover uploads, subprocesses, auth, exports, LLM boundary, external network and resource exhaustion | **Pass, with live limits** | All surfaces have tests; local Ollama was live-verified, while external TI, other AI vendors and a formal DoS proof remain unverified |
| False-positive and engine-failure paths tested, not only positive findings | **Pass** | Benign/suspicious controls, partial DEX, malformed archive, corrupt report and failed-engine recovery tests |
| No "100% detection", "100% coverage" or ungrounded accuracy promise | **Pass** | Report, benchmark protocol, manifest and demo all state the limits |
| Phase exit gate: results reproducible | **Pass for local evidence** | Corpus digest, benchmark signatures, clean-room rerun script, fixed environment manifest, and a saved local brief/assessment with typed negative control |
| Phase exit gate: known limitations documented | **Pass** | This report, threat model, residual register and demo page |
| Phase exit gate: regressions fail CI | **Pass for the configured workflow** | The workflow runs the quality suite and fails on a test failure; the positive hosted run and local mutation test support enforcement. A negative hosted run is not evidenced. |
| Phase exit gate: performance/resource assumptions measured on a named environment | **Pass, descriptive only** | `local-linux-x86_64`, 8 CPUs, kernel/package versions recorded; local model latency recorded descriptively (health ~1.7 s, brief 20.9 s, assessment 13.2 s); no throughput claim |

**Overall:** **PARTIAL pending Phase 15's own closure decision.** The Phase 15
implementation and technical gates are green for the tested surfaces, including
live local inference and a no-fallback negative control. Phase 13 and Phase 14
both closed PASS on 2026-10-26, so the sequential predecessor gate is satisfied.
The phase is not marked PASS here because its own limits in §6 remain and no
closure decision has been recorded; that is a separate decision from Phase 13.

---

## 9. Handoff

Next work in dependency order:

1. **Record Phase 15's own closure decision against the §6 limits.** Do not mark
   it PASS merely because Phase 13/14 closed. If the remaining limits are
   acceptable for this phase, record that decision explicitly; otherwise scope
   the missing evidence (real-world corpus, browser E2E, soak/fuzz) before
   closing.
2. **Confirm Phase 14's live-provider evidence remains current.** It closed PASS
   on 2026-10-26 with MalwareBazaar/URLhaus; re-run the live suite after any
   provider, schema or network-policy change.
3. **Commit the current diff and run the hosted workflow on it.** The recorded
   CI run predates these changes. Ideally add a throwaway negative run (a known
   failing test on a scratch branch) to evidence that CI catches a regression;
   do not merge it.
4. **Register and validate `droidtrace-static` in the live worker catalogue**,
   then re-run the clean-room demo and update the live evidence.
5. **Acquire a licensed, human-reviewed corpus** before reporting any detection
   metric. Keep the synthetic suite as a deterministic regression harness.
6. **Add package signing** only with a scoped trust anchor; until then keep the
   unsigned notice on every surface.
7. **Add coverage-guided fuzzing, an external security review, a rebuilt
   Compose/browser E2E run and a pinned-hardware concurrency benchmark** before
   making production-readiness claims.

The local model remains outside the repository under
`/run/media/ma1nduck/College & Tools1/.droidtrace-ollama`; it is not a build
dependency and must not be committed. No Phase 16 work should be marked
complete by treating this partial status as a pass.
