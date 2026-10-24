# Phase 15 — Security Validation, Benchmarking and Quality Engineering

- **Phase:** P15
- **Date:** 2026-10-23
- **Status:** **PARTIAL (technical gates green; sequential closure withheld)** — the hosted-CI and worker-type-check blockers recorded when this report was written were resolved on 2026-10-24: GitHub Actions runs the quality suite and fails the workflow on a regression, and worker mypy is clean (72 files, 0 issues). The remaining blocker is the project's phase-order rule: the exit gate also requires Phases 13 and 14 to close, and both are still PARTIAL. The 36/36 quality suite, 966/8 backend, 178/1 worker, 114 frontend, and 95+72 mypy results are recorded in `docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md`.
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

The phase is **not PASS** for three reasons:

1. **No hosted-CI evidence.** This workspace is not a Git repository. The
   workflow file and local regression commands exist, but there is no commit,
   remote, branch protection or CI run proving that a regression fails CI.
2. **The full Python type gate is not green.** Backend mypy passes, but worker
   mypy reports **34 errors in 17 source files**. This is pre-existing worker
   debt recorded by earlier phases; it is not hidden or waived here.
3. **Predecessors remain partial.** Phase 13 is PARTIAL pending a live model and
   human claim review; Phase 14 is PARTIAL pending a live provider call. Phase
   15 cannot close those gates.

**Decision:** `PARTIAL`. The Phase 15 test/evaluation implementation is
complete, the local evidence is reproducible, and no unsupported detection rate
is claimed. Closure waits on CI evidence, worker typing remediation and the
predecessor gates.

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
seeds a structured location and asserts successful generation. The selected
report/package suite passed **57 tests**; the backend full suite then passed
**925 tests with 8 skipped**.

### 2.7 Quality gates

| Gate | Result |
|---|---|
| Python lint | Pass (`ruff check`, both components) |
| Python format | Pass after formatting the new package-guard test |
| Backend mypy | Pass, 90 source files |
| Worker mypy | **Fail, 34 errors in 17 files** |
| Backend tests | **925 passed, 8 skipped, 1 warning in 574.00s** |
| Backend coverage | **89% total**, fail-under 80% enforced |
| Worker tests | **165 passed, 1 skipped in 22.06s** |
| Worker coverage | **39% lower bound**, informational (`fail_under=0`) |
| Phase 15 quality suite | **36 passed in 13.59s** |
| Frontend tests | **106 passed in 12 files** |
| Frontend lint/typecheck | Pass |
| Frontend contract | 61 models, 0 disagreements |
| Frontend contrast | 70 checks, 0 failures |
| Frontend production build | Pass |
| Evidence contract sync | Pass |
| Compose configuration | Pass |
| Clean-room demo | 36/36 checks |

The worker coverage figure is not presented as a component pass. The worker
coverage configuration explicitly declares it informational and lower-bound;
the enforced threshold is the backend's 80%.

---

## 3. Contracts, data model and configuration

No production API, database schema, migration or external contract changed in
Phase 15.

| Area | Change | Compatibility |
|---|---|---|
| OpenAPI | None | 93 paths / 101 operations unchanged |
| Database | None | No migration; head remains `a9b0c1d2e3f4` |
| Evidence contract | No schema semantic change; generated copies re-synced after the bounded parser fix | Contract version unchanged |
| Report format | Internal location rendering fix only; no report schema change | Existing saved reports remain readable |
| Test-only corpus contract | New manifest schema 1.0 (`tests/quality/corpus-manifest.json`) | No production impact; generated fixtures gitignored |
| Benchmark protocol | New test-only evidence format | No production impact |
| Configuration | No production default changed | Existing deployments unchanged |

The repository already ignores `tests/fixtures/phase15/`; no APK or sample bytes
are committed.

---

## 4. Verification actually run

All commands below were executed in this workspace on 2026-10-22/23. Values are
actual results, not estimates.

| Check | Command | Actual result |
|---|---|---|
| Corpus regeneration/validation | `PYTHONPATH=tests:shared/evidence-contracts/python:worker/src worker/.venv/bin/python -m tests.quality.corpus` | 16 generated fixtures + 2 unresolved entries; manifest and fixtures validate |
| Phase 15 quality tests | `PYTHONPATH=tests:shared/evidence-contracts/python:worker/src worker/.venv/bin/python -m pytest tests/quality -q` | **36 passed in 13.59s** |
| Benchmark | `PYTHONPATH=tests:shared/evidence-contracts/python:worker/src worker/.venv/bin/python -m tests.quality.benchmark --iterations 3 --output artifacts/phase15/benchmark` | **48 probe runs, 39 completed, 9 rejected, 0 failed, 48/48 expected checks, 0 deterministic failures** |
| Recovery backend | `pytest backend/tests/test_analysis_lifecycle.py backend/tests/test_reconciler.py backend/tests/test_analysis_api.py -q` | **76 passed in 46.94s** |
| Recovery worker | `pytest worker/tests/test_orchestrator.py worker/tests/test_supervisor.py worker/tests/test_engine_plan.py -q` | **46 passed in 12.54s** |
| Backend full suite + coverage | `coverage run --source=backend/src/droidtrace -m pytest backend/tests -q`; `coverage report` | **925 passed, 8 skipped, 1 warning in 574.00s; 89%** |
| Selected report/package suites | `pytest backend/tests/test_reports_api.py backend/tests/test_report_schema.py backend/tests/test_report_export_service.py backend/tests/test_pdf_service.py backend/tests/test_phase15_package_guards.py -q` | **57 passed, 1 warning in 39.48s** |
| Worker full suite | `pytest worker/tests -q` | **165 passed, 1 skipped in 22.06s** |
| Worker coverage | `coverage run --rcfile=worker/coverage.rcfile -m pytest worker/tests -q`; `coverage report` | **39% lower bound** |
| Backend Ruff | `npm run lint:python` | Pass, both components |
| Python format | `npm run format:python:check` | Pass, 158 backend/shared + 81 worker files |
| Backend mypy | `npm run typecheck:python` (backend stage) | **Success, 90 source files** |
| Worker mypy | `npm run typecheck:python` (worker stage) | **34 errors in 17 files** |
| Frontend tests | `npm run test:frontend` | **106 passed in 12 files** |
| Frontend lint/typecheck | `npm run lint:frontend`, `npm run typecheck:frontend` | Pass |
| Frontend contract | `npm run check:frontend:contract` | 61 models compared, pass |
| Frontend contrast | `npm run check:frontend:contrast` | 70 checks, pass |
| Frontend build | `npm run build:frontend` | Pass; 8 static pages |
| Evidence-contract sync | `backend/.venv/bin/python scripts/generate_evidence_contract.py --check` | Copies are in sync |
| Compose config | `docker compose -f infra/docker-compose.yml config --quiet` | Pass |
| Clean-room demo | `scripts/phase15_cleanroom_demo.py ...` | **36/36 checks passed** |

**Not run / not evidenced:**

- No hosted GitHub Actions run, commit or branch-protection check.
- No full `npm run ci` run because worker mypy is red and no hosted runner
  exists.
- No external penetration test.
- No live MalwareBazaar/URLhaus, external AI provider or approved egress.
- No live Compose API/worker rebuild or browser E2E for Phase 15.
- No real-world labelled corpus, so no precision/recall/accuracy measurement.
- No coverage-guided fuzzing or sanitizer build.
- No sustained concurrency/soak benchmark on pinned hardware.
- No human review of AI brief claims (Phase 13 remains blocked).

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
| External transfer | Off by default, fixed endpoints, indicator-only bodies, consent/reference and audit; live path unverified |
| AI boundary | Read-only, citation-required, rejected claims retained; no canonical mutation |
| Logs and secrets | No browser API key; secrets in env/Docker secrets; worker token absent from clean-room logs; no generic redaction filter |
| Resource bounds | Archive/report/package/engine limits and compression-bomb tests; no formal DoS proof |
| Recovery | 76 backend + 46 worker recovery/idempotency tests pass |
| Residual risks | 20 entries with owners and status in the residual-risk register |

---

## 6. Known limitations

1. **No real-world corpus.** The corpus is synthetic, small and not human-reviewed.
   No detection, precision, recall, false-positive rate, calibration or malware
   probability is claimed.
2. **MASTG and DroidBench are unresolved.** No licence review, bytes, hashes or
   split exist; they contribute to no denominator.
3. **No hosted CI/Git evidence.** The repository is not a Git repository; the
   "regressions fail CI" gate is blocked. The mutation-sensitivity test shows one
   regression is detectable by the harness, not that CI is enforced.
4. **Worker mypy is red.** 34 errors in 17 worker source files remain. Backend
   mypy passes.
5. **Worker coverage is a 39% lower bound.** The worker suite does not execute
   several adapters/programs; the enforced gate is the backend's 89%.
6. **`droidtrace-static` is not in the live worker catalogue.** The clean-room
   live run used `harness`, `androguard` and `apkid`; the static runner is
   benchmarked directly.
7. **Package is unsigned.** Integrity is relative to a recorded digest; no
   signer identity or origin authenticity.
8. **No external penetration test.** The threat review is internal and
   test-assisted.
9. **No live provider/model.** Provider schema/terms/latency and live model
   behaviour are unverified.
10. **No live Compose rebuild/browser E2E for this phase.** The API/worker
    rehearsal was a dedicated local stack; Compose config only was validated.
11. **Fuzzing is not coverage-guided.** It is deterministic and structure-aware;
    no sanitizer or corpus minimisation.
12. **Performance is one host, three iterations.** No throughput, concurrency,
    soak, CPU pinning or comparison on a second named environment.
13. **Resource bounds are not a DoS proof.** Limits exist and are tested against
    selected hostile inputs.
14. **Corpus metadata inconsistency.** `probe_versions` lists
    `nested.discovery` but no active benchmark probe exists for it (R-18).
15. **Report/PDF/package generation remains bounded.** Very large cases are
    truncated with stated limits; new evidence-location shapes need regressions.
16. **API keys are the identity model.** No user accounts/OIDC/RLS/hash chain;
    key distribution and rotation are deployment controls.
17. **No generic log redaction filter.** No header/secret logging was observed,
    but future code must not log raw credentials.
18. **Phase 13 and 14 remain PARTIAL.** Phase 15 cannot waive their gates.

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
| Security regression/fuzz harnesses | **Pass** | 36 quality tests; package guards; recovery suites |
| Reproducible raw benchmark results and summaries | **Pass** | 48 probe runs, raw JSONL/JSON, environment manifest, 0 deterministic failures |
| Updated threat model and residual risk register | **Pass** | `docs/security/THREAT_MODEL.md`, `RESIDUAL_RISK_REGISTER.md` |
| Demo scenario and known-limitations page | **Pass** | `docs/testing/PHASE-15_CLEANROOM_DEMO.md` |

### Phase 15 acceptance checklist

| Criterion | Status | Evidence / caveat |
|---|---|---|
| CI catches known regressions and fixtures are reproducible | **Blocked (partial evidence)** | Fixtures regenerate to the same digests; mutation sensitivity is detected. No Git/hosted CI exists, so CI enforcement is not evidenced. |
| Metrics report dataset scope and hardware; claims bounded | **Pass** | Environment manifest, synthetic labels, `accuracy_claimed=false`, no real-malware claim |
| Security tests cover uploads, subprocesses, auth, exports, LLM boundary, external network and resource exhaustion | **Pass, with live limits** | All surfaces have tests; live provider/model and formal DoS proof are unverified |
| False-positive and engine-failure paths tested, not only positive findings | **Pass** | Benign/suspicious controls, partial DEX, malformed archive, corrupt report and failed-engine recovery tests |
| No "100% detection", "100% coverage" or ungrounded accuracy promise | **Pass** | Report, benchmark protocol, manifest and demo all state the limits |
| Phase exit gate: results reproducible | **Pass for local evidence** | Corpus digest, benchmark signatures, clean-room rerun script and fixed environment manifest |
| Phase exit gate: known limitations documented | **Pass** | This report, threat model, residual register and demo page |
| Phase exit gate: regressions fail CI | **Blocked** | No hosted CI/Git; worker mypy is red |
| Phase exit gate: performance/resource assumptions measured on a named environment | **Pass, descriptive only** | `local-linux-x86_64`, 8 CPUs, kernel/package versions recorded; no throughput claim |

**Overall:** **PARTIAL**. The local Phase 15 implementation and evidence are
complete enough to demonstrate the intended quality controls, but the phase
cannot be marked PASS without CI enforcement, a green full type gate and
predecessor-gate closure.

---

## 9. Handoff

Next work in dependency order:

1. **Create the Git remote and run the existing CI workflow.** Record a real CI
   run with backend, worker, frontend, coverage and contract jobs. Fix the worker
   mypy debt in a separately scoped change so `npm run ci` is green.
2. **Close or explicitly waive Phase 13 and Phase 14.** Run a live local AI
   model and complete the human claim-review packet; make a live-provider
   decision for Phase 14. Record the decisions rather than silently proceeding.
3. **Register and validate `droidtrace-static` in the live worker catalogue**,
   then re-run the clean-room demo and update the live evidence.
4. **Acquire a licensed, human-reviewed corpus** before reporting any detection
   metric. Keep the synthetic suite as a deterministic regression harness.
5. **Add package signing** only with a scoped trust anchor; until then keep the
   unsigned notice on every surface.
6. **Add coverage-guided fuzzing, an external security review, a rebuilt
   Compose/browser E2E run and a pinned-hardware concurrency benchmark** before
   making production-readiness claims.

No Phase 16 work should be marked complete by treating this partial status as a
pass. The evidence is reproducible; the programme gates are not yet closed.
