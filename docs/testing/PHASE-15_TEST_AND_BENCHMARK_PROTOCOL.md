# Phase 15 Test Strategy and Benchmark Protocol

- **Version:** 1.0
- **Date:** 2026-10-23
- **Phase:** 15
- **Status:** Executed; see the [Phase 15 report](../reports/PHASE-15-REPORT.md) for results and limitations
- **Related:** [Threat model](../security/THREAT_MODEL.md), [residual risk register](../security/RESIDUAL_RISK_REGISTER.md), [clean-room demo](PHASE-15_CLEANROOM_DEMO.md)

---

## 1. Purpose and scope

This protocol defines how DroidTrace tests correctness, robustness, failure
recovery, security boundaries and resource behaviour without making unsupported
detection or accuracy claims.

The scope is the code implemented through Phase 15. The test corpus is
**synthetic**. It is suitable for parser contracts, deterministic regression
checks and adversarial safety tests. It is **not** a representative sample of
real Android malware or benign applications.

Explicit non-claims:

- No precision, recall, F1, accuracy, AUC, malware probability or calibration
  metric is reported.
- A rule match is a heuristic observation, not a malware verdict.
- A no-match on this corpus is not evidence that an application is benign.
- Benchmark timing is not a service-level objective, throughput guarantee or
  hardware-independent comparison.
- The package verifier proves integrity relative to a recorded digest; it does
  not prove who produced the package.

## 2. Named test environment

All results in the Phase 15 report were produced on the following local
environment unless a command says otherwise:

| Property | Value |
|---|---|
| Environment id | `local-linux-x86_64` |
| OS | `Linux-7.1.5+kali-amd64-x86_64-with-glibc2.43` |
| Kernel | `7.1.5+kali-amd64` |
| CPU count | 8 |
| Python | 3.11.17 |
| Backend dependencies | `backend/uv.lock` |
| Worker dependencies | `worker/uv.lock` (Androguard 3.3.5, APKiD 2.1.3, YARA 3.11.0, Pydantic 2.7.1) |
| Frontend | Node.js per `frontend/package-lock.json`; Next.js 14.2.3 |
| PostgreSQL | 16-alpine, test database `droidtrace_test` |
| Redis | 7-alpine |
| Artifact store | local filesystem for the selected suites |
| Git / hosted CI | Not available; repository recorded as `not-a-git-repository` |
| Network egress during benchmark | Not attempted |

The benchmark writes this manifest to
`artifacts/phase15/benchmark/environment.json`. The hostname is deliberately not
recorded.

## 3. Test layers

| Layer | Scope | Command | Latest result |
|---|---|---|---|
| Backend unit/integration/contract | API, services, database, reports, auth, lifecycle, 93 paths / 101 operations | `backend/.venv/bin/python -m pytest backend/tests -q` with the test-database environment | **925 passed, 8 skipped, 1 warning in 574.00s** |
| Backend coverage | `backend/src/droidtrace` | `backend/.venv/bin/coverage run --source=backend/src/droidtrace -m pytest backend/tests -q`, then `coverage report` | **89% total; fail-under 80%** |
| Worker unit/integration | engines, normalizers, supervisor, orchestrator, trace replay, YARA | `worker/.venv/bin/python -m pytest worker/tests -q` with worker `PYTHONPATH` | **165 passed, 1 skipped in 22.06s** |
| Worker coverage (informational) | `worker/src/droidtrace` and `worker/src/droidtrace_evidence` | `coverage run --rcfile=worker/coverage.rcfile -m pytest worker/tests -q` | **39% lower bound; `fail_under=0`** |
| Phase 15 quality suite | corpus, benchmark, fuzz, security, mutation sensitivity | `PYTHONPATH=tests:shared/evidence-contracts/python:worker/src worker/.venv/bin/python -m pytest tests/quality -q` | **36 passed in 17.29s** |
| Failure recovery / idempotency | job lifecycle, reconciler, analysis API | selected backend lifecycle/reconciler/API tests | **76 passed in 46.94s** |
| Worker failure paths | supervisor, orchestrator, engine plan | selected worker tests | **46 passed in 12.54s** |
| Frontend unit/component | pages, API client, contract, accessibility | `npm run test:frontend` | **106 passed in 12 files** |
| Contract and accessibility | generated OpenAPI model comparison, contrast | `npm run check:frontend:contract`, `npm run check:frontend:contrast` | **61 models; 70 contrast checks pass** |
| Clean-room workflow | upload → analyze → report → PDF → package → verify | `scripts/phase15_cleanroom_demo.py` | **36/36 checks passed** |
| Benchmark | deterministic probes and environment capture | `python -m tests.quality.benchmark --iterations 3` | **48 probe runs; 48/48 expected checks; 0 deterministic failures** |
| Static quality | Ruff, format, mypy, frontend build, contract sync, Compose | see §6 | Mixed; see the report for the worker mypy debt |

The 8 backend skips are the live object-store tests that require a configured
endpoint. The 1 worker skip is the same pre-existing adapter condition reported
by earlier phases.

The worker coverage number is **not** presented as a component pass. Its
configuration explicitly says it is informational and lower-bound because the
worker suite does not execute several static/dynamic adapters and subprocess
programs. The enforced coverage gate is the backend's 80% threshold.

## 4. Corpus

### 4.1 Composition

The corpus manifest is `tests/quality/corpus-manifest.json`.

| Item | Count |
|---|---:|
| Manifest entries | 18 |
| Generated fixtures | 16 |
| Generated controls (`control` split) | 2 |
| Generated evaluation fixtures (`evaluation` split) | 14 |
| Unresolved external entries | 2 |
| Committed binary samples | 0 |

Generated fixtures live under `tests/fixtures/phase15/`, which is gitignored.
They are regenerated from source by `tests/quality/corpus.py`; the manifest is
the reviewable artifact.

The two unresolved entries are:

- **F-900** — OWASP MASTG.
- **F-901** — DroidBench.

They have no path, digest or acquired bytes. They are recorded as gaps and
excluded from every denominator.

### 4.2 Manifest fields

Each generated entry records:

- fixture id, name, path and SHA-256;
- size, category and purpose;
- split (`control`, `evaluation` or `unresolved`);
- expected probe results where deterministic;
- source material, generator, licence and redistribution status;
- safety flags (`execute_as_application=false`, `network_egress=false`,
  `extract_archive_to_host=false`, `contains_real_credentials=false`);
- label provenance (`ground_truth`, `confidence`, `human_reviewed=false`,
  `source=synthetic_expectation`) and contamination notes;
- known limitations.

The corpus digest covers the manifest with the digest field excluded. The
current values are:

- manifest file SHA-256: `cb500339b987a4e2472b45eb6e2cf720d6931857bfa795c2f7753f605a2ffd03`
- corpus digest: `2cdb50a15543138ff43d81787f745764720104b2db10e0e9a946201006a44be8`

### 4.3 Fixture classes

The generated set covers:

- benign, intentionally suspicious and malformed APK controls;
- truncated APK, corrupt DEX and partial-engine paths;
- path traversal, symlink and duplicate-name archives;
- a compression bomb and a declared-but-unreadable network-security-config;
- hostile STIX text, including prompt-injection and script-like text;
- YARA report fixtures, including provenance mismatches;
- indicator normalization cases, including userinfo and invalid values;
- deterministic dynamic-trace replay fixtures;
- a nested-package/split-style control where applicable.

The exact fixture list and expected values are authoritative in the manifest,
not in this prose summary.

### 4.4 Label policy

- Every generated label is an explicit synthetic expectation.
- No generated fixture is labelled as human-reviewed.
- No external sample is substituted for an unresolved entry.
- No metric may combine synthetic expectations with a claim about real-world
  malware populations.
- A benchmark miss or mismatch is a test finding, not evidence about a real
  application.

## 5. Benchmark protocol

### 5.1 Probes

| Probe key | Probe id | Real code exercised |
|---|---|---|
| `static` | `static.analyse` | `droidtrace.engines.programs.static_runner` as a subprocess |
| `zip` | `zip.inventory` | `ZipInventoryAdapter` |
| `stix` | `stix.parse` | bounded STIX parser |
| `indicators` | `indicator.normalize` | shared indicator normalizer |
| `yara` | `yara.normalize` | shared YARA normalizer |
| `trace` | `trace.replay` | deterministic trace replay |

`nested.discovery` appears in the manifest's `probe_versions` map but has no
active benchmark probe in this revision. This metadata inconsistency is tracked
as R-18 and must be resolved by a versioned corpus change, not silently edited
after evidence capture.

### 5.2 Execution

Default command:

```bash
PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
  worker/.venv/bin/python -m tests.quality.benchmark \
  --iterations 3 \
  --output artifacts/phase15/benchmark
```

Protocol:

1. Load and validate the manifest; refuse a missing, modified or unresolved
   fixture.
2. For each expected probe, run the real code three times.
3. Use a per-probe timeout of 60 seconds.
4. Capture raw output for each run under `artifacts/phase15/benchmark/raw/`.
5. Record duration, traced memory and child maximum RSS where available.
6. Compute a deterministic signature over probe, fixture, status, details and
   error; wall-clock time and memory are excluded from the signature.
7. Compare the signature and expected checks against the manifest.
8. Record environment data separately.
9. Refuse accuracy/real-malware claims in the output protocol.
10. Fail the benchmark test if any expected check fails or any deterministic
    mismatch appears.

`rejected` observations are expected for malformed or unsupported fixtures. A
rejection is not a crash and is not a clean result. `failed` means the probe did
not produce a usable result and must be investigated.

### 5.3 Latest result

From `artifacts/phase15/benchmark/summary.json`:

| Metric | Value |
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

Selected timings (descriptive only):

| Probe | Count | Median | Max |
|---|---:|---:|---:|
| `static.analyse` | 18 | 788.262 ms | 872.791 ms |
| `zip.inventory` | 9 | 1.574 ms | 5.955 ms |
| `stix.parse` | 6 | 0.807 ms | 34.252 ms |
| `trace.replay` | 6 | 1.905 ms | 4.812 ms |
| `indicator.normalize` | 3 | 1.056 ms | 1.287 ms |
| `yara.normalize` | 6 | 0.346 ms | 0.639 ms |

These numbers describe this host and this synthetic workload. They are not a
claim about analysis time for arbitrary APKs or production throughput.

## 6. Quality gates and regression policy

### 6.1 Deterministic regression

The `tests/quality/test_phase15_regression_sensitivity.py` test mutates the
STIX domain normalization behavior in a test-only module and confirms the
benchmark/expected-check path detects the change. This demonstrates that the
harness can catch a known semantic regression; it does not prove that every
future regression is covered.

### 6.2 Commands

```bash
# Python lint and format
npm run lint:python
npm run format:python:check

# Backend types (passes) and worker types (known baseline debt)
npm run typecheck:python

# Backend and worker suites
npm run test:python

# Backend coverage gate
npm run coverage:python

# Frontend gates
npm run lint:frontend
npm run typecheck:frontend
npm run test:frontend
npm run check:frontend:contract
npm run check:frontend:contrast
npm run build:frontend

# Evidence-contract sync and Compose validation
backend/.venv/bin/python scripts/generate_evidence_contract.py --check
docker compose -f infra/docker-compose.yml config --quiet
```

Latest gate outcome:

| Gate | Outcome |
|---|---|
| Python lint | Pass |
| Python format | Pass after formatting the new package-guard test |
| Backend mypy | Pass, 90 source files |
| Worker mypy | **Fail, 34 errors in 17 files** (pre-existing baseline debt) |
| Backend tests | Pass, 925 passed / 8 skipped |
| Worker tests | Pass, 165 passed / 1 skipped |
| Backend coverage | Pass, 89% (fail-under 80%) |
| Worker coverage | Informational, 39% lower bound |
| Frontend lint/typecheck | Pass |
| Frontend tests | Pass, 106 |
| Frontend contract | Pass, 61 models |
| Frontend contrast | Pass, 70 checks |
| Frontend build | Pass |
| Evidence contract sync | Pass |
| Compose config | Pass |

The full `npm run ci` command was **not** run in this environment because it
would include the failing worker mypy gate and because no hosted CI is
available. That is recorded as an open limitation, not a pass.

### 6.3 Performance gate policy

Performance is not a pass/fail CI gate. It is measured descriptively because the
host is not pinned to a fixed CPU model and there is no concurrency/soak run. A
future performance gate requires pinned hardware, a fixed workload, warm-up
rules and a stated tolerance.

## 7. Security test mapping

| Expected security coverage | Evidence |
|---|---|
| Uploads and archive boundaries | `test_phase15_security.py`, `test_phase15_package_guards.py`, zip-slip/symlink/duplicate/bomb tests |
| Subprocesses | `worker/tests/test_supervisor.py`; argv-only supervisor tests |
| Authorization and IDOR | `test_idor.py`, `test_authorization.py`, `test_security_posture.py`, `test_security_review.py` |
| Exports and packages | `test_report_export_service.py`, package guards, clean-room package verification |
| LLM boundary | `test_brief_service.py`; read-only/citation tests |
| External network and consent | `test_phase14_intel.py`, `test_brief_service.py`; fake transports |
| Resource exhaustion | compression-bomb, report/package limits, supervisor timeouts |
| Failure recovery | `test_analysis_lifecycle.py`, `test_reconciler.py`, worker lifecycle tests |
| Secrets and logging | `test_logging.py`; no browser API key; clean-room token scan |
| Frontend injection/credential boundary | contract, accessibility and component tests; no `dangerouslySetInnerHTML` |

## 8. Reproducing the evidence

1. Start PostgreSQL and Redis (or use the documented test endpoints).
2. Regenerate the corpus and verify the manifest digest:

   ```bash
   PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
     worker/.venv/bin/python -m tests.quality.corpus
   ```

3. Run the Phase 15 quality suite:

   ```bash
   PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
     worker/.venv/bin/python -m pytest tests/quality -q
   ```

4. Run the benchmark with `--iterations 3` and inspect
   `artifacts/phase15/benchmark/summary.json`.
5. For the clean-room workflow, follow
   [PHASE-15_CLEANROOM_DEMO.md](PHASE-15_CLEANROOM_DEMO.md).
6. Record the exact environment and any deviation in the report. Do not
   overwrite an earlier evidence directory; create a new dated directory.

The benchmark and clean-room scripts write evidence; they do not rewrite the
manifest or the production database. `--replace` is destructive to the chosen
output directory and must be used deliberately.

## 9. Change control

- Any change to fixture bytes, expected values, probe versions or allowed
  statuses requires a corpus version bump and a new evidence run.
- Any change to a threshold must be data-driven, reviewed and versioned.
- A failed expected check may not be converted to a skip to make the benchmark
  green.
- Unresolved external entries stay unresolved until licence, provenance and
  safety review are complete.
- Known limitations must be updated in the same change as the capability they
  describe.
