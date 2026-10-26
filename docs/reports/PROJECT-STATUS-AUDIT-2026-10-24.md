# Project-Wide Status Audit — 2026-10-24

**Scope:** every phase (00–20), the backend, worker, frontend, shared contracts,
quality harness, Docker Compose profiles and GitHub Actions workflow.
**Method:** run the real gates, read the source and the phase evidence, and
compare every claim with what the repository actually does. No phase was
re-labelled to make the project look finished.

**Verdict:** every *technical* defect found in this audit has a fix; the
component gates are green locally and in CI. CI run
[`40063703809`](https://github.com/KartikTengar/droidtrace/actions/runs/40063703809)
on commit `7112a86` passed all six jobs, including the Compose smoke test.
Phases 05, 09–12 and the technical gates of 15 now have executed evidence.
At the time of this audit, Phases 06 and 07 were **PARTIAL**: the code existed
as in-process adapters but was not connected to the supervised pipeline and had
no normalizers. **Final freeze (2026-10-26):** both now have supervised runners,
registered normalizers, integrated registries and live jobs, and close as
**PASS (limited)**. Phase 08 remains **PARTIAL (synthetic complete)**: the
schema, importer, replay, normalizer and API are verified; live device capture is
unverified and is not covered by an exception. **Phase 13 and Phase 14 are
PASS:** Phase 13 closed on 2026-10-26 with a live local Ollama run and the 8/8
human claim review; Phase 14 closed with live MalwareBazaar/URLhaus evidence
(§4.3, §4.4). Phases 00, 15–20 close as **PASS (limited)** under X-01…X-20;
their unexecuted external actions remain visible in §6. Section 4 gives the
remediation history for each.

---

## 0. Final-freeze addendum (2026-10-26)

This section supersedes the phase-status summary below where they differ. The
owner accepted the external-only exceptions in
[`CLOSURE-EXCEPTIONS-2026-10-26.md`](CLOSURE-EXCEPTIONS-2026-10-26.md); they are
scope decisions, not executed work.

| Phase | Final status | Remaining item |
|---|---|---|
| 00 | PASS (limited) | OQ-001 official PS-02 text (**X-01**) |
| 06 | PASS (limited) | Offline OSV snapshot absent (**X-02**); live job otherwise green |
| 07 | PASS (limited) | Inherent heuristic limits only; all five engines integrated and live-exercised |
| **08** | **PARTIAL — live-capture gate open** | **No ADB/Frida capture executed. Not covered by any exception.** |
| 15 | PASS (limited) | Licensed corpus, external pen test, provider matrix (**X-03…X-05**) |
| 16 | PASS (limited) | Remote TLS, Helm/Vault, sigstore/SLSA, signed release, VEX, disk-pressure drill (**X-06…X-11**); secret scan executed |
| 17 | PASS (limited) | Live sandbox, production trust root, deferred corpora (**X-12…X-14**) |
| 18 | PASS (limited) | OQ-001 (**X-15**) |
| 19 | PASS (limited) | Video/Drive/portal (**X-16**), OQ-001 (**X-17**) |
| 20 | PASS (limited) | Collaborators (**X-18**), organiser clarification (**X-19**), video/Drive/portal (**X-20**) |

**Freeze verification (2026-10-26):** Trivy 0.76.1 secret-scanned the six
current images (13 targets): **0 secrets**. The worker image was rebuilt with
the Phase 06/07 runners and normalizers; the Phase 06/07 live script was rerun
against it. Final suite counts and CI status are recorded in §8.

---

## 1. Defects found and fixed

| # | Defect | Evidence before the fix | Fix | Verification |
|---|--------|-------------------------|-----|--------------|
| 1 | Full backend suite had 4 errors | `test_reconciler.py` failed with `redis.exceptions.ConnectionError: localhost:6379` | The test Redis service was not running; started a no-auth `droidtrace-test-redis` on 127.0.0.1:6379 and documented the test-service requirement | **966 passed, 8 skipped** (430.99 s, EXIT=0) |
| 2 | The Phase 15 quality suite could not be collected | `ModuleNotFoundError: No module named 'tests'` for `pytest tests/quality` | Added `pythonpath = ["."]` to `[tool.pytest.ini_options]` | Collection fixed; **36 passed** after corpus generation (see #10) |
| 3 | The quality benchmark failed on a stale assumption | `assert environment["repository_state"] == "not-a-git-repository"` failed once the project became a Git repository | The test now derives the expected state from the presence of `.git` | `test_phase15_benchmark.py` passes |
| 4 | The static-rule catalogue was not shipped with the Python package | `default_catalogue_path()` pointed at a non-existent JSON file; the benchmark runner failed when it imported the shared package | The catalogue JSON now ships in both the shared and worker packages; `scripts/sync_static_rules.py` publishes and `--check`s the copies | `python3 scripts/sync_static_rules.py --check` → 4 files match; quality suite passes |
| 5 | `droidtrace-static` existed in source but was not usable | Registry entry was `_declared`; no Docker wrapper; no normalizer registration; `PLANNED_ENGINES` still listed it as unintegrated | Integrated `StaticAdapter`, added the Docker wrapper, registered the `droidtrace.static.report/1.0` normalizer for `1.0.0`/`1.1.0`, added three worker tests, added the engine to the Compose catalogue | Worker suite **178 passed, 1 skipped**; a live job through the proxy ran `droidtrace-static` and produced finding `DT-MANIFEST-005` |
| 6 | The quality suite was not part of CI | The workflow ran backend/worker/frontend tests but never `tests/quality` | Added a `Test cross-component quality suite` step and a `sync_static_rules.py --check` step | Workflow updated; local clean-checkout equivalent passes 36/36 (see #10) |
| 7 | CI Compose Smoke Test could never start | `pull access denied for minio/minio` (the MinIO product image is no longer publicly pullable from Docker Hub or quay) | The smoke test now starts the documented, verified RustFS S3-compatible overlay; README/DEVELOPMENT quick starts use the same overlay and state the MinIO limitation | `docker compose config` passes for the overlay set; disposable smoke run recorded in §2 |
| 8 | Frontend tests emitted React `act()` warnings | `HealthPage`/`DashboardPage` queries settled after the test had finished | The accessibility tests wait for the page's data-bearing text before auditing | Frontend **114 tests pass**, no act warning |
| 9 | Status documentation contradicted the code | `FEATURE_STATUS.md` said Phases 5–7 “Not Started” and Phase 20 “no Git repository”; the submission checklist reported 79/23 mypy errors, 175/176 worker tests and two commits; the Phase 20 report repeated the stale figures | Reconciled `FEATURE_STATUS.md`, `AGENTS.md`, the submission checklist, the Phase 20 report and added reconciliation notes to the Phase 05/06/07 reports | See §3 and §5; the documents now cite the executed results below |
| 10 | The new CI quality step failed on a clean checkout | CI run `40058469671`: 12 failures with `fixture is missing; run generate_corpus`; the fixtures are generated from source and deliberately gitignored | A concurrent CI fix (`1d83445`) runs a `Generate deterministic Phase 15 fixtures` step (`materialize_corpus()`) before the suite, leaving the tracked manifest as the authority. This audit verified the clean-checkout path | Clean local run: 16 fixtures generated, manifest unchanged, **36/36 pass**; CI run `40063703809` passes the Tests job |
| 11 | The Compose smoke test failed on the CI runner | Runs `40060135632` and `40062256671`: all dependencies were healthy, then the API exited 1 and the worker exited 2. The new failure log showed `asyncpg` `InvalidPasswordError` and `WORKER_API_TOKEN is not set`. The generated secret files were mode 0600 owned by the runner UID; the API/worker run as `appuser` UID 1000 and `_read_secret_file` silently falls back to empty when it cannot read the file | `chmod 0644` on the disposable CI secrets before Compose starts, plus the failure-only log dump and a bounded retry (10 × 1 s) around transient migration connections | Local fresh stacks with both secret sets start healthy; **CI run `40063703809`** (`7112a86`) passed all six smoke steps |

---

## 2. Executed verification (2026-10-24)

| Gate | Command | Result |
|------|---------|--------|
| Backend tests | `uv run --project backend pytest backend/tests -q --tb=short` | **966 passed, 8 skipped** (430.99 s) |
| Worker tests | `uv run --project worker pytest worker/tests -q --tb=short` | **178 passed, 1 skipped** (23.50 s) |
| Frontend tests | `npm --prefix frontend run test` | **114 passed** (13 files) |
| Quality suite | generate fixtures via `tests.quality.corpus.materialize_corpus()` (CI step), then `uv run --project worker pytest tests/quality -q` | **36 passed** from a clean, fixture-less checkout; tracked manifest unchanged |
| Backend mypy | `uv run --project backend mypy backend/src` | **Success: 95 source files, 0 issues** |
| Worker mypy | `uv run --project worker mypy --config-file worker/mypy.ini worker/src` | **Success: 72 source files, 0 issues** |
| Ruff lint | backend + shared + worker | **All checks passed** |
| Ruff format | backend + shared + worker | **169 + 86 files formatted** |
| Frontend lint / typecheck / format | `npm --prefix frontend run lint / typecheck / format:check` | **Pass** |
| Contract check | `npm --prefix frontend run contract:check` | **61 models match** |
| Contrast check | `npm --prefix frontend run contrast:check` | **Every pair meets WCAG 2.2** |
| Production build | `npm --prefix frontend run build` | **Pass** (19 routes) |
| Research evaluation | `uv run --project backend python scripts/phase17_research_eval.py --output …` | **20/20 checks pass** |
| Live workflow probe | `frontend_workflow.py` against `https://localhost:18444` | **25/25 checks pass** |
| Live security probe | `frontend_security_probe.py` against `https://localhost:18444` | **11/11 checks pass** |
| Live static engine | real upload → analysis through the proxy | Task ran; **1 finding (`DT-MANIFEST-005`)**; raw format `droidtrace.static.report/1.0` |
| Static-rule sync | `python3 scripts/sync_static_rules.py --check` | **4 generated files match** |
| Compose smoke (disposable project) | RustFS overlay, `up -d --build --wait` | **Started and probed successfully** (see §2.1) |

### 2.1 Compose smoke test

The MinIO product image cannot be pulled from Docker Hub or quay in this
environment, so the workflow and the documentation use the supported
S3-compatible fallback:

```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --wait
```

A disposable project (`droidtrace-smoke`, with container names scoped to the
project) started all six services, answered `/health/live`, `/health/ready`,
`/api/v1/health` and the frontend, and was then removed. A second disposable
project with a fresh database and freshly generated secrets (not the mon
secrets) also started healthy. The MinIO path remains valid Compose
configuration but is **unverified**; no claim is made that it starts. The
RustFS path is the one the local stacks already use, and its image is pinned by
digest in the overlay so it cannot drift silently.

CI runs `40060135632` and `40062256671` nevertheless failed this smoke test. The
failure-only log dump added by defect #11 showed the cause: the generated
secret files were mode 0600 owned by the runner UID, so the API/worker
(`appuser`, UID 1000) could not read them. `_read_secret_file` silently falls
back to empty, producing `InvalidPasswordError` and a missing worker token. The
CI workflow now `chmod 0644`s those disposable secrets before Compose starts.
The migration retry remains as a separate transient-connection guard. The final
CI run [`40063703809`](https://github.com/KartikTengar/droidtrace/actions/runs/40063703809)
on commit `7112a86` passed `Start services`, `Service status`, the service-log
check, the probes and the service-state assertions.

### 2.2 Live-stack preservation

`droidtrace-p16` (7 containers) was **not touched**. `droidtrace-mon` was not
torn down: its nine services and all volumes remain in place. To verify the
static-engine integration against the real API, the `api` and `worker`
containers were recreated in place with the rebuilt images; the other seven
containers (Postgres, Redis, RustFS, frontend, proxy, Prometheus, Grafana) kept
their original containers and data. No volume was deleted. The live job,
finding and report described above were produced through that stack; the
workflow and security probes also created test cases and jobs in the existing
database, and nothing was deleted.

---

## 3. Phase-by-phase status

| Phase | Verdict | Evidence | What is still missing |
|-------|---------|----------|-----------------------|
| 00 Requirements & Scope | **Deliverables complete; exit gate BLOCKED** | Traceability matrix, scope, ADRs, data classification, glossary | **OQ-001**: the full official PS-02 statement is behind portal authentication; only the public summary (OBJ-01…OBJ-06) is available |
| 01 Architecture, Repository, DevEx | **COMPLETE** | Monorepo, Compose profile, healthchecks, secrets, dependency locks; GitHub Actions now runs | The MinIO product image is unpullable (documented); Helm is Phase 16 |
| 02 Case Model, Artifact Store, Provenance | **COMPLETE with limitations** | FS + S3-compatible adapters, SHA-256, detached manifest, retention, backup/restore | MinIO product unverified; GitHub Actions is now verified |
| 03 Safe Analysis Orchestration | **PASS** | Durable lifecycle, Redis queue, outbox/reconciler, leases, fencing, cancellation, supervised execution | — |
| 04 Evidence Contract & Engine Adapters | **PASS** | Contract, generated copies, Androguard/APKiD/Quark/YARA adapters, raw-report persistence, grouping | — |
| 05 Static Manifest, Resource, Bytecode, Rules | **PASS (completed in this audit)** | 20-rule catalogue, static runner, normalizer registered, adapter integrated, Docker wrapper, live job | `nested_archives` coverage is `0.0`, so a single static-engine job is honestly `partial` |
| 06 Certificates, SCA, SBOM, Vulnerability Matching | **PARTIAL** | Certificate/SCA adapters, CycloneDX generator, OSV matcher, library fingerprints; 8 focused tests | No supervised runner program; both engines are `declared`; no normalizers; no end-to-end pipeline |
| 07 Evasion, ZIP Anomalies, Nested Artifacts, Native | **PARTIAL** | Five adapter modules, ZIP safety and entropy logic; hostile-archive tests in `tests/quality` | Adapters use an incompatible in-process `run()` protocol; all five are `declared`; no normalizers; no worker tests for the engines |
| 08 Dynamic Evidence Schema, Replay, Capture | **PARTIAL (synthetic complete)** | Schema, importer, replay, API, synthetic profiles, normalizer | Live device capture never verified (no device); Slice E acceptance criterion 5 is PARTIAL. See §4.8 |
| 09 Graph, Indicators, Comparison | **PASS** | Indicator normalization, graph, policy, comparison, timeline, API, UI | — |
| 10 Scoring, Opacity, Coverage | **PASS** | Versioned deterministic policy, explainability, opacity, coverage | Weights are provisional; no labelled-corpus calibration |
| 11 API, Workflow, Access Control | **PASS** | OpenAPI contract, RBAC, audit triggers, IDOR/security suites | Identity is an API key, not a user; no SSE |
| 12 Frontend Analyst Workbench | **PASS** | 15 routes, credential boundary, accessibility, contract/contrast checks, **114 tests** | No browser E2E suite |
| 13 Reports, Evidence Package, AI Brief | **PASS (2026-10-26)** | JSON/PDF reports, unsigned package, grounded brief, consent workflow; live local Ollama health/brief/assessment with no-fallback control; 8/8 human review, export and evaluation (6/7 agreement, 1 disclosed mismatch) | One local model on one host; real timeout/malformed/refusal behavior fake-tested; 8 synthetic records and one reviewer, so no model-accuracy claim |
| 14 Threat Intelligence, Data Lifecycle | **PASS (2026-10-26)** | Offline STIX matching, consent-gated providers, retention, YARA pack lifecycle; 13 live MalwareBazaar/URLhaus tests and a rebuilt-API HTTP walkthrough | Live schemas/terms are point-in-time; no full-binary transfer; no built-in scheduler |
| 15 Security Validation, Benchmarking, Quality | **PARTIAL at audit → PASS (limited) 2026-10-26** | 36/36 quality suite is a CI step, with corpus generation on every clean checkout; mypy green; regressions enforce in GitHub Actions | Licensed corpus, independent pen test and provider matrix are X-03…X-05. No real-world detection metric is claimed |
| 16 Operations, Deployment, Release | **PARTIAL at audit → PASS (limited) 2026-10-26** | Hosted profile, metrics/Prometheus/Grafana, backup drill, worker/DB/queue drills, SBOM/scans, Trivy container-layer secret scan (0 secrets) | Helm/Vault/sigstore/SLSA, disk-pressure drill, remote TLS, tagged release and VEX are X-06…X-11 |
| 17 Advanced Research Extensions | **PARTIAL at audit → PASS (limited) 2026-10-26** | STIX/YARA interoperability, detached Ed25519 signatures, research cards, 20/20 eval | No live sandbox/detonation (X-12); no production signing trust root (X-13); deferred streams await corpora (X-14) |
| 18 Hackathon Readiness Audit | **PARTIAL at audit → PASS (limited) 2026-10-26** | Runbook, claims ledger, traceability, golden-path verification | OQ-001 official text is X-15; no further code gap |
| 19 Submission Compliance Audit | **PARTIAL at audit → PASS (limited) 2026-10-26** | Checklist, video script, claims ledger | Video/Drive/portal are X-16; OQ-001 is X-17 |
| 20 Submission Recovery / Freeze | **PARTIAL at audit → PASS (limited) 2026-10-26** | Private GitHub repository, 50 commits, CI, docs | Collaborators X-18; organiser clarification X-19; video/portal X-20 |

---

## 4. Remediation for everything that is not green

### 4.1 Phase 06 — certificates and SCA (implementation gap)

1. Write `worker/src/droidtrace/engines/programs/certificate_runner.py` and
   `sca_runner.py` that call the existing `CertificateAdapter.verify()` /
   SCA parsing code and write the raw report formats.
2. Refactor `CertificateAdapter` and the SCA adapter to the supervised
   protocol (`build_request` returns an `ExecutionRequest`; `collect_raw_output`
   reads the report) instead of the in-process `run()`.
3. Add normalizers for `droidtrace.certificate.report/1.0` and
   `droidtrace.sca.report/1.0`; register them in
   `shared/evidence-contracts/python/droidtrace_evidence/version.py` and
   `normalizers/__init__.py`; regenerate the copies.
4. Change both registry entries from `_declared` to integrated with the runner
   paths; add the Docker wrappers and `chmod` lines.
5. Add worker tests (one real synthetic APK per engine), a live job per engine,
   and update the Phase 06 report to PASS only when all of the above ran.

### 4.2 Phase 07 — five adapters (implementation gap)

1. Put a single supervised `phase07_runner.py` in
   `worker/src/droidtrace/engines/programs/` with a `--mode
   zip_inventory|nested_artifacts|entropy_analysis|packer_signals|elf_jni`
   argument; each mode calls the existing parsing code and writes a bounded
   JSON report.
2. Replace each adapter's dict-returning `build_request` with the
   `ExecutionRequest` protocol and implement `collect_raw_output`.
3. Add one normalizer per report format and register them; regenerate the
   contract copies.
4. Register the five engines as integrated, add Docker wrappers, add worker
   tests and one live job per engine.
5. Re-run the hostile-archive/fuzz suite and the Phase 07 report only then.

### 4.3 Phase 13 — live model and human review

**Resolved 2026-10-26 — Phase 13 PASS.**

1. **Local model:** Ollama `v0.40.11` served `qwen2.5:0.5b` on the private
   Docker bridge with cloud disabled. Forced health, brief and assessment
   passed through the running API with `external_transfer=false`; stopping
   Ollama returned `AI_UNAVAILABLE` with no stored output and no remote
   fallback; restart recovered. Raw evidence:
   `docs/reports/evidence/phase13-local-ai-2026-10-25/`.
2. **Human review:** Kartik Tengar reviewed all 8 records through
   `python -m droidtrace.tools.review_claims`; status is `pending=0`,
   `reviewed=8`, `unresolved=0`. The export is
   `docs/ai/brief-claim-reviewed-2026-10-22.jsonl`.
3. **Evaluation:** 8 human-reviewed claims, 7 compared, 6 agreements, 1
   disclosed mismatch (`fabricated-reference`: human `insufficient_evidence`,
   checker `rejected`), 1 `manual_review` uncertain; agreement 6/7 (0.8571).
   This is checker agreement, not model accuracy. The mismatch was retained.

**Historical 2026-10-25 update:** the external opt-in path was live-verified
once against an operator-supplied NVIDIA endpoint (ADR-023). That did not
verify the local path or satisfy the human-review gate at the time. The brief
now labels a passing citation check `citation_resolved`, withholds rejected
text by default, and the package download re-verifies the recorded digest.

**Remaining limits:** one local model on one host; real timeout, refusal and
malformed-output behavior remain fake-tested; the packet has 8 synthetic
records and one reviewer, below the preferred 30; no semantic-entailment or
model-accuracy claim is made.

### 4.4 Phase 14 — live threat intelligence

**Resolved 2026-10-26 — Phase 14 PASS.** With the owner-supplied temporary
abuse.ch Auth-Key (used in process environment and the gitignored
`backend/.env`; never committed, and removed from both during final hygiene):

1. Provider egress and both switches were enabled for the live run, and the
   cache-encryption/provider keys were supplied through environment variables.
2. Thirteen live MalwareBazaar/URLhaus tests passed, and a rebuilt Compose API
   passed hit, cache-hit, URL/IPv4 host, IPv6-refusal, query-history, purge and
   provider-disable checks. The live run found and fixed URLhaus flat
   URL-response parsing and the incorrect IPv6 capability; see
   `docs/reports/PHASE-14-REPORT.md` §4.3.
3. Phase 13 was still open when Phase 14 closed; the owner explicitly waived
   the one-phase-at-a-time dependency for Phase 14 only. Phase 13 closed PASS
   later on 2026-10-26 (§4.3), so the sequencing dependency is now satisfied.

Runtime defaults were restored to `THREAT_INTEL_ENABLED=false`, no provider or
cache key, and both provider rows disabled.

### 4.5 Phase 15 — own closure decision

The technical exit gates are met: the quality suite is a CI step (with
deterministic corpus generation on a clean checkout), its regression checks are
enforced rather than merely available, mypy is green, and the documented
limitations are in place. Phase 13 and Phase 14 closed PASS on 2026-10-26, so
the sequential predecessor gate is satisfied. **Phase 15's own closure decision
was recorded as PASS (limited) on 2026-10-26** against its documented limits.
The licensed corpus, independent pen test and full provider matrix are
owner-accepted external dependencies X-03…X-05. Do **not** report a detection
rate without a licensed, human-reviewed corpus.

### 4.6 Phase 16 — operations and release

**Final-freeze status:** item 5 (container-layer secret scan) was executed with
Trivy 0.76.1 over six current images/13 targets: **0 secrets**. Items 1–4 and
6–7 remain external-only and are owner-accepted as X-06…X-11.

1. **Helm:** add `infra/helm/droidtrace` (Deployments, Services, ConfigMap,
   Secret references, probes); verify with `helm lint` and `helm template`,
   then deploy to a disposable kind/k3d cluster.
2. **Vault / External Secrets:** deploy Vault (dev or Helm) and move the
   Compose secrets to it, or record a written scope decision that Compose
   secrets are the accepted deployment mechanism.
3. **sigstore / SLSA:** sign the built images with `cosign`, generate SLSA
   provenance in CI, and store the attestations with the release.
4. **Disk-pressure drill:** run the disposable stack on a bounded loopback
   filesystem, fill it with `fallocate`, and verify the disk-low alert and
   job behaviour.
5. **Container-layer secret scan:** add
   `trivy image --scanners secret` for every image and fail CI on a finding.
6. **Tagged/signed release:** create a signed `v1.0.0` tag, publish a GitHub
   release with SBOMs, scans and signatures attached.
7. **CVE policy:** define a severity threshold, produce VEX statements for
   accepted findings, and enforce the policy in CI.

### 4.7 Phase 17 — sandbox, signing, corpora

**Final-freeze status:** the locally executable research checks are complete;
the three items below are owner-accepted external dependencies X-12…X-14.

1. Build an approved sandbox with reset/rollback, egress policy and an
   escape-response test; run one detonation and record it.
2. Establish key custody, rotation, revocation and a published trust root;
   only then use a production-signed package.
3. Obtain the representative corpora/datasets for research streams 003–013.
4. Phase 13's 8-record human review is complete (one reviewer, 2026-10-26;
   6/7 checker agreement, one disclosed mismatch). A two-reviewer research
   metric remains deferred; it is not a blocker for Phase 17's implemented
   streams.

### 4.8 Phase 00 and Phase 08 residual evidence gaps

**Final-freeze status:** Phase 00 closes PASS (limited); OQ-001 is accepted as
X-01. **Phase 08 remains PARTIAL** and is deliberately excluded from the
exception register. The live-capture steps below are still the only way to
close it.

**Phase 00 (OQ-001).** The full official PS-02 statement is only available to a
logged-in team leader. Retrieve it from the portal, store the source text with
its retrieval date, and map each requirement into
`docs/requirements/PS02_TRACEABILITY.md`. Do not infer requirements from the
public summary. Mark OQ-001 RESOLVED only when the mapping is reviewed.

**Phase 08 (live capture).** The schema, importer, replay and synthetic profiles
are verified; only live capture is not.

1. Use an authorised Android test device or emulator on an isolated lab
   network. Record the device model, Android version, Frida server version and
   the authorization reference.
2. Run the approved capture helper against a benign, purpose-built test app;
   keep the consent record and the session log.
3. Produce a trace envelope, upload it through the API, import and replay it.
   Verify event counts, correlation IDs, coverage and limitations, and that the
   replay is deterministic.
4. Remove the device from the lab network, revoke the capture credentials and
   record the teardown. Only then mark the live-capture item PASS.

### 4.9 Phase 18–20 — submission

**Final-freeze status:** the audits and engineering freeze close PASS
(limited). The human actions below were not executed and are accepted as
X-16…X-20; no submission-completion claim is made.

1. Send `docs/ORGANISER_CLARIFICATION_MESSAGE.md` to the organisers and keep
   the reply. Do not construct retroactive commits.
2. Add every registered team member as a collaborator
   (`docs/COLLABORATOR_ADDITION_STEPS.md`).
3. Record the 8–10 minute video from `docs/HACKATHON_VIDEO_SCRIPT.md`.
4. Upload it to Google Drive with Viewer access for
   `hackathonccsubihar@gmail.com`.
5. Submit the Drive link through the official portal before
   **26 October 2026, 23:59 IST**.
6. Keep the repository private; do not add binaries, secrets or runtime data.

---

## 5. Corrections to earlier reports and documents

| Document | Claim that was not true | Correction |
|----------|-------------------------|------------|
| `PHASE-05-REPORT.md` | “normalizer registered”, “`scripts/generate_static_rules.py` written”, live `droidtrace-static` run | The normalizer was not registered and the script did not exist. The audit registered the normalizer, added `scripts/sync_static_rules.py`, integrated the engine and re-ran a live job. The report now carries a reconciliation note |
| `PHASE-06-REPORT.md` | “Engine registrations include certificates and sca — Pass”; “integrated through supervisor — Pass”; “`scripts/generate_static_rules.py` written”; “88/94 tests” | At audit time both engines were `declared`, used an in-process `run()` and had no normalizers; the named script never existed. Both later gained supervised runners and normalizers and closed **PASS (limited)** on 2026-10-26; the report carries reconciliation notes |
| `PHASE-07-REPORT.md` | Acceptance checklist all checked; “mypy 1 pre-existing error”; “80/94 tests” | At audit time the five engines were declared, not integrated, with no normalizers or engine tests. They were later integrated as supervised runners, live-exercised, and Phase 07 closed **PASS (limited)** on 2026-10-26; the report carries a reconciliation note |
| `PHASE-08-REPORT.md` | “PASS with one documented partial” while acceptance criterion 5 (live capture) is PARTIAL | Phase 08 is **PARTIAL** until live capture is verified; slices A–D, F and G pass. The audit added the live-capture steps in §4.8 and a reconciliation note to the report |
| `PHASE-13-REPORT.md` | “PARTIAL”; no live local model; 8 claim-review records pending | Updated 2026-10-26: live local Ollama health/brief/assessment with a no-fallback control, and 8/8 human review exported and evaluated. Phase 13 is **PASS**; see §4.3 and `PHASE-13-REPORT.md` §12 |
| `PHASE-15-REPORT.md` | “No hosted CI/Git”; worker mypy red | GitHub Actions exists and runs; worker mypy is clean (79 files). The Phase 13/14 predecessor gates closed on 2026-10-26; Phase 15 closed **PASS (limited)** the same day under X-03…X-05 |
| `PHASE-20-REPORT.md` | “2 commits”, “175/176 worker”, “974 collected”, “mypy known pre-existing issues” | There are 18 commits at audit time plus the smoke-test fix (including the concurrent CI fix `1d83445`), worker is 178/1, backend is 966 passed/8 skipped with Redis, and mypy is clean (95/72). The report carries a reconciliation note |
| `HACKATHON_SUBMISSION_CHECKLIST.md` | Duplicate §2/§8; “initialize Git repository” and “make additional commits reflecting chronology”; 79/23 mypy errors; two commits | Rewritten; the retroactive-commit instruction is removed because it would fabricate history; current results and blockers are stated |
| `FEATURE_STATUS.md` | Phases 5–7 “Not Started”; Phase 17 duplicated; 18/19 missing; Phase 20 “no Git repository” | Rewritten to the state in §3, with one Phase 17 section and Phases 18–20 present |
| `PS02_TRACEABILITY.md` | “Not started” for the artifact store, static analysis, certificates and evasion; duplicate frontend rows; “no hosted CI”; 70 worker files | Updated to the audited statuses (Phase 05 complete; Phases 06–08 partial), merged the frontend rows, and corrected the CI/mypy figures |

---

## 6. What cannot be made green from this repository

These are not code defects. They need a person, a credential or an external
system, and the project's honesty rules forbid pretending otherwise:

- **OQ-001** — the full PS-02 specification is behind the portal login.
- **Phase 15 external evidence** — the phase is closed PASS (limited), but a
  licensed corpus, an independent pen test and the full provider matrix remain
  external (X-03…X-05); no real-world detection metric is claimed.
- **Live sandbox/detonation** — no approved isolation boundary.
- **Production signing** — no custody/rotation/revocation/trust root.
- **Detection metrics** — no licensed, human-reviewed corpus.
- **Helm/Vault/sigstore/SLSA, remote TLS, signed release, VEX, disk-pressure
  drill** — not implemented/executed (Phase 16, X-06…X-11).
- **Live detonation sandbox and production signing trust root** — external
  (Phase 17, X-12/X-13).
- **Video, Drive upload, portal submission, collaborators** — team-leader
  actions (X-16, X-18, X-20).
- **Authentic iterative commit history** — cannot be created retroactively
  without fabricating records; organiser clarification is the correct path
  (X-19).
- **Phase 08 live ADB/Frida capture** — not executed; the phase stays PARTIAL
  and is not an accepted exception.

Phase 13's local-model and human-review blockers, and Phase 14's live-TI
blocker, are **resolved** and removed from this list; their evidence is in
§4.3, §4.4 and `PHASE-13-REPORT.md` §12.

---

## 7. Reproduce this audit

```bash
# Python
uv run --project backend pytest backend/tests -q
uv run --project worker pytest worker/tests -q
uv run --project worker pytest tests/quality -q

# Static rules
python3 scripts/sync_static_rules.py --check

# Type/lint
uv run --project backend mypy backend/src
uv run --project worker mypy --config-file worker/mypy.ini worker/src
uv run --project backend ruff check backend/src backend/tests shared/evidence-contracts/python
uv run --project worker ruff check worker/src worker/tests

# Frontend
npm --prefix frontend run lint
npm --prefix frontend run typecheck
npm --prefix frontend run test
npm --prefix frontend run contract:check
npm --prefix frontend run contrast:check
npm --prefix frontend run build

# Live stack (RustFS fallback; MinIO image is not pullable)
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --wait
python3 ../tests/integration/frontend_workflow.py --base-url https://localhost:18444 --api-key <key>
python3 ../tests/integration/frontend_security_probe.py --base-url https://localhost:18444 --api-key <key>
```

The integration scripts need an unverified TLS context when run against the
self-signed local proxy; the wrapper used for this audit is
`/tmp/opencode/audit/run_integration.py` (outside the repository).

---

*Audit performed 2026-10-24; final-freeze addendum 2026-10-26. Every result in
§2 was produced by a command that ran; nothing in §3 is inferred from source
code alone. Addendum results are recorded with the phase reports and closure
register. No production-readiness, vulnerability-free or detection-accuracy
claim is made.*
