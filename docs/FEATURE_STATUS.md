# DroidTrace Feature Status

**Version:** 2.0
**Date:** 2026-10-23
**Phase:** 16 — Operations, Deployment, Release (operations-hardening slice implemented and verified locally; Phase 16 closure withheld; Phases 13–15 remain PARTIAL)
**Status:** Living document — Updated per phase completion

> **Rule**: No feature is marked complete without acceptance evidence (tests, docs, demo). "Code generated" ≠ complete.

---

## Feature Status Legend

| Status | Meaning |
|--------|---------|
| 🟢 **Complete** | All acceptance criteria met; tests passing; docs updated; demo recorded |
| 🟡 **In Progress** | Implementation started; some criteria met; evidence partial |
| 🔵 **Planned** | Designed; dependencies met; ready to start |
| ⚪ **Not Started** | Dependencies not met; or deferred |
| 🔴 **Blocked** | Blocker identified; cannot proceed |
| ⚫ **Deferred** | Explicitly postponed; reason documented |

---

## Phase 0: Requirements & Scope

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| PS-02 Traceability Matrix | 🟢 Complete | `docs/requirements/PS02_TRACEABILITY.md` | 13 FRs, 9 NFRs, 5 PS02-* (unresolved) |
| Product Scope Document | 🟢 Complete | `docs/architecture/PRODUCT_SCOPE.md` | Users, workflow, capabilities, boundaries |
| Architecture Decision Records | 🟢 Complete | `docs/decisions/ADR-001..019` | 19 ADRs (ADR-006 provisional, amended in Phase 11; ADR-017 accepts unsigned packages; ADR-018/019 cover Phase 14 intelligence and YARA) |
| Data Classification & Privacy | 🟢 Complete | `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md` | 4 classes, 25 data categories, consent model |
| Glossary & Open Questions | 🟢 Complete | `docs/GLOSSARY_AND_OPEN_QUESTIONS.md` | 50+ terms, 19 open questions |
| Phase 00 Exit Gate | 🔴 Blocked | Blocker: OQ-001 | Official PS-02 text not retrieved |

---

## Phase 1: Architecture, Repository, DevEx

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| Monorepo Structure | 🟢 Complete | `frontend/`, `backend/`, `worker/`, `infra/`, `docs/`, `scripts/`, root `package.json` + tooling-only `pyproject.toml` | ADR-001; root installs no component deps |
| Docker Compose Dev Env | 🟢 Complete | `infra/docker-compose.yml`, `infra/docker-compose.s3-fallback.yml` | 6 containers running; 5 healthchecks healthy; worker egress empirically blocked |
| CI Pipeline (lint, typecheck, test, build) | 🟡 In Progress | `.github/workflows/ci.yml`, `npm run ci` | Workflow written and each step's logic verified locally; **workflow never executed on a runner** (no remote repo) |
| Config Validation (.env.example) | 🟢 Complete | `infra/.env.example`, Pydantic `Settings` + `*_FILE` secret resolution | `backend/tests/test_config.py` |
| Health/Readiness Endpoints | 🟢 Complete | `/health/live`, `/health/ready` (infra-level), `/api/v1/health` (aggregate) | `backend/tests/test_health.py` |
| Structured Logging | 🟢 Complete | `backend/src/droidtrace/core/logging.py` | `backend/tests/test_logging.py`; JSON output verified in running container |
| Secrets Management (local) | 🟢 Complete | `scripts/generate-secrets.sh`, `.gitignore`, docker secrets, Redis `--requirepass` | No secrets in Git; RustFS fallback uses `secrets/rustfs.env` (filesystem lacks POSIX modes) |
| AGENTS.md | 🟢 Complete | `AGENTS.md` | Security invariants, per-phase rules |
| Development Docs | 🟢 Complete | `docs/DEVELOPMENT.md`, `docs/architecture/ARCHITECTURE.md`, `README.md` | Includes verified-results table and troubleshooting |
| Dependency Locking | 🟢 Complete | `backend/uv.lock`, `worker/uv.lock`, `frontend/package-lock.json` | Androguard 3.3.5 + APKiD 2.1.3 resolve together (85 pkgs) |
| Worker Healthcheck | ⚪ Not Started | — | Deliberately omitted: worker has no HTTP surface yet. Heartbeat lands in Phase 03 |
| MinIO Service Verification | 🟡 In Progress | `docker pull minio/minio` denied in this environment | Verified via documented RustFS S3 fallback instead; ADR-003 path unverified here |
| Kubernetes / Helm | ⚪ Not Started | — | Phase 16 |

---

## Phase 2: Case Model, Artifact Store, Provenance

**Phase outcome: COMPLETE** (with explicit limitations) — see [`docs/reports/PHASE-02-REPORT.md`](reports/PHASE-02-REPORT.md).
All six canonical acceptance criteria and all three exit-gate statements have executed evidence. Two *additional* verification items remain `UNVERIFIED` for environmental reasons and are **not** claimed as passed: hosted GitHub Actions (no remote repository) and the MinIO product image (registry access denied).

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| Data Model & Migrations | 🟢 Complete | `backend/src/droidtrace/db/models.py`, `backend/alembic/versions/`, head `ba49f47eac2e` | Case, Artifact, AnalysisRun, EngineRun, AuditEvent; Alembic is the sole schema authority (`create_all` removed); the container applies its own migrations on start; history is a single linear chain |
| ArtifactStore Interface + FS Adapter | 🟢 Complete | `backend/src/droidtrace/artifact_store/interface.py`, `local.py`, `backend/tests/test_artifact_store.py` | ADR-003; content-addressed immutable objects, staged→verified→committed, staging purge on start; `preserve_bytes` protects shared content |
| ArtifactStore MinIO Adapter | 🟡 In Progress | `backend/src/droidtrace/artifact_store/minio_store.py`, `backend/tests/test_minio_store.py`, `backend/tests/test_object_store_live.py` | Unit-tested against a fake S3 client **and** against a live S3-compatible server (RustFS, 8 tests). The **MinIO product itself is unverified** — its image cannot be pulled in this environment |
| Streamed Upload + Validation | 🟢 Complete | `backend/src/droidtrace/api/v1/upload.py`, `artifacts.py`, `backend/tests/test_integration.py` | Streams to staging in 64 KiB chunks; size limit → 413; bounded ZIP validation windows; re-upload of identical bytes is idempotent per case; traversal filenames never reach a storage path |
| SHA-256 + Detached Manifest | 🟢 Complete | `verify_integrity()` in both adapters, `GET /artifacts/{id}/verify`, `GET /artifacts/case/{id}/manifest` | Digest computed on ingest, verified on commit, re-verified on read; tamper detected in tests **and** in the live stack (`integrity_verified` flipped `True`→`False` after overwriting the stored object) |
| Provenance Service | 🟢 Complete | `backend/src/droidtrace/api/v1/provenance.py`, `backend/tests/test_integration.py` | Analysis/engine run lifecycle, engine version + ruleset + config digest, timestamps, idempotency keys |
| Retention/Deletion + Backup Design | 🟢 Complete | `backend/src/droidtrace/api/v1/retention.py`, `backend/src/droidtrace/services/retention_service.py` | Legal hold blocks deletion; soft delete + restore preserve the bytes; permanent deletion is policy-gated; backup info with manifest digest |
| Audit Trail | 🟢 Complete | `AuditEvent` writes on retention create/update/soft-delete/restore, artifact deletion and permanent deletion | The permanent-deletion record **survives** the deletion of the case (`passive_deletes` + `ON DELETE SET NULL`) and is attributed to the API-key identity |
| Destructive-Operation Authorization | 🟢 Complete | `backend/src/droidtrace/services/authorization.py`, `backend/tests/test_authorization.py` | `DESTRUCTIVE_OPERATIONS_ENABLED` (default `false`) + an authenticated admin principal (`X-API-Key`); enforced in the policy layer **and** the service layer, re-checked at the route; deletion of original evidence is treated the same way. Verified live: 403 disabled / 403 unauthenticated / 401 bad key / 204 admin |
| Backup/Restore End-to-End Exercise | 🟢 Complete | `backend/src/droidtrace/services/backup_service.py`, `backend/tests/test_exit_gate.py` | Portable bundles (`manifest.json` + digest-addressed objects), independent verification, restore re-verifies every digest before and after writing; a tampered bundle is refused. Exercised live through the API against the running stack |
| Test Coverage | 🟢 Complete | `pyproject.toml` `[tool.coverage.*]`, `npm run coverage:python` | 84% total, `fail_under = 80` enforced in config and CI. A greenlet tracing defect (SQLAlchemy's asyncio driver) made the first reading meaningless (74% with every handler "untested"); fixed with `concurrency = ["greenlet"]` |
| Full Authentication Subsystem | ⚪ Not Started | — | Users, OIDC, key rotation and hashing at rest remain open; ADR-006 §2 is still provisional. **Phase 11 delivered the authorization *policy* instead**: the four roles, the ownership rule and the API-key identity (`docs/reports/PHASE-11-REPORT.md`). The user model is future work |

---

## Phase 3: Safe Analysis Orchestration

**Phase outcome: PASS** — see [`docs/reports/PHASE-03-REPORT.md`](reports/PHASE-03-REPORT.md).
Every exit-gate criterion has executed evidence, including live fault injection against the running Compose stack (34 live job-flow checks and 17 live recovery checks). The live run exposed and fixed three real defects, each with a regression test. The hosted CI runner and the MinIO product image remain `UNVERIFIED` for environmental reasons.

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| Durable Job Lifecycle | 🟢 Complete | `backend/src/droidtrace/db/models.py`, `backend/alembic/versions/f5a6b7c8d9e0_*` (reversible: the enum types are rebuilt on the way down) | PostgreSQL is the authority (ADR-011); `analysis_runs` + `engine_runs` carry the lease, the attempt counter, the fencing token, the outcome and the outbox marker |
| Explicit State Machine | 🟢 Complete | `backend/src/droidtrace/services/job_state.py`, `backend/tests/test_job_state.py` (79 tests) | Every allowed transition is declared; **every** disallowed pair is enumerated and rejected; terminal states have no outgoing transitions |
| Redis Job Queue (dispatch channel) | 🟢 Complete | `backend/src/droidtrace/queue/redis_queue.py`, `backend/tests/test_reconciler.py` | Redis transports work and holds no state; losing it delays work, it never loses it |
| Transactional Outbox + Reconciler | 🟢 Complete | `backend/src/droidtrace/core/reconciler.py` | The task row is the outbox; the reconciler republishes undispatched work, reclaims expired leases, applies deadlines and finalises cancellations |
| Idempotent Submission | 🟢 Complete | `compute_job_idempotency_key`, `backend/tests/test_analysis_lifecycle.py` | The same request returns the same job; verified live |
| Safe Concurrent Claiming | 🟢 Complete | `claim_task()` (`SELECT … FOR UPDATE`) | Exactly one worker wins a race; the loser gets a 409 |
| Leases, Heartbeats, Fencing Tokens | 🟢 Complete | `heartbeat_task()`, `dispatch_token` | A worker that lost its lease cannot write to the task another worker now owns |
| Stale-Job Recovery + Bounded Retries | 🟢 Complete | `recover_stale_tasks()`, `promote_retry_scheduled_tasks()` | Verified live: an abandoned task was reclaimed and finished on attempt 2; only transient failures are retried automatically |
| Cancellation + Timeouts | 🟢 Complete | `cancel_job()`, `timeout_expired_tasks()`, `worker/src/droidtrace/execution/supervisor.py` | Cancellation propagates through the heartbeat; a timeout kills the whole process group |
| Worker Container Isolation | 🟢 Complete | `infra/docker-compose.yml`, `worker/Dockerfile` | Non-root, read-only root, `cap_drop: ALL`, `no-new-privileges`, no Docker socket, no egress, `pids-limit`; the worker holds **no database and no object-store credentials** |
| Supervised Tool Execution | 🟢 Complete | `worker/src/droidtrace/execution/supervisor.py`, `worker/tests/test_supervisor.py` (17 tests) | Argument arrays only, a fixed absolute executable, a process group, a wall-clock limit, bounded stdout/stderr, POSIX resource limits, a sanitised environment, scratch always removed |
| Engine Registry (allow-list) | 🟢 Complete | `worker/src/droidtrace/engines/registry.py` | A request names an engine, never a path. `harness` is integrated; the others are declared and report `unsupported_capability` |
| Structured Task Outcomes | 🟢 Complete | `EngineOutcome` (12 values), `backend/tests/test_job_state.py` | A failed engine is `FAILED`, never "no findings"; an empty finding list only means that when the engine completed |
| Raw Output Persistence | 🟢 Complete | `POST /internal/worker/artifacts/raw-output` | The raw output is a **derived** artifact of the input, keeping the Phase 02 provenance chain |
| Per-Engine / Per-Task Status API | 🟢 Complete | `backend/src/droidtrace/api/v1/analysis.py` | Create, list, get, history, cancel, retry, queue status, worker status |
| Truthful Worker & Queue Status | 🟢 Complete | `GET /api/v1/analysis/workers`, `GET /api/v1/analysis/queue` | The liveness comes from a database heartbeat, not from the API being up; a stopped worker is reported `stale` |
| Real Android Analysis Engines | 🟢 Complete | `worker/src/droidtrace/engines/`, `docs/reports/PHASE-04-REPORT.md` | **Integrated in Phase 04**, not in this phase. Androguard `3.3.5`, APKiD `2.1.3` and Quark `26.10.1` run against the real pinned engines; the `harness` engine remains a labelled synthetic self-test |
| User-Level Authentication | ⚪ Not Started | — | ADR-006. A job is attributed to the local principal; the worker interface has its own shared secret. **Phase 11 delivered the API-key identity and the role policy** (ADR-014), not a user model: a key *is* the identity, and a key that leaks is a full identity until it is replaced |

---

## Phase 4: Evidence Contract & Engine Adapters

**Phase outcome: PASS (complete)** — see [`docs/reports/PHASE-04-REPORT.md`](reports/PHASE-04-REPORT.md).
All thirteen executable acceptance criteria have executed evidence, including a live end-to-end run against the running Compose stack with the three real engines (Androguard, APKiD, Quark). The hosted CI runner and the MinIO product image remain `UNVERIFIED` for environmental reasons and are **not** claimed as passed.

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| Evidence Contract v1.0 Schema | 🟢 Complete | `shared/evidence-contracts/python/droidtrace_evidence/`, `shared/evidence-contracts/evidence-contract-v1.schema.json` | ADR-005; the schema is **generated from the models**, so it cannot describe a different shape than the code |
| One Source of Truth + Generated Copies | 🟢 Complete | `scripts/generate_evidence_contract.py`, `backend/tests/test_evidence_contract.py` | ADR-012; the copies in `backend/src/droidtrace_evidence/` and `worker/src/droidtrace_evidence/` are generated and a test asserts they are in sync (ADR-001 keeps the components independent) |
| Three Version Axes (contract / normalizer / raw format) | 🟢 Complete | `droidtrace_evidence/version.py` | Contract `1.0`; normalizers `1.0.0` and `1.1.0`; raw formats `droidtrace.androguard.report/1.0`, `apkid.json/1.0`, `quark.json/1.0`, `droidtrace.generic.stdout/1.0`, `droidtrace.yara/1.0`. A report of an unknown format is refused, never guessed |
| Androguard Adapter | 🟢 Complete | `worker/src/droidtrace/engines/adapters/androguard.py`, `worker/src/droidtrace/engines/programs/androguard_runner.py` | Real `androguard 3.3.5` (Apache-2.0) run as a **supervised subprocess**; manifest, permissions, exported components, DEX inventory, DEX strings, native libraries |
| APKiD Adapter | 🟢 Complete | `worker/src/droidtrace/engines/adapters/apkid.py` | Real `apkid 2.1.3`; packer/compiler/obfuscator identification; APKiD's own JSON preserved byte for byte. `rules_sha256` is the digest of the *uncompiled* sources, so the adapter computes its own digest of the compiled rules |
| Quark Engine Adapter | 🟢 Complete | `worker/src/droidtrace/engines/adapters/quark.py`, `worker/Dockerfile` | Real `quark-engine 26.10.1` in an isolated environment (`/app/engines/quark-venv`); behavioural, permission and native-API rules; Quark's own JSON preserved byte for byte |
| Quark Rule Set Pinning | 🟢 Complete | `worker/scripts/fetch_quark_rules.py`, `worker/Dockerfile` | Pinned twice — commit `80c902f420cf0b7d70ef9e41a9095e445171d01e` and the content digest `sha256:80f76e69…`; vendored at build time, never fetched at run time (the worker has no egress) |
| Machine-Readable Capability Declaration | 🟢 Complete | `droidtrace_evidence/capabilities.py`, `worker/src/droidtrace/engines/registry.py` | Every adapter declares its inputs, operations, invocation, limits, raw format and limitations; a self-contradicting declaration is a **startup failure**, not an analysis failure |
| Adapter Result: Coverage + Errors | 🟢 Complete | `worker/src/droidtrace/engines/base.py`, `worker/tests/test_pipeline.py` | Loss awareness (ADR-005 §5); an unanalysed surface is **absent** from the coverage map, never `0.0`; a missing engine leaves a gap and sets `analysis_completed: False` |
| Raw Report Preservation + Digest Verification | 🟢 Complete | `backend/src/droidtrace/api/v1/internal_worker.py`, `backend/src/droidtrace/db/models.py` (`engine_run_reports`) | The report is stored **before** it is normalized, as a **derived** artifact of the analysed APK; the API refuses an upload whose digest differs from the worker's (HTTP 400); a retry adds a new report and never replaces one |
| Stable Fingerprint + Duplicate/Corroboration Grouping | 🟢 Complete | `droidtrace_evidence/fingerprint.py`, `grouping.py`, `backend/src/droidtrace/services/evidence_service.py` | The fingerprint covers the rule, the artifact digest, the engine-independent issue key and the location — never the duration, the timestamp or the scratch path. A group **never** replaces its members and always carries `constitutes_confirmation = False` |
| Re-normalization Without Re-scanning | 🟢 Complete | `POST /api/v1/analysis/engine-runs/{id}/renormalize`, `backend/src/droidtrace/services/evidence_service.py` | The stored raw report is read from the artifact store and normalized again with an explicit normalizer version; the previous representation stays readable and unchanged. Verified live |
| Honest Outcome Taxonomy | 🟢 Complete | `worker/src/droidtrace/engines/base.py`, `backend/src/droidtrace/services/job_state.py` | The twelve Phase 03 outcomes are reused unchanged; the contract introduces no new status enum. An empty report means only that the engine completed within its own scope |
| Third-Party Licence Inventory | 🟢 Complete | `THIRD_PARTY_NOTICES.md`, `docs/third-party/inventory.json` | The versions, the licences and the integration modes that are actually in the images. **Open**: APKiD's commercial alternative has not been purchased, and the `quark-rules` repository declares no licence |
| Certificate Adapter | ⚪ Not Started | Phase 6 gate | Declared and still not integrated: `certificates` reports `unsupported_capability` and is never pretended to have run |
| Mobile Malware Judgement | ⚪ Not Started | Phase 5, 10 gates | Phase 04 delivers **observations**; the normalized severity of an Androguard observation is `info`, never a malware verdict. Phase 10 delivers the **triage priority**, which is an operational ranking of the supported evidence and explicitly **not** a malware judgement; the thresholds are provisional and no probability is claimed (`docs/reports/PHASE-10-REPORT.md`, ADR-013) |
| MobSF Adapter | ⚫ Deferred | — | Evaluated and deliberately not integrated: it needs the network path ADR-007 forbids and its static coverage overlaps the three integrated engines. Documented as a future optional adapter, not a missing feature |

---

## Phase 5: Static Manifest, Resource, Bytecode, Rules

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| Manifest Analysis (permissions, components) | ⚪ Not Started | Phase 4 gate | Androguard-based |
| Resource Analysis (strings, configs) | ⚪ Not Started | Phase 4 gate | |
| Bytecode Pattern Rules (YARA) | ⚪ Not Started | Phase 4 gate | Custom rule engine |
| False Positive Documentation | ⚪ Not Started | Phase 4 gate | Per-rule limitations |

---

## Phase 6: Certificates, SCA, SBOM, Vulnerability Matching

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| Certificate Chain Analysis | ⚪ Not Started | Phase 5 gate | Self-signed, CA mapping, validity |
| SBOM Generation (SPDX/CycloneDX) | ⚪ Not Started | Phase 5 gate | Declared vs inferred provenance tiers |
| SCA Dependency Extraction | ⚪ Not Started | Phase 5 gate | From bytecode + build metadata |
| Vulnerability Matching (OSV/NVD) | ⚪ Not Started | Phase 5 gate | Offline-first; opt-in online |
| CVE Evidence Linking | ⚪ Not Started | Phase 5 gate | Match → finding with evidence |

---

## Phase 7: Evasion, ZIP Anomalies, Nested Artifacts, Native

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| ZIP Structure Anomaly Detection | ⚪ Not Started | Phase 5 gate | Extra fields, overlaps, central dir |
| Packer/Obfuscator Heuristics | ⚪ Not Started | Phase 5 gate | APKiD + custom |
| Nested APK/DEX/ELF Carving | ⚪ Not Started | Phase 5 gate | Recursive with depth limits |
| String Decoding (XOR, base64, custom) | ⚪ Not Started | Phase 5 gate | Heuristic; status="heuristic" |
| Native Library Metadata | ⚪ Not Started | Phase 5 gate | ELF parse, imports, symbols |

---

## Phase 8: Dynamic Evidence Schema, Replay, Capture

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| Dynamic Trace Schema v1.0 | 🟢 Complete | Phase 4 gate | `dynamic_trace_schema.py`: TraceManifest, 4 normalized-event types, TraceEnvelope, validators; verified in pipeline runs |
| Trace Import + Replay | 🟢 Complete | Phase 4 gate | `trace_importer.py`: JSONL import with SHA-256, dedup, honest stats invariant, 17 edge cases. `trace_replay.py`: 5-stage pipeline, 5 rules, deterministic; all findings carry fingerprint, provenance, observed_at and the real trace digest |
| Determinism Guarantees | 🟢 Complete | Phase 4 gate | Same envelope → same finding ids, order and coverage; wall-clock excluded from asserted content; re-import idempotent |
| Frida Capture Script (versioned) | 🟡 In Progress | Phase 4 gate | `capture_helper.py`: selection/authorization/lifecycle/network-policy implemented; **live-device run not verified** (no emulator or authorized device in this environment) |
| Live Capture Orchestration (gated) | ⚪ Not Started | Phase 16 decision | Authorized lab devices only; helper implemented but unverified — re-run the gate before calling Phase 08 fully verified |
| Engine Integration (dynamic-trace) | 🟢 Complete | Phase 4 gate | `engines/programs/dynamic_trace_runner.py` + adapter registered as an integrated engine (reports `tool_unavailable` until the image ships the executable) |
| Evidence Normalizer Integration | 🟢 Complete | Phase 4 gate | `droidtrace_evidence/normalizers/dynamic_trace.py`: format `droidtrace.dynamic-trace/1.0`; evidence classification preserved (observed / inferred / ai_interpretation) |
| Trace API Surface | 🟢 Complete | Phase 4 gate | `api/v1/dynamic_traces.py`: bounded JSONL upload with SHA-256, status, idempotent replay initiation; all responses carry `evidence_source="dynamic"` |
| Controlled Synthetic Profiles | 🟢 Complete | Phase 4 gate | `tests/droidtrace_fixtures/phase08_profiles.py`: benign (4 events), empty window (0), long run (6) |

**Phase 08 outcome: PASS with one documented partial** (`docs/reports/PHASE-08-REPORT.md` §8). Live capture (Slice E) is implemented but unverified — no device was available.

---

## Phase 9: Graph, Indicators, Comparison

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| Indicator Normalization | 🟢 Complete | `docs/reports/PHASE-09-REPORT.md` §3 Slice A; `shared/evidence-contracts/python/droidtrace_evidence/indicators.py` | Version `1.0.0`. Thirteen families; the original value, the canonical value, the method and the version travel with every indicator; an unnormalizable value is refused with a reason, never given a canonical form. 54 tests in each component. |
| Investigation Graph (provenance-aware) | 🟢 Complete | `docs/reports/PHASE-09-REPORT.md` §3 Slice B; `backend/src/droidtrace/services/graph_service.py` | Typed, precise edges — no `related_to`. Every edge resolves to its finding, engine run, artifact and evidence item. Immutable snapshots keyed by (case, schema version, normalizer version, policy digest, input digest). The expansion is bounded; a widely shared indicator is stated as a spanning relation. 28 service + 8 persistence + 29 contract tests. |
| Common-Infrastructure Policy | 🟢 Complete | `docs/reports/PHASE-09-REPORT.md` §3 Slice C; `shared/evidence-contracts/python/droidtrace_evidence/graph_policy.py` | Version `1.0`, local, source-cited. Annotates and never removes: the relationship and its evidence both stay. A URL is matched by its host, so the commonest indicator is annotated too. |
| APK Side-by-Side Comparison | 🟢 Complete | `docs/reports/PHASE-09-REPORT.md` §3 Slice D; `backend/src/droidtrace/services/comparison_service.py` | Twelve categories. A missing source is `not_analyzed`, never `removed` or `absent`. Identified by (case, pair, schema version, configuration digest, source-state digest). 27 tests. |
| Timeline & Correlations | 🟢 Complete | `docs/reports/PHASE-09-REPORT.md` §3 Slice E; `backend/src/droidtrace/services/timeline_service.py` | The ordering basis is stated; the trace origin travels with every event, so an imported trace is never presented as a live capture. Correlations are heuristic and never claim causation. 18 tests. |
| Graph & Comparison API | 🟢 Complete | `backend/src/droidtrace/api/v1/graph.py`, `backend/src/droidtrace/api/v1/comparison.py` | 11 routes under `/api/v1`. Every route is case-scoped; the two that address a record by id require the caller's case and answer 404 on a mismatch. 14 HTTP tests. |
| Analyst Evidence View | 🟢 Complete | `frontend/src/app/cases/[caseId]/evidence/page.tsx` | The graph's edges with their caveats, the evidence behind a selected edge with the original value, the timeline with its provenance, the comparison's deltas, and a legend that says what the relationships do **not** establish. 4 frontend tests. |

**Phase 09 outcome: PASS** (`docs/reports/PHASE-09-REPORT.md` §10). Every exit-gate item is met and verified. **Re-verified on 2026-10-21:** the backend suite (448 passed, 8 skipped), the Alembic round trip, both lint gates, both format gates and both type checks all pass; the earlier blockage was an environment problem — Postgres and Redis were stopped containers, now started and reached at their container IPs (`172.19.0.2:5432`, `172.19.0.3:6379`), with the recipe recorded in `docs/DEVELOPMENT.md`. Two limitations remain recorded: the worker's strict type check carries pre-existing debt from earlier phases (§11.1, 30 errors in 14 files, all Phase 04–08), and no live dynamic capture has ever been verified (§11.4). Security, privacy, provenance, authorization and error-state implications are recorded in §8.

---

## Phase 10: Scoring, Opacity, Coverage

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| Deterministic Triage Score | 🟢 Complete | Phase 4, 5 gates | **Delivered** (`docs/reports/PHASE-10-REPORT.md`): a versioned, digest-identified policy over the grouped findings, computed in the shared contract and stored immutably. **Provisional**: the weights and bands have not been evaluated against a labelled corpus, so no accuracy or probability claim is made for them |
| Opacity Metric (unknowns) | 🟢 Complete | Phase 4, 5 gates | **Delivered**: the extent to which behaviour could not be observed, with the concealment part and the analysis-limit part kept apart. Three planned dimensions (archive readability, split presence, bytecode availability) are **not measurable** in this release and are named in the opacity's limitations |
| Coverage Map (per surface) | 🟢 Complete | Phase 4, 5 gates | **Delivered**: a matrix of the intended modules against what each did, with the gaps and their reasons, and the engines of the plan that are not integrated. The modules that are not integrated are listed rather than counted as covered |
| Score Explainability (breakdown) | 🟢 Complete | Phase 4, 5 gates | **Delivered**: every contribution names its rule, its findings, its weights, its factors, its caps and its suppression, with a sentence that lets a reader reproduce the arithmetic. The API and the analyst view carry the interpretation and the limitations with every value |

---

## Phase 11: API, Workflow, Access Control

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| Versioned REST API (OpenAPI) | 🟢 Complete | `shared/api-contracts/openapi-v1.json` (93 paths, 101 operations), `scripts/generate_api_contract.py`, `backend/tests/test_api_contract.py` | The contract is **generated** from the application and checked for drift as a test, so it cannot go stale. Every router declares the error responses, and the security scheme is published. ADR-014 |
| Case/Artifact/Analysis CRUD | 🟢 Complete | `backend/src/droidtrace/api/v1/` (cases, artifacts, analysis, provenance, graph, comparison, scoring, dynamic traces, retention) | The workflow is complete: create, upload, analyse, read, verify, compare, score, archive, back up, restore. **SSE streaming is deliberately deferred** — the state transitions are persisted and reliable, and a stream that loses a transition is worse than a poll that is one second late (`docs/architecture/PHASE-11_API_WORKFLOW_ACCESS_CONTROL.md` §9) |
| RBAC (admin/analyst/viewer/automation) | 🟢 Complete | `backend/src/droidtrace/services/authorization.py`, `docs/api/auth-policy.md`, ADR-014 | Ownership is checked **before** the role: a case of another principal is `404`, never `403`. The object's own case decides, so a nested id of another case is refused too. The deployment refuses to start in a hosted configuration without credentials, with a wildcard CORS origin and credentials, with `DEBUG` on, or with a destructive operation enabled and no key holding `admin`. A key that `API_KEY_ROLES` does not name is an **analyst**, never an administrator — the first implementation made it an administrator, and that was a critical finding of the second review (F33). **No RLS and no hash chain** — rejected in ADR-014, with the reasons, and ADR-006 §3/§4 are amended |
| Audit Logging (immutable) | 🟢 Complete | `backend/src/droidtrace/services/disposition_service.py`, `backend/alembic/sql/append_only_trigger.sql`, `backend/alembic/sql/append_only_truncate_trigger.sql`, `docs/security/AUDIT_EVENT_CATALOGUE.md`, `backend/tests/test_audit_trail.py` | Append-only **at the database level**: a trigger refuses every `UPDATE` and every `DELETE`, except the unlink that a parent deletion causes, and a statement-level trigger refuses a `TRUNCATE` (which fires no row trigger — the second review's F34). No escape hatch in the application — a session setting cannot switch it off. The claim is deliberately narrow: the *application* cannot alter its own history; it is not a cryptographic tamper-proof guarantee |
| Pagination, Filtering, Errors | 🟢 Complete | `backend/src/droidtrace/api/errors.py`, `docs/api/error-contract.md`, `docs/api/pagination.md` | One error envelope with a stable code vocabulary, a correlation id and a `retryable` flag; one list envelope with a total that is the count of the *matching* records; a total order with a tie-breaker on every list; the restriction applied in the query, before the count |
| Finding Disposition | 🟢 Complete | `backend/src/droidtrace/services/disposition_service.py`, `backend/tests/test_finding_disposition.py` | The analyst's conclusion is recorded **beside** the finding, never inside it: the finding is the engine's observation and its payload is never rewritten. A change of mind is a new row that names the one it replaced. A refused disposition is audited |
| API Security Checklist (IDOR) | 🟢 Complete | `backend/tests/test_idor.py` (47), `backend/tests/test_security_review.py` (46), `backend/tests/test_security_posture.py` (11) | The IDOR suite covers the case, the artifact, the analysis, the finding, the comparison, the score, the graph, the export, the backup, the restore, the disposition, the worker interface and the queue counts, over every HTTP method |

**Phase 11 outcome: PASS** ([`docs/reports/PHASE-11-REPORT.md`](reports/PHASE-11-REPORT.md) §10). The first independent security review returned **FAIL** with 32 findings (5 critical); all of them are fixed and each fix has a named regression test. A second, **probe-driven** review found four more (F33–F36), of which one was **critical**: a key that `API_KEY_ROLES` did not name was given the *administrator* role, so a CI key added in a hurry held the whole deployment. All four are fixed, with nine further regression tests, and the probe now reports 0 failures. Recorded limitations: no SSE (the polling is the supported path), the report endpoints are Phase 13, the identity is a key rather than a user, and the rate limits are process-local.

---

## Phase 12: Frontend Analyst Workbench

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| Case Dashboard | 🟢 Complete | Phase 1, 11 gates | `frontend/src/app/page.tsx` — the cases you can reach, the jobs in flight, the outcome vocabulary and the service health. Every count names the source it came from; a count the API cannot supply reads "Unavailable", never zero |
| Artifact Detail View | 🟢 Complete | Phase 2, 11 gates | `frontend/src/app/cases/[caseId]/artifacts/` — the upload with a real progress signal, the digest the API returned, the server-side integrity verification and the download |
| Findings Table (filter, sort, export) | 🟢 Complete | Phase 4, 11 gates | `findings/page.tsx` — the server's filters and pagination, the detail panel with the observation, the evidence, the caveats and the disposition history. The export of a finding list is not a separate route; the findings themselves are readable as the API's own response |
| Graph Visualization | 🟢 Complete | Phase 9, 11 gates | `graph/page.tsx` — a **table** of relationships with a detail panel, not a drawing: the type, the match method, the observations and what the relationship does *not* establish are text. The table is also the accessible alternative — nothing needs a mouse |
| Report Builder | 🟢 Complete | Phase 13 | `reports/page.tsx` generates a report only from a terminal analysis run, lists saved reports, shows the digest, triage, coverage, opacity, findings, engine outcomes and caveats, and downloads the stored PDF |
| Accessibility (WCAG 2.1 AA) | 🟢 Complete | Phase 11 gate | `axe-core` in CI, the contrast computed from the tokens, and the audit in `docs/frontend/ACCESSIBILITY.md` — including what was **not** verified |
| Case list and create-case flow | 🟢 Complete | Phase 2, 11 gates | `frontend/src/app/cases/` — the server's listing with its own total, server-side pagination, the archived cases, and a page filter that says out loud that it narrows the loaded page only |
| Analysis lifecycle | 🟢 Complete | Phase 3, 11 gates | `analysis/page.tsx` — submit against the deployment's engine catalogue, watch the persisted state, cancel with a confirmation, retry with a reason |
| Coverage, opacity and triage priority | 🟢 Complete | Phase 10, 11 gates | `coverage/page.tsx` — three separate values, three panels, a value that was not computed says "Not computed" |
| Comparison matrix | 🟢 Complete | Phase 9, 11 gates | `compare/page.tsx` — the API's own delta states; a missing value reads "Not compared" |
| Dynamic trace viewer | 🟢 Complete | Phase 8, 11 gates | `traces/page.tsx` — every event keeps its origin and its limitations. There is no live badge: Phase 08's live capture is not verified, and there is no live session to badge |
| Provenance and integrity | 🟢 Complete | Phase 2, 11 gates | `provenance/page.tsx` — the lineage, the server-side verification, and the recorded history |
| Design system and component catalogue | 🟢 Complete | — | `docs/frontend/DESIGN_SYSTEM.md` — 12 semantic token groups, 12 primitives, 8 forensic components, and the twelve rules the interface obeys |
| Credential boundary | 🟢 Complete | Phase 11 gates | ADR-015 — the browser holds no API key: a server-side proxy and an httpOnly session cookie. The bundle scan finds no key |

**Phase 12 outcome: PASS** ([`docs/reports/PHASE-12-REPORT.md`](reports/PHASE-12-REPORT.md) §7). 15 routes over real backend state; 91 frontend tests, 25 workflow checks against the running stack and 11 security checks that must fail to attack. One backend endpoint was added (`GET /api/v1/session`) because the interface could not report an identity it had to invent. Recorded limitations: the session store is in-process, there is no browser end-to-end suite, there was no independent second reviewer (the subagent channel was unavailable — the security review was an executable probe instead), and the live capture remains unverified.

---

## Phase 13: Reports, Evidence Package, AI Brief

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| JSON Report Export | 🟢 Complete | Phase 2, 4, 10, 11 gates | Versioned `1.0` report built from persisted evidence, stored as a JSONB snapshot with a SHA-256 digest; regeneration from the saved row is tested to reproduce the digest. `report_schema.py`, `report_service.py` |
| PDF Report | 🟢 Complete | Phase 2, 4, 10, 11 gates | Rendered by ReportLab from the report schema only, escaped, bounded and stored as a derived artifact with its own digest. **Deviation:** ReportLab, not WeasyPrint, so no system HTML renderer is needed. `pdf_service.py` |
| Portable Case Export | 🟢 Complete (unsigned by decision) | Phase 2, 4, 10, 11 gates | Deterministic ZIP (`report.json`, `report.pdf`, `artifacts/<sha256>`, `manifest.json`) with a package digest, omissions and per-file inventory; an offline verifier and a hardened in-process verifier. The manifest records `signed=false`; the verification API result and offline verifier carry `signed=false`/`signature_verified=false` plus an integrity-scope statement, and the UI states the package is unsigned. ADR-017 defers signing until a managed trust root and revocation exist |
| AI Brief (evidence-grounded) | 🟢 Complete (bounded context) | Phase 10, 11, 12 gates | Model output is stored beside the report, never in canonical tables; every claim cites a finding in the same report/context, unsupported claims are dropped and insufficient evidence is a first-class status. `brief_service.py`, 18 tests. ADR-016: no call/reference/data-flow graph is sent; source-to-sink claims are unsupported |
| Local LLM (Ollama) Integration | 🔴 Blocked | Phase 13 gate | The local Ollama path is implemented and covered with a fake provider, but **no live Ollama binary, service, model or container image exists in this environment**, so a real call, timeout, refusal and malformed-output path remain unverified |
| External LLM Opt-In + Consent | 🟢 Complete | Phase 13 gate | Disabled by default; requires `EXTERNAL_CALLS_ENABLED`, `AI_EXTERNAL_PROVIDER_ENABLED`, per-request consent and a reference, and records the transfer in the audit trail. Exercised with a fake provider, not a live third-party service |
| Human-reviewed Claim Support Metric | 🔴 Blocked (workflow ready) | Phase 13 gate | The harness, annotation schema, CLI, versioned packet and review guide exist, but **all 8 packet records are pending**; no human-reviewed label set exists, so no support rate or accuracy claim is made. Packet: `docs/ai/brief-claim-review-packet-v1.json`; guide: `docs/ai/BRIEF_CLAIM_REVIEW_GUIDE.md` |

**Phase 13 outcome: PARTIAL** ([`docs/reports/PHASE-13-REPORT.md`](reports/PHASE-13-REPORT.md) §1, §8 and §10). All executable code and safety criteria pass: reports regenerate with the same digest, PDFs are stored and digest-verified, packages verify offline, claims cannot cite outside the case, the AI path is read-only, and prompt injection is treated as data. Two quality gates are genuinely blocked: no live local model was available, and no human reviewed the claim-support packet. ADR-016 defers backward slicing because no method-level call/data-flow graph exists; ADR-017 accepts explicitly unsigned packages until a scoped signing capability exists. Phase 13 remains PARTIAL. The Phase 14 implementation was executed against its own Phase 2/11 prerequisites; its closure awaits this Phase 13 gate.

---

## Phase 14: Threat Intelligence, Data Lifecycle

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| Offline TI Indicator Matching | 🟢 Complete | Phase 2 (store/retention), Phase 11 (auth/API) | Bounded STIX 2.1 subset import, one active snapshot, case-scoped matching against the latest indicator graph, explicit `not_queried`/`stale`; YARA packs are separate. `intel_stix.py`, `intel_service.py`, 31 Phase 14 tests |
| External TI Opt-In + Consent | 🟡 Complete, live call unverified | Phase 2, 11 gates | Fixed MalwareBazaar/URLhaus endpoints, hash/indicator only, seven states, per-lookup consent/reference, audit, case-scoped AES-256-GCM cache, stale fallback and purge. Adapters exercised only with deterministic fake transports — no live credential/egress |
| Retention Policies + Legal Hold | 🟢 Complete | Phase 2 gate | Admin preview/run, per-case policy, legal hold excludes deletion, durable `retention_pruned`/`case_delete` events. No built-in scheduler |
| Secure Deletion (artifacts + DB) | 🟢 Complete | Phase 2 gate | Tombstones for case/artifacts, shared bytes preserved, case cache/queries cascaded, backup restore refused, case audit event survives with `case_id=NULL` |
| Data Export (GDPR/CCPA) | 🟡 Complete, bounded | Phase 2, 11 gates | Intelligence JSON (digests, not raw queries or ciphertext) plus the Phase 13 portable package. No user accounts, so user-level export is N/A |
| YARA Pack Lifecycle + Scanning | 🟢 Complete | Phase 2, 3, 4, 11 gates | API stores rule text only; admin publish/activate; worker fetches via internal token, verifies digest, compiles with `includes=False` in the supervised process; no active pack is `unsupported_capability`; 10 YARA tests |

**Phase 14 outcome: PARTIAL (implementation complete; closure withheld)** ([`docs/reports/PHASE-14-REPORT.md`](reports/PHASE-14-REPORT.md)). Every applicable Phase 14 acceptance criterion passes (the conditional full-binary item is N/A because no such capability exists): offline matching works without egress, provider bodies contain only the canonical indicator, the seven outcome states are distinct, YARA is worker-compiled, and deletion/tombstone/backup rules are tested. Closure is withheld because (a) Phase 13 remains PARTIAL under the one-phase-at-a-time rule and its report explicitly blocks Phase 14 closure, and (b) no live MalwareBazaar/URLhaus credential or egress exists, so provider schema/terms/latency remain unverified. No live API/worker Compose rebuild or browser E2E was run for this phase; `docker compose config` passes.

---

## Phase 15: Security Validation, Benchmarking, Quality

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| Test Corpus (labelled samples) | 🟢 Complete, synthetic only | Continuous | 18-entry manifest: 16 generated fixtures (2 controls, 14 evaluation) + 2 unresolved external entries (MASTG, DroidBench). Every generated label is `human_reviewed=false`; no sample bytes committed |
| False Positive Rate Measurement | 🟡 Not claimed | Phase 4+ gates | No licensed, human-reviewed corpus exists, so no precision, recall, false-positive rate, accuracy or calibration is reported |
| Performance Benchmarks | 🟢 Complete, descriptive | Phase 3+ gates | 48 probe runs, 3 iterations, 48/48 expected checks, 0 deterministic failures; environment `local-linux-x86_64`, 8 CPUs. Not a throughput or SLO claim |
| Security Testing (fuzz, pen) | 🟢 Complete for tested surfaces; no external pen test | Phase 3+ gates | 8 fuzz tests, 9 cross-surface security tests, 6 package-guard tests, recovery suites; hostile archives, traversal, XXE, STIX/YARA and resource bounds. No sanitizer/coverage-guided fuzzing or external review |
| Known Limitations Registry | 🟢 Complete | All phases | Threat model, residual-risk register, benchmark protocol and demo limitations page |
| Clean-room workflow rehearsal | 🟢 Complete | Phases 2–14 | 36/36 checks from a fresh database/Redis namespace; F-001/F-003 succeeded, F-005 stayed partial with `dex_classes=0.0`; report/PDF/package verified. Live registry used harness/androguard/apkid, not `droidtrace-static` |
| Regression sensitivity | 🟢 Complete, local only | Continuous | Test-only STIX normalization mutation is detected; no hosted CI exists to prove enforcement |
| Quality gates | 🟡 Partial | Continuous | Backend **941 passed/8 skipped** (382.8 s, live Postgres/Redis); worker **175 passed/1 skipped** (21.3 s); backend mypy **92 files, 0 issues**; worker mypy **70 files, 0 issues**; ruff lint+format clean (161 + 83 files); frontend 108 tests, contract 61 models, contrast and build clean; Alembic single head `a9b0c1d2e3f4`. Coverage was **not re-measured** in this run (prior local figure 89%); no hosted CI exists |

**Phase 15 outcome: PARTIAL (implementation and local rehearsal complete; closure withheld)** ([`docs/reports/PHASE-15-REPORT.md`](reports/PHASE-15-REPORT.md)). The corpus, benchmark, fuzz/security tests, recovery evidence, threat model, residual-risk register, clean-room demo and documentation are all present and reproducible locally. The Phase 15 exit gate is not fully met: this workspace is not a Git repository and has no hosted CI, so "regressions fail CI" is not evidenced. Worker strict mypy was red with 34 errors at Phase 15 closure; Phase 16 removed that debt (70 worker files, 0 issues), but Phases 13/14 remain PARTIAL, so their gates cannot be waived. No real-world detection rate is claimed.

---

## Phase 16: Operations, Deployment, Release

**Status: PARTIAL — operations-hardening slice implemented and verified locally; closure withheld.** The hosted profile, operator diagnostics, authenticated metrics, Prometheus/Grafana stack, backup/restore drill plus scheduled runner, worker-drain/SIGKILL/DB-interruption/queue-backlog drills, container SBOM/scans and the Next.js 16 upgrade all have executed evidence. Closure is withheld because no Helm chart, Vault/sealed-secrets, sigstore/SLSA provenance or container-CVE remediation policy exists; disk pressure was not fault-injected; Phases 13–15 remain PARTIAL; and this workspace is not a Git repository and has no hosted CI. No production-readiness or vulnerability-free claim is made.

## Phase 17: Advanced Research Extensions

**Status: PARTIAL — research extensions implemented and evaluated locally; closure withheld.** All 20 regression checks pass (STIX/YARA interoperability, detached signatures, reproducible eval), 966/966 backend tests, 175/176 worker tests, strict mypy clean (95+70 files), ruff lint+format clean (161+83 files), contract check, and Alembic verified. STIX export uses bounded `droidtrace-stix-2.1-subset/1.0` profile (ADR-022); detached Ed25519 signatures provide key-possession proof only (ADR-021). Research cards 012/013 written; decision matrix complete. Remains PARTIAL: no live sandbox/detonation, no production signed-package use (key custody/rotation/revocation/trust-root not established), deferred streams 003–013 minus 012/013 awaiting corpora/datasets, Phase 13 AI claim-support metric has 8 pending human-review records. Exit-gate items 2–5 marked not-applicable/blocked for unimplemented streams.

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| STIX/YARA Interoperability (bounded profile) | 🟡 In Progress | `backend/src/droidtrace/services/intel_stix_export.py`; 7 STIX + 17 signature + 21 report export tests passing; `docs/reports/PHASE-17-REPORT.md` | Profile `droidtrace-stix-2.1-subset/1.0`; unsigned bundles; `x-droidtrace-yara-observation` with `x_droidtrace_not_an_indicator=true`; never indicators or verdicts |
| Detached Package Signatures | 🟡 In Progress | `backend/src/droidtrace/services/package_signature.py`; Ed25519 trust store, revocation/expiry; 1,000-indirect bundle 1,338,210 bytes, median sign/verify 0.536 ms; `docs/reports/PHASE-17-REPORT.md` | `signed_at` signer-asserted; production signing blocked until key custody, rotation, revocation, trust-root publication, trusted timestamp/authorization semantics exist |
| Research Cards 012/013 | 🟡 In Progress | `docs/research/RESEARCH-CARD-012-analysis-workflow-dag-caching-replay.md`, `RESEARCH-CARD-013-collaborative-analyst-feedback.md` | DAG caching/replay; collaborative analyst feedback; deferred/blocked reasons recorded |
| Decision Matrix Phase 17 | 🟡 In Progress | `docs/research/DECISION-MATRIX-PHASE-17.md` | Ranking per plan §3.2: dependency readiness and evidentiary value, not novelty |
| Live sandbox/detonation (card 006) | 🔴 Blocked | — | No approved isolation boundary with reset/rollback/egress/escape-response verification |
| Production signed-package use | 🔴 Blocked | — | No trusted key custody, rotation, revocation distribution, trust-root publication, or trusted timestamp/authorization semantics |
| Deferred streams 003–013 (minus 012/013) | ⚪ Not Started | — | Awaiting representative corpora/datasets and evaluation programmes |

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| Kubernetes Deployment (Helm) | ⚪ Not Started | Phase 1, 15 gates | Deliberately out of scope for this slice; deployment is the documented Compose profile set. No chart exists and none is claimed |
| Backup/Restore Automation | 🟢 Complete for this slice | Phase 2 gate | `scripts/backup_drill.py` **PASS 9/9** in the disposable stack: create → verify → destroy (observed 404) → restore → both artifacts reconstructed with matching byte digests → tampered bundle copy refused → tombstoned case restore refused. `scripts/backup_run.py` (RPO-aware runner) executed with `--max-age-hours 0`: 3 cases examined, 3 bundles created and verified, 0 failures. `infra/systemd/droidtrace-backup.{service,timer}` are **prepared but not enabled**; enabling them is an operator decision. Evidence: `/tmp/opencode/droidtrace-mon/backup-*-report.json` |
| Monitoring/Alerting surfaces (Prom-style metrics + operator status) | 🟢 Complete for this slice | Phase 1, 11 gates | `backend/src/droidtrace/api/v1/operations.py`: `/internal/metrics` (bounded aggregates; authenticated by `METRICS_TOKEN`; no case ids, filenames, paths or exception text as labels), `/api/v1/operations/status` (admin-only states/capacities) and `/api/v1/operations/storage/reconcile` (admin-only, non-destructive). The DB probe is **time-bounded (3 s)** so a stopped database returns 503 and a scrapeable metrics response instead of hanging on Docker DNS retries; regression tests cover the bound and the disk-low alert decision. 9 tests in `backend/tests/test_operations.py`; live probes 401/401/200 and `droidtrace_dependency_up{service="database"} 0→1` across a real Postgres stop/start |
| Dashboard/Grafana stack for those metrics | 🟢 Complete for this slice | Metrics row | Pinned `prom/prometheus:v3.11.3` + `grafana/grafana:11.6.9-security-01`, authenticated Bearer scrape from `/run/secrets/metrics_token`, 8 real-family alert rules and a 13-panel provisioned dashboard (`uid=droidtrace-operations`). Static validation **4/4 PASS** (`promtool` from the pinned image); live verification **11/11 PASS** on two vantages (in-network and host loopback through the opt-in local overlay): real `droidtrace_build_info` series, target up, datasource query frame, Grafana 401 unauthenticated, metrics 401/401/200. The Grafana web UI was not browser-inspected; the API/provisioning equivalent is what is verified. Host publishing requires the local overlay's extra non-internal network — Docker does not publish ports for `internal: true`-only containers; that overlay's egress trade-off is documented |
| Hosted (private-team) Compose profile | 🟢 Complete for this slice | Phase 1, 11, 12 gates | `infra/docker-compose.hosted.yml` + `infra/hosted/Caddyfile(.local)` + `infra/.env.hosted.example`: only Caddy publishes 80/443; `/api/v1/internal/*` refused publicly (verified 404 live); the browser's 401 advertises the sign-in flow, never a key; staged hardening (read-only, cap_drop, pids limits) on api/frontend; `docker compose config --quiet` passes for the full overlay set |
| Graceful worker shutdown (drain) | 🟢 Complete for this slice | Phase 3 gate | SIGTERM puts the worker into `draining` — it keeps renewing the lease until the in-flight task finishes, reports the state on every heartbeat, and accepts no new task. Live drill in the disposable stack: job `running` at stop → `succeeded` while the worker had exited (in-flight completion during drain). Backend surfaces the state; the workbench marks a draining worker. Worker and backend tests cover the state |
| Fault recovery: worker death, DB interruption, queue backlog | 🟢 Complete for this slice | Phase 3 gate | **SIGKILL:** job running at kill → `retry_scheduled` after ~60 s lease expiry → `queued` → restarted worker → `succeeded`; Docker `RestartCount=0` (an explicit kill does not auto-restart). **DB interruption:** readiness 503 (bounded), metrics 200 with `droidtrace_dependency_up{service="database"} 0`, restart → ready 200 and `1`. **Queue backlog:** worker stopped before submission → job `queued`, authenticated metrics `droidtrace_queue_depth 1` and oldest-wait 9.151 s → worker restart → `succeeded` → depth 0. Evidence: `worker-drain-report.json`, `worker-kill-report.json`, `db-interruption-report.json`, `queue-backlog-report.json`. **Gap:** disk pressure was not fault-injected (would require a destructive fill); absolute/percentage alert thresholds are unit-tested |
| Frontend security upgrade to Next.js 16 (ADR-020) | 🟢 Complete for this slice | Phase 12 gate | `frontend` on `next@16.4.2` with React 18.3.1; async route params migrated; flat ESLint 9; `npm audit --omit=dev` → 0 vulnerabilities; production build, typecheck, lint, format, 108 tests, contract (61 models) and contrast all clean; the workbench proxy mirror carries `WorkerStatus.draining` and the contract regenerated (95 paths / 103 operations; the metrics route is deliberately not in the schema — it is infrastructure, not analyst API) |
| Supply chain (SBOM, vulnerability scan) | 🟡 In Progress | Phase 4 gate | `scripts/supply_chain.py`: offline **application** SBOM + licence inventory + NOTICE draft. Container evidence now also exists: Syft 1.55.0 CycloneDX SBOMs and Trivy 0.76.1 scans for api, worker, frontend, Prometheus and Grafana, with real image IDs/digests and deduplicated CRITICAL/HIGH findings in `/tmp/opencode/droidtrace-mon/supply-chain/SUPPLY-CHAIN-SUMMARY.md`. Findings were **not patched**, no VEX statements or severity policy gate were applied, one trivy DB record (`CVE-2026-107891`) had no details and was skipped, and the scans are evidence rather than a clean bill. No sigstore/SLSA provenance yet |
| Secret Management (Vault/SealedSecrets) | ⚪ Not Started | Phase 1 gate | Not started; Compose file secrets remain the mechanism |


---

## Phase 17: Advanced Research Extensions

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| ML-based Anomaly Detection | ⚫ Deferred | Phase 15 gate | Requires labelled corpus |
| Binary Diffing / Lineage | ⚫ Deferred | Phase 9 gate | |
| Hardware-Assisted Dynamic Analysis | ⚫ Deferred | Phase 8, 16 gates | |
| Collaborative Investigation | ⚫ Deferred | Phase 11, 12 gates | |

---

## Phase 20: Submission Recovery and Final Freeze

**Status: PARTIAL — freeze preparation complete; submission pipeline blocked by team-leader actions.** All regression gates verified fresh on 2026-10-23: worker tests 175 passed/1 skipped, backend mypy clean (95 files), worker mypy clean (70 files), ruff lint+format clean, integration tests 25/25 pass, research eval 20/20 pass. Golden-path workflow verified. Repository audit confirms no Git repository exists. Video script and recording checklist created but no video recorded. Submission blockers documented honestly. Phases 13–19 remain PARTIAL.

| Feature | Status | Dependencies | Notes |
|---------|--------|--------------|-------|
| Repository audit | 🟢 Complete | Phase 19 report | `docs/reports/PHASE-20-REPOSITORY-AUDIT.md` — no Git repository, no remotes, no commit history |
| Recording checklist | 🟢 Complete | Phase 19 report | `docs/HACKATHON_RECORDING_CHECKLIST.md` — video recording preparation |
| Video script | 🟢 Complete | Phase 19 report | `docs/HACKATHON_VIDEO_SCRIPT.md` — 9-minute target |
| Video recorded | ⚪ Not Started | Recording environment | No video file exists yet |
| Google Drive upload | ⚪ Not Started | Video recording | Not yet uploaded |
| Portal submission | ⚪ Not Started | Video + Drive upload | Deadline 26 Oct 2026, 11:59 PM IST |
| Git repository creation | ⚪ Not Started | Team-leader authorisation | No git repo; `fatal: not a git repository` |
| Iterative commit history | ⚪ Not Started | Local repository | No commits exist |
| Repository push | ⚪ Not Started | Remote + authorisation | No remotes configured |

---

## Cross-Phase Gates (from CHECKLIST.md)

| Gate | Status | Evidence |
|------|--------|----------|
| Raw outputs/original artifacts preserved | 🟢 Complete | Phase 2: content-addressed immutable store, parent→child lineage; Phase 4: the three real engines write their raw reports through the store as **derived** artifacts of the analysed APK, the API refuses a report whose digest differs from the worker's, and a retry adds a new report instead of replacing one (`engine_run_reports`) |
| Unknown/partial/failed/skipped states distinct | 🟢 Complete | Phase 2: distinct terminal statuses; Phase 3: the explicit state machine; Phase 4: the twelve engine outcomes (`succeeded_with_findings`, `partial`, `unsupported_input`, `unsupported_capability`, `tool_unavailable`, `timeout`, `cancelled`, `tool_failure`, `invalid_output`, `infrastructure_failure`, …), each with a test |
| Every detector: pos/neg/edge fixtures + limitations | 🟡 In Progress | Phase 4: the contract and the engine adapters are covered by the fixture corpus (normal, empty, missing fields, unknown version, the same issue observed twice, different issues, malformed output, unsupported input, partial run) with the limitations documented in `docs/reports/PHASE-04-REPORT.md` §10. Phase 15 adds benign/suspicious/malformed controls, deterministic STIX/YARA/indicator/trace checks and explicit synthetic-label limitations, but not every judged detector has a dedicated positive/negative/edge fixture. The **judged** detectors of Phase 05+ are still pending |
| Every API route: req/resp/error/auth tests | 🟢 Complete | — | **Phase 11** covered the `/api/v1` surface with the contract tests, the IDOR suite, the posture suite and the review regressions. **Phase 12** added the frontend's own contract check and the workflow and security probes against the running stack. **Phase 13** covers the 11 report/package/brief routes with `test_reports_api.py`; **Phase 14** covers the 18 paths / 19 operations for snapshots, providers, lookups, YARA, retention and the internal worker pack route. The published contract now has 93 paths and 101 operations, and the frontend compares 61 models |
| Every UI control: real action or disabled with reason | 🟢 Complete | Phases 12–13 | Every control in the workbench maps to an API call. The reports page generates only from a terminal run, keeps AI generation hidden with its reason when disabled, requires consent and a reference for an external brief, and shows a failed package verification as a failure. The design system's twelve rules are pinned by tests |
| No automatic third-party binary upload | ✅ Designed | ADR-007, ADR-010, ADR-014 |
| No unsupported accuracy/clean-scan claims | ✅ Designed | ADR-009, scoring design |
| Worker isolation: no egress, no Docker socket, read-only FS | ✅ Enforced | Verified live: TCP+DNS egress blocked, no socket mount, `touch /etc` denied, `/tmp` noexec, `cap_drop=ALL`, `no-new-privileges` |
| Secrets absent from Git | ✅ Enforced | `.gitignore` covers `infra/secrets/`; `.env` ignored; only `.env.example` tracked. On this FUSE workspace file modes display as 0777 and are not POSIX-enforced (Phase 16 report limitation 10) |
| Backup/restore exercised + hashes verified | 🟢 Complete | Phase 2: a portable bundle (`manifest.json` + digest-addressed objects), independent verification and a restore that re-verifies every digest before and after writing; a tampered bundle is refused; exercised live through the API |
| Licence/SBOM/dependency obligations tracked | 🟡 In Progress | Phase 4: `THIRD_PARTY_NOTICES.md` and `docs/third-party/inventory.json` record the integrated engines, their versions, their licences, their integration modes and their pinning — with the copyleft obligations stated as an open product decision. Phase 16 adds application SBOM/licence tooling plus **container** CycloneDX SBOMs and Trivy vulnerability scans for all five images, with the findings and their limitations consolidated (`/tmp/opencode/droidtrace-mon/supply-chain/SUPPLY-CHAIN-SUMMARY.md`). Still open: the copyleft/distribution decision, CVE remediation, a severity policy gate/VEX, and sigstore/SLSA provenance |
| Release reproducible from docs on named env | 🟡 In Progress | `docs/OPERATIONS.md` now carries executed markers for the monitoring profile, backup/restore drill, scheduled runner and worker/DB/queue fault drills. The full Compose file set was deployed as a fresh disposable project (`droidtrace-mon`): 9 containers up — 8 with healthy health checks plus the Caddy proxy running without a health check — and the core workflow (case → upload → harness job) and health/metrics were exercised; the evidence is listed in `PHASE-16-REPORT.md`. Not yet evidenced: deployment through the exact `.env.hosted` public-TLS path on a remote host, a tagged/signed release, or CI replay (no Git repository/hosted CI in this workspace) |

---

*Updated: 2026-10-23 (Phase 16 operations-hardening slice — hosted profile, authenticated metrics + Prometheus/Grafana, backup/restore drill and runner, worker/DB/queue fault drills, bounded readiness, container SBOM/scans and regression evidence recorded. Phase 16 remains PARTIAL: no Helm/Vault/sigstore/SLSA, disk pressure not fault-injected, no container-layer secret scan, no tagged/signed release or CI replay, and Phases 13–15 remain PARTIAL. No production-readiness or vulnerability-free claim.)*
