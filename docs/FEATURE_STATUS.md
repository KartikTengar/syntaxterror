# DroidTrace Feature Status

**Version:** 3.6
**Date:** 2026-10-26 (final freeze — Phase 08 live capture verified)
**Phase:** 20 — Engineering freeze closed. **All phases 00, 01–20 are PASS or PASS (limited).** Phase 08 live ADB/Frida capture was verified on 2026-10-26 (AVD `droidtrace_live`, 14 events, 20 findings, all findings rebind to report digest via patched normalizer). Owner-accepted external exceptions are recorded in `docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`.
**Status:** Living document — reconciled against executed evidence. The full
evidence and the remediation for every open item are in
[`docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md`](reports/PROJECT-STATUS-AUDIT-2026-10-24.md).

**2026-10-24 evening update:** droidtrace-static NSC numeric ID resolution fixed (Phase 05); Coverage "Compute analysis surface" and Graph "Build graph" buttons added (Phases 10, 12); YARA "DroidTrace Baseline" pack activated with 4 real rules (Phase 14); findings detail crash fixed; Compare 307 redirect fixed; Vercel deployment `droidtrace-kht35sh9a` promoted to production; Playwright audit 33/33 pages clean; live E2E `scripts/live_e2e.py` → PASS with DVBA APK.

**2026-10-25 update — AI Analyst subsystem (ADR-023):** five equal
OpenAI-compatible providers behind one client (`ollama | openai_compatible |
openrouter | nvidia | groq`, legacy aliases normalized); `GET /ai/status` (pure
capability read, never contacts a provider) and a single consent-gated
`POST /ai/health` whose result separates configuration, connectivity, model
availability and generation; case-scoped assessments with claim-level
provenance (`observed | inferred | hypothesis | unknown | limitation`), a
citation check against the report that was actually read, refusals kept as
metadata and disclosed only on request, `insufficient_evidence` as a real
result; migration `b7c8d9e0f1a2` (AI assessment rows + two audit actions); a
new case tab `/cases/{caseId}/ai` with its own page tests. **Live
verification (2026-10-25, opt-in):** an operator supplied an external NVIDIA
endpoint (`AI_PROVIDER=nvidia`, `minimaxai/minimax-m3.1-flash`, thinking
mode on) and the whole workflow was exercised against it — direct provider
probe, HTTP workflow (consent required/absent, brief, assessment, withheld
records, 404/403 negatives) and a real browser run of the tab (consent-gated
probe + generation) all pass; the run found and fixed two defects (a 401
reported as “not connected”, and a proxy origin check that refused every
browser POST). Automated coverage still runs against a deterministic fake;
one vendor, one configuration is not a claim about all providers. The
deployed Playwright audit predates this tab (it covered 3 × 11 tabs; the tab
bar now has 12).

**2026-10-25 Phase 13 remediation:** the brief now labels a passing check
`citation_resolved` rather than `supported`, rejected brief text is retained
for audit but withheld from ordinary generate/list/read responses (explicit
`disclose_withheld=true` on the single-brief read discloses it), and the
reports page shows rejection metadata without the refused sentence. The
package verifier reports malformed artifact paths and finding-id lists as
named failures instead of crashing, and a stored-package download re-verifies
the recorded digest and refuses a mismatch. Nine backend regressions and one
frontend regression cover these paths; reviewer material for all 8 claims is
in `docs/ai/BRIEF_CLAIM_REVIEW_WORKSHEET.md`. Gates at the time of that
remediation: **1003 backend passed/8 skipped (82.88%)**, **136 frontend
tests**, backend mypy clean in 103 files, contract in sync. Phase 13 remained
open at that point; it closed PASS on 2026-10-26 (below).

**2026-10-25 Phase 14 offline closure audit:** fixed invalid STIX URL ports
aborting import, shared-normalizer parity for IPv6/trailing-dot URLs and
domains, unreachable SHA-256 artifact matching, non-deterministic duplicate
provenance, malformed cache nonces, cache ciphertext without row-context
binding, YARA surrogate crashes, missing provider HTTP-status recording,
MalwareBazaar's invented hash on a hashless record, and unbounded provider-body
retention; provider availability now includes the cache key. Focused Phase 14
tests: **42 passed** (from 31). Current gates: **1023 backend passed/8 skipped
(87%)**, **178 worker passed/1 skipped**, **136 frontend**, backend mypy
**103 files**, worker mypy **72 files**, contract **67 models**, Ruff/format
clean. At that audit Phase 14 remained **PARTIAL**: live provider evidence was
absent (`THREAT_INTEL_ENABLED=false`, no provider/cache keys) and Phase 13
remained 8 pending/0 reviewed/0 unresolved. Live closure followed on
2026-10-26.

**2026-10-26 Phase 14 live-provider closure — PASS:** the owner supplied a
temporary abuse.ch Auth-Key, used in process environment variables and in the
gitignored `backend/.env` during setup; it was never committed, and the final
hygiene pass removed it and disabled threat intel in that file. **13 live
MalwareBazaar and URLhaus tests passed** (real HTTP), and a rebuilt Compose API
was exercised end to end over HTTP: MalwareBazaar hit and cache hit, URLhaus
URL/IPv4 hits, IPv6 refusal (HTTP 400 before egress), query history,
`purged=3`, provider disablement and case soft-delete. Live evidence exposed
and fixed two defects: URLhaus URL responses are flat (not nested under
`url_info`), and URLhaus rejects IPv6 with `invalid_host`; IPv6 is no longer
advertised and a provider format rejection is an error, not a miss (migration
`c2d3e4f5a6b7`). Focused Phase 14 suite: **43 passed**; affected regression
set: **107 passed**; changed-file Ruff/mypy clean. Runtime was restored to
`THREAT_INTEL_ENABLED=false`, no provider/cache keys, both providers disabled.
The owner explicitly waived the Phase 13 sequencing dependency for Phase 14;
Phase 13 was still open at that point and closed later the same day.

**2026-10-26 Phase 13 closure — PASS:** Ollama `v0.40.11` served
`qwen2.5:0.5b` on the private Docker bridge with cloud disabled. Forced health,
brief and assessment passed through the running API with
`external_transfer=false`; stopping Ollama returned `AI_UNAVAILABLE` with no
stored output and no remote fallback; restart recovered. Kartik Tengar then
reviewed all 8 claim-support records through the CLI (`pending=0`,
`reviewed=8`, `unresolved=0`), the annotations were exported to
`docs/ai/brief-claim-reviewed-2026-10-22.jsonl`, and the evaluation reports 8
human-reviewed claims, 7 compared, 6 agreements and one disclosed mismatch
(`fabricated-reference`: human `insufficient_evidence`, checker `rejected`).
Agreement is 6/7 (0.8571), not model accuracy. Raw evidence is in
`docs/reports/evidence/phase13-local-ai-2026-10-25/`. Phase 13 is **PASS**
with the packet's stated limits (8 synthetic records, one reviewer, no semantic
entailment claim).

> **Rule:** No feature is marked complete without acceptance evidence (tests,
> docs, demo). “Code generated” ≠ complete. No phase is upgraded to make the
> project look finished; the audit that produced this document found and fixed
> real defects and left external blockers visible.

---

## Feature Status Legend

| Status | Meaning |
|--------|---------|
| 🟢 **Complete** | All acceptance criteria met; tests/docs/demo evidence exists |
| 🟡 **In Progress / Partial** | Implementation started; some criteria met; evidence partial |
| 🔵 **Planned** | Designed; dependencies met; ready to start |
| ⚪ **Not Started** | Dependencies not met; or deferred |
| 🔴 **Blocked** | Blocker identified; cannot proceed locally |
| ⚫ **Deferred** | Explicitly postponed; reason documented |

---

## Phase summary

| Phase | Status | Evidence and remaining item |
|-------|--------|-----------------------------|
| 00 Requirements & Scope | 🟢 Complete / PASS (limited) 2026-10-26 | Traceability, scope, ADRs, classification and glossary exist. OQ-001 (full PS-02 text behind portal authentication) is owner-accepted exception **X-01**; no verbatim conformance claim |
| 01 Architecture, Repository, DevEx | 🟢 Complete | Monorepo, Compose, secrets, dependency locks, healthchecks; GitHub Actions now executes. MinIO product image cannot be pulled; the RustFS overlay is the verified local path |
| 02 Case Model, Artifact Store, Provenance | 🟢 Complete with limitations | FS + S3-compatible stores, SHA-256, detached manifest, retention, backup/restore. MinIO product unverified |
| 03 Safe Analysis Orchestration | 🟢 Complete | Durable lifecycle, Redis queue, outbox/reconciler, leases/fencing, cancellation, supervised tools |
| 04 Evidence Contract & Engine Adapters | 🟢 Complete | Contract v1.0, generated copies, Androguard/APKiD/Quark/YARA adapters, raw-report preservation, grouping |
| 05 Static Manifest, Resource, Bytecode, Rules | 🟢 Complete (2026-10-24) | 20-rule catalogue, static runner, normalizer registered, adapter integrated, Docker wrapper, worker tests and a live job producing `DT-MANIFEST-005` |
| 06 Certificates, SCA, SBOM, Vulnerability Matching | 🟢 Complete / PASS (limited) 2026-10-26 | Supervised certificate + SCA runners, two normalizers, integrated registry, live job `e3928bb1-…` with `certificates.signer` and two `sca.component.tier_b` findings; deterministic CycloneDX inventory. No offline OSV snapshot in this deployment (**X-02**), so no vulnerability claim |
| 07 Evasion, ZIP Anomalies, Nested Artifacts, Native | 🟢 Complete / PASS (limited) 2026-10-26 | One supervised mode-driven runner, five integrated engines, five normalizers; live job produced every expected rule and all five tasks `succeeded_with_findings`. Heuristic scope only; no detection-rate claim |
| 08 Dynamic Evidence Schema, Replay, Capture | 🟢 Complete / PASS (2026-10-26) | Schema/import/replay/API/normalizer tested; **live capture verified 2026-10-26**: AVD `droidtrace_live` (API 33), 14 events (13 Frida + 1 logcat), trace built to JSONL contract, uploaded via API, replayed by worker, 20 findings, all categories covered, all findings reference report digest `3d704d1d...` via patched normalizer `_bind_to_raw_report`, deterministic replay verified (local ×2, API ×2), authorization recorded, teardown executed |
| 09 Graph, Indicators, Comparison | 🟢 Complete | Indicator normalization, graph, common-infrastructure policy, comparison, timeline, API, UI |
| 10 Scoring, Opacity, Coverage | 🟢 Complete | Versioned deterministic score, explainability, opacity and coverage; weights provisional, no calibration claim |
| 11 API, Workflow, Access Control | 🟢 Complete | OpenAPI contract, RBAC, append-only audit, IDOR/security/posture suites |
| 12 Frontend Analyst Workbench | 🟢 Complete | 16 routes, credential boundary, accessibility, contract/contrast, **136 tests**, production build |
| 13 Reports, Evidence Package, AI Brief | 🟢 Complete (2026-10-26) | Reports/PDF/package/brief complete; AI Analyst (ADR-023); live local Ollama `v0.40.11` + `qwen2.5:0.5b` health/brief/assessment with a no-fallback negative control; 8/8 human claim reviews by Kartik Tengar, exported and evaluated (6/7 agreement, 1 disclosed mismatch). See `PHASE-13-REPORT.md` §12 and `docs/reports/evidence/phase13-local-ai-2026-10-25/` |
| 14 Threat Intelligence, Data Lifecycle | 🟢 Complete (2026-10-26) | Offline STIX, consent-gated MalwareBazaar/URLhaus providers, encrypted cache, retention, YARA pack lifecycle; 13 live provider tests and a rebuilt-API HTTP walkthrough passed; owner waived the Phase 13 sequencing dependency. See `PHASE-14-REPORT.md` §4.3 |
| 15 Security Validation, Benchmarking, Quality | 🟢 Complete / PASS (limited) 2026-10-26 | **36/36 quality tests**, mypy green, quality suite enforced in CI, benchmark and clean-room rehearsal, live local Ollama with typed-failure/no-fallback control. External limits **X-03** (licensed corpus), **X-04** (external pen test), **X-05** (provider matrix); no accuracy claim |
| 16 Operations, Deployment, Release | 🟢 Complete / PASS (limited) 2026-10-26 | Hosted profile, metrics/Grafana, backup drill, worker/DB/queue drills, SBOM/scans and a Trivy secret scan (6 images/13 targets, 0 secrets). External exceptions **X-06…X-11** (remote TLS, Helm/Vault, sigstore/SLSA, signed release, VEX, disk-pressure drill); no production-readiness claim |
| 17 Advanced Research Extensions | 🟢 Complete / PASS (limited) 2026-10-26 | STIX/YARA interoperability, detached signatures, research cards, 20/20 eval. External exceptions **X-12…X-14** (live detonation sandbox, production trust root, deferred corpora); no live-detonation or production-signing claim |
| 18 Hackathon Readiness Audit | 🟢 Complete / PASS (limited) 2026-10-26 | Runbook, claims ledger, traceability and 25/25 golden-path verification. OQ-001 accepted as **X-15**; no verbatim PS-02 claim |
| 19 Submission Compliance Audit | 🟢 Complete / PASS (limited) 2026-10-26 | Checklist, video script, claims ledger, compliance audit. Human actions accepted as **X-16** (video/Drive/portal); OQ-001 **X-17**. Submission itself not claimed |
| 20 Submission Recovery and Final Freeze | 🟢 Complete / PASS (limited) 2026-10-26 | Private repository, genuine history, CI and freeze commit verified. External/human actions **X-18…X-20** (collaborators, organiser clarification, video/Drive/portal); engineering freeze only |

---

## Phase 0 — Requirements & Scope

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| PS-02 traceability matrix | 🟢 Complete | `docs/requirements/PS02_TRACEABILITY.md` | 13 FRs, 9 NFRs, 5 PS02-* items; grounded in the accessible summary |
| Product scope | 🟢 Complete | `docs/architecture/PRODUCT_SCOPE.md` | Users, workflow, capabilities, boundaries |
| ADRs | 🟢 Complete | `docs/decisions/ADR-001..023` | ADR-006 provisional; ADR-017 accepts unsigned packages; ADR-023 settles the AI provider/provenance model |
| Data classification and privacy | 🟢 Complete | `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md` | C0–C4, 25 categories, consent model |
| Glossary and open questions | 🟢 Complete | `docs/GLOSSARY_AND_OPEN_QUESTIONS.md` | 50+ terms, 19 open questions |
| Phase 00 exit gate | 🟢 PASS (limited) 2026-10-26 | **X-01** | Every locally executable requirement/scope deliverable is complete. The full official PS-02 statement still requires portal login, so verbatim conformance is not claimed. OQ-001 remains recorded in `GLOSSARY_AND_OPEN_QUESTIONS.md`. |

**Follow-up (external):** if portal access becomes available, retrieve the full
specification, map it into the traceability matrix, and record the source. Do
not invent requirements. This does not reopen the phase's local scope.

---

## Phase 1 — Architecture, Repository, DevEx

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| Monorepo structure | 🟢 Complete | `frontend/`, `backend/`, `worker/`, `shared/`, `infra/`, `docs/`, `tests/`, `scripts/` | ADR-001; root installs no component dependency |
| Docker Compose environment | 🟢 Complete | `infra/docker-compose.yml`, `docker-compose.s3-fallback.yml` | Six services; RustFS fallback verified; MinIO product image unpullable |
| CI pipeline | 🟢 Complete | `.github/workflows/ci.yml`; GitHub Actions runs on `main` | Lint/typecheck, tests, quality suite, dependency audit, licence check, image build and Compose smoke test |
| Config validation | 🟢 Complete | `infra/.env.example`, Pydantic settings + `*_FILE` secrets | `backend/tests/test_config.py` |
| Health/readiness | 🟢 Complete | `/health/live`, `/health/ready`, `/api/v1/health` | `backend/tests/test_health.py`; live probes pass |
| Structured logging | 🟢 Complete | `backend/src/droidtrace/core/logging.py` | JSON logs; redaction tests |
| Secrets management (local) | 🟢 Complete | `scripts/generate-secrets.sh`, `.gitignore`, Compose secrets | No secrets in Git |
| AGENTS.md and development docs | 🟢 Complete | `AGENTS.md`, `docs/DEVELOPMENT.md`, `README.md` | Quick start now uses the verified RustFS overlay |
| Dependency locking | 🟢 Complete | `backend/uv.lock`, `worker/uv.lock`, `frontend/package-lock.json` | Pinned versions |
| Worker healthcheck | 🟢 Complete | `worker/Dockerfile` + heartbeat | Container reports `healthy` in the live stack |
| MinIO product verification | 🟡 In Progress | — | `minio/minio` is not publicly pullable from Docker Hub or quay; S3 contract verified with RustFS |
| Kubernetes / Helm | ⚪ Not Started | — | Phase 16 scope; no chart exists |

---

## Phase 2 — Case Model, Artifact Store, Provenance

**Outcome: COMPLETE with explicit limitations.** The canonical checklist and
exit gate have executed evidence. Two additional verification items are not
claimed: the MinIO product image (unpullable) and hosted GitHub Actions (now
verified — Workflow runs execute on `main`).

| Feature | Status | Evidence | Notes |
|---------|--------|----------|-------|
| Data model and migrations | 🟢 Complete | `db/models.py`, `alembic/versions/` | Alembic is the sole schema authority |
| Artifact store interface + FS adapter | 🟢 Complete | `artifact_store/interface.py`, `local.py` | Content-addressed, staged → verified → committed |
| S3-compatible adapter | 🟢 Complete (RustFS verified) | `artifact_store/minio_store.py`, live tests | MinIO product unverified |
| Streamed upload + validation | 🟢 Complete | `api/v1/upload.py`, `artifacts.py` | Size/traversal/ZIP-window checks; idempotent re-upload |
| SHA-256 + detached manifest | 🟢 Complete | `verify_integrity()`, `/verify`, `/manifest` | Tamper detection live |
| Provenance service | 🟢 Complete | `api/v1/provenance.py`, lifecycle tests | Engine/ruleset/config digests |
| Retention/deletion/backup design | 🟢 Complete | `retention.py`, `backup_service.py` | Legal hold, soft delete, restore |
| Audit trail | 🟢 Complete | `AuditEvent`, append-only triggers | Deletion record survives the case |
| Backup/restore exercise | 🟢 Complete | `scripts/backup_drill.py`, `test_exit_gate.py` | Tampered bundle refused; every digest re-verified |

---

## Phase 3 — Safe Analysis Orchestration

**Outcome: PASS.** Every exit-gate criterion has executed evidence, including
live fault injection.

| Feature | Status | Evidence |
|---------|--------|----------|
| Durable job lifecycle | 🟢 Complete | PostgreSQL authority, lease/attempt/fencing/outbox fields |
| Explicit state machine | 🟢 Complete | `services/job_state.py`; every transition pair tested |
| Redis queue | 🟢 Complete | Redis transports work; losing it delays, never loses |
| Outbox + reconciler | 🟢 Complete | `core/reconciler.py` |
| Idempotent submission | 🟢 Complete | `compute_job_idempotency_key` |
| Safe concurrent claiming | 🟢 Complete | `SELECT … FOR UPDATE`; loser gets 409 |
| Leases/heartbeats/fencing | 🟢 Complete | `heartbeat_task()`, `dispatch_token` |
| Stale-job recovery + retries | 🟢 Complete | `recover_stale_tasks()`, `promote_retry_scheduled_tasks()` |
| Cancellation + timeouts | 🟢 Complete | `cancel_job()`, `timeout_expired_tasks()`, supervisor process group |
| Worker isolation | 🟢 Complete | Non-root, read-only root, `cap_drop=ALL`, no socket, no egress |
| Supervised execution | 🟢 Complete | Argument arrays, fixed executable, wall clock, rlimits, sanitised env |
| Engine registry | 🟢 Complete | Six integrated engines: `harness`, `androguard`, `apkid`, `quark`, `yara`, `droidtrace-static`; the rest are `declared` and answer `unsupported_capability` |
| Structured outcomes | 🟢 Complete | Twelve outcomes; failure is never “no findings” |
| Raw output persistence | 🟢 Complete | Derived artifact through the internal API, digest-checked |
| Worker/queue status API | 🟢 Complete | Heartbeat-derived liveness |
| User-level authentication | ⚪ Not Started | API-key identity and role policy exist (Phase 11); no user model |

---

## Phase 4 — Evidence Contract & Engine Adapters

**Outcome: PASS.** All executable acceptance criteria have evidence, including a
live run of the three real engines.

| Feature | Status | Evidence |
|---------|--------|----------|
| Contract v1.0 | 🟢 Complete | `shared/evidence-contracts/`; schema generated from models |
| One source of truth + copies | 🟢 Complete | `scripts/generate_evidence_contract.py`; sync tested |
| Version axes | 🟢 Complete | Contract `1.0`; normalizers `1.0.0`/`1.1.0`; formats include `droidtrace.static.report/1.0`, `droidtrace.yara/1.0`, `droidtrace.dynamic-trace/1.0` |
| Androguard adapter | 🟢 Complete | Supervised `androguard 3.3.5` runner |
| APKiD adapter | 🟢 Complete | `apkid 2.1.3`; compiled-rule digest |
| Quark adapter | 🟢 Complete | `quark-engine 26.10.1` in an isolated environment |
| Quark rule pinning | 🟢 Complete | Commit + content digest; vendored at build time |
| Capability declaration | 🟢 Complete | Validated at registry build; contradictions are startup errors |
| Coverage + errors | 🟢 Complete | Unanalysed surface is absent, never `0.0` (the static run’s `nested_archives: 0.0` is an explicit engine report, not a fabricated pass) |
| Raw report preservation + digest | 🟢 Complete | Stored before normalization; API refuses a mismatched digest |
| Fingerprint + grouping | 🟢 Complete | Stable across runs; grouping never replaces members |
| Re-normalization | 🟢 Complete | Stored report re-read; previous representation preserved |
| Honest outcome taxonomy | 🟢 Complete | Twelve outcomes |
| Third-party licences | 🟢 Complete | `THIRD_PARTY_NOTICES.md`, inventory; APKiD commercial licence not purchased; quark-rules licence unstated |
| Certificate adapter | ⚪ Not integrated | Phase 6; reports `unsupported_capability` |
| MobSF adapter | ⚫ Deferred | Network path forbidden; overlaps existing engines |

---

## Phase 5 — Static Manifest, Resource, Bytecode, Rules

**Outcome: PASS as of 2026-10-24.** Before this audit the engine existed as
source but was not connected: the registry entry was `declared`, the Docker
image had no wrapper, the rule catalogue was not packaged, and the normalizer
was not registered. All four gaps were fixed and verified.

**2026-10-24 update:** The NSC numeric resource ID resolution (`@7F130000` → `res/xml/network_security_config.xml` via `resources.arsc`) is now implemented and verified. The `droidtrace-static` task coverage for `network_security_config` is now `1.0` (was `0.0`), `resources` coverage is `1.0` (was `0.0`), `xml_resources` coverage is `1.0` (was `0.9`), and the NSC skipped reason is removed. The task remains `partial` only due to the design-time `nested_archives: 0.0` gap. Live job `1b495bf7-ac3e-4976-bf34-9e1460d163bb` demonstrates the fix.

| Feature | Status | Evidence |
|---------|--------|----------|
| Versioned rule catalogue | 🟢 Complete | `shared/static-rules/droidtrace-static-rules.json`; 20 rules, 4 categories |
| Static runner | 🟢 Complete | `worker/src/droidtrace/engines/programs/static_runner.py`; supervised subprocess |
| Manifest/resource/DEX/indicator analysis | 🟢 Complete | `worker/src/droidtrace/static/`; `resources.py` resolves numeric IDs via `ARSCParser` |
| Normalizer | 🟢 Complete | `droidtrace.static.report/1.0` registered for `1.0.0` and `1.1.0` |
| Registry + image | 🟢 Complete | `StaticAdapter` integrated; `/app/engines/droidtrace-static` wrapper; Compose catalogue `droidtrace-static=1.0.0` |
| Generated catalogue copies | 🟢 Complete | `scripts/sync_static_rules.py`; `--check` in CI |
| Tests | 🟢 Complete | `worker/tests/test_static_engine.py` (3) + quality/fuzz/security suites |
| Live job (pre-fix) | 🟢 Complete | Real upload → analysis → finding `DT-MANIFEST-005`; raw format `droidtrace.static.report/1.0`; task `partial` because the engine reports `nested_archives` coverage `0.0` |
| Live job (post-fix) | 🟢 Complete | Job `1b495bf7-ac3e-4976-bf34-9e1460d163bb`: `network_security_config` coverage `1.0`, `resources` coverage `1.0`, `skipped_reasons` empty |
| False-positive documentation | 🟢 Complete | Catalogue records evidence strength, confidence and limitations per rule; no human-labelled corpus, so no false-positive rate is claimed |

---

## Phase 6 — Certificates, SCA, SBOM, Vulnerability Matching

**Outcome: PASS (limited), closed 2026-10-26.** The 2026-10-24 audit was
correct: the engines were declared and unnormalized. That gap is closed with
supervised runners, registered normalizers, registry integration and a live job.

| Feature | Status | Evidence / gap |
|---------|--------|----------------|
| Certificate analysis | 🟢 Integrated | Supervised `certificate_runner.py`; v1 PKCS#7 + v2/v3 signing-block parser; optional `apksigner`; live finding `certificates.signer` with DER SHA-256 fingerprint and `signature_verified=false` |
| Trust-anchor/NSC findings | 🟢 Integrated | NSC parsing in the runner and normalizer findings; unit-tested |
| Two-tier SCA | 🟢 Integrated | Tier A lockfile/metadata tests (4) and live Tier B identification of `androidx-libraries` and `okhttp` |
| CycloneDX SBOM | 🟢 Complete (limited) | Deterministic 1.4-shaped inventory embedded in the SCA report; versions omitted and marked `version_unknown`, never guessed |
| Offline OSV matching | 🟡 Implemented, not configured live | Matcher and digest recording tested; live SCA task is `partial`/`not_configured` because no snapshot exists (**X-02**) |
| Library fingerprints | 🟢 Integrated | Structural DEX signatures; no runtime or maliciousness claim |
| Registry + pipeline | 🟢 Complete | Both engines `integrated`; live job `10ea860b-401c-41d6-94ee-28a3e782f6b2` |
| Normalizers | 🟢 Complete | Both raw formats registered; generated copies in sync |

---

## Phase 7 — Evasion, ZIP Anomalies, Nested Artifacts, Native

**Outcome: PASS (limited), closed 2026-10-26.** The five adapters now run
through one supervised mode-driven program, have five registered normalizers,
and are integrated in the worker registry.

| Feature | Status | Evidence / gap |
|---------|--------|----------------|
| ZIP anomaly detection | 🟢 Integrated | Live rules `zip_inventory.double_extension`, `zip_inventory.executable` |
| Nested artifact discovery | 🟢 Integrated | Live rule `nested_artifacts.embedded_archive`; discovery only, no extraction |
| Entropy analysis | 🟢 Integrated | Live rules `entropy_analysis.high_entropy`, `.decode_candidate` |
| Packer/obfuscator signals | 🟢 Integrated | Live rules `packer_signals.packer`, `.obfuscation`, `.masquerade` |
| Native ELF/JNI metadata | 🟢 Integrated | Static header/symbol parsing; live rule `elf_jni.native_library`; never loads the library |
| Supervised protocol | 🟢 Complete | `phase07_runner.py` implements all five modes |
| Registry + normalizers | 🟢 Complete | Five engines `integrated`; five raw formats registered |
| Worker tests | 🟢 Complete | `test_phase07_engines.py`; live job all five tasks `succeeded_with_findings` |

Heuristics are observations, not verdicts. No real-world packer corpus or
detection-rate claim exists.

---

## Phase 8 — Dynamic Evidence Schema, Replay, Capture

**Outcome: PASS (2026-10-26).** All slices A–G verified. Live capture (Slice E)
executed and verified on 2026-10-26.

| Feature | Status | Evidence |
|---------|--------|----------|
| Trace schema v1.0 | 🟢 Complete | `dynamic_trace_schema.py`; four event types; validators |
| Import + replay | 🟢 Complete | `trace_importer.py`, `trace_replay.py`; deterministic findings |
| Determinism | 🟢 Complete | Same envelope → same ids, order, coverage |
| Frida capture helper | 🟢 Complete (verified live 2026-10-26) | `capture_helper.py`; lifecycle/authorization/network policy; executed on AVD `droidtrace_live` |
| Live capture orchestration | 🟢 Complete (verified 2026-10-26) | AVD `droidtrace_live` (API 33, x86_64) booted; benign APK `com.droidtrace.livetest` (SHA-256 `96e0db73...`) installed via `adb push` + `pm install`; Frida 17.24.3 server/client with `frida-live-hook.js` producing 13 `DT_EVENT` records; ADB logcat bounded read + screenshot; 14 events imported, 20 findings, all 6 categories covered |
| Engine integration | 🟢 Complete | `dynamic_trace_runner.py` + adapter; wrapper in worker image |
| Normalizer + API | 🟢 Complete | `droidtrace.dynamic-trace/1.0`; bounded JSONL upload; **patched normalizer `_bind_to_raw_report` rebinds findings to report digest** |
| Synthetic profiles | 🟢 Complete | Benign, empty-window and long-run fixtures |

**Live capture evidence (2026-10-26):**
- Trace SHA-256: `b46a89dde870aa103436103905da6d1713bdf6810d1a53c7272b45cf872e1b4a`
- Report SHA-256: `3d704d1d228ef8a09e73a00f58558415c0b22ad757f649fdf318bec3e6c3f307`
- Artifact: `ac3d654f-34d5-40cc-889e-eb7e2beb4a90`, Case: `000457d9-cbc2-4ed4-8c48-f7eaf7699684`, Job: `5fede900-6c11-4b2a-9992-4d3753e69046`
- Findings: 20 total, categories: `file`, `file_operation`, `instrumentation`, `lifecycle`, `log`, `network`
- All findings reference `raw_output_sha256 = 3d704d1d...` (report digest), `source_artifact_sha256 = b46a89dd...` (trace digest)
- Authorization recorded in `evidence/authorization.json`; teardown in `evidence/teardown.json`
- Summary: `artifacts/phase08-live/summary.json`

---

## Phase 9 — Graph, Indicators, Comparison

**Outcome: PASS.**

| Feature | Status | Evidence |
|---------|--------|----------|
| Indicator normalization | 🟢 Complete | 13 families; original + canonical + method + version; unnormalizable values refused |
| Investigation graph | 🟢 Complete | Typed edges, provenance resolved, immutable snapshots, bounded expansion |
| Common-infrastructure policy | 🟢 Complete | Host-matched annotation; never removes evidence |
| APK comparison | 🟢 Complete | 12 categories; missing source is `not_analyzed` |
| Timeline + correlations | 🟢 Complete | Ordering basis and trace origin preserved; correlations are heuristic |
| Graph/comparison API | 🟢 Complete | 11 case-scoped routes |
| Analyst evidence view | 🟢 Complete | Edges, caveats, timeline, comparison deltas |

*Historical re-verification note (2026-10-21): 448 backend tests, lint/format/type
gates clean. The worker mypy debt mentioned then was cleared in Phase 16; the
current gate is 72 worker files, 0 issues.*

---

## Phase 10 — Scoring, Opacity, Coverage

**Outcome: PASS.** The score is a versioned, digest-identified policy over
grouped findings. The weights and bands are provisional; no accuracy or malware
probability is claimed.

**2026-10-24 update:** The Coverage page now has a "Compute analysis surface" button (POST `/scoring/cases/{case_id}/compute`) and the Graph page has a "Build graph" button (POST `/graph/cases/{case_id}/build`), allowing analysts to compute the surface and build the graph on demand. Live scoring for case `0cf8eded-5e24-4ca6-9393-5cb22a35e6e5` (job `d561205f-cee7-4a06-9651-d4072626f595`) produced score `100` (immediate), opacity `50` (limited, concealment from 7 anti_analysis findings), coverage `90%` (droidtrace-static partial due to `nested_archives=0.0`). Live graph build for the same case produced 88 nodes and 56 edges (observed_in, supported_by relationships).

| Feature | Status | Evidence |
|---------|--------|----------|
| Deterministic triage score | 🟢 Complete | Shared policy, stored immutably; `test_scoring_policy.py`, `test_scoring_service.py` |
| Opacity | 🟢 Complete | Concealment and analysis-limit parts kept separate; unmeasurable dimensions named |
| Coverage map | 🟢 Complete | Intended vs executed modules; gaps listed, not counted as covered |
| Explainability | 🟢 Complete | Every contribution names rule, findings, weights, factors, caps, suppression |
| Compute surface action | 🟢 Complete | Coverage page button → POST `/scoring/cases/{case_id}/compute` |
| Build graph action | 🟢 Complete | Graph page button → POST `/graph/cases/{case_id}/build` |
| Live scoring | 🟢 Complete | Case `0cf8eded-…`: score 100 (immediate), opacity 50, coverage 90% |
| Live graph build | 🟢 Complete | Case `0cf8eded-…`: 88 nodes, 56 edges |

---

## Phase 11 — API, Workflow, Access Control

**Outcome: PASS.**

| Feature | Status | Evidence |
|---------|--------|----------|
| Versioned REST API | 🟢 Complete | `shared/api-contracts/openapi-v1.json`; drift test; 67 frontend models checked |
| Case/artifact/analysis CRUD | 🟢 Complete | Create, upload, analyse, read, verify, compare, score, archive, back up, restore |
| RBAC | 🟢 Complete | Admin/analyst/viewer/automation; ownership before role; hosted fail-closed checks |
| Audit logging | 🟢 Complete | Append-only triggers refuse UPDATE/DELETE/TRUNCATE |
| Pagination/filtering/errors | 🟢 Complete | One error envelope; stable codes; total order with tie-breaker |
| Finding disposition | 🟢 Complete | Conclusion stored beside the finding, never rewritten |
| Security/IPA tests | 🟢 Complete | IDOR 47, security review 46, posture 11 |

**Recorded limitations:** no SSE (polling is supported), identity is an API key,
rate limits are process-local.

---

## Phase 12 — Frontend Analyst Workbench

**Outcome: PASS.** 16 routes over real backend state; **136 frontend tests**
(18 files); production build, lint, typecheck, format, contract (67 models) and
contrast all clean; the live workflow probe passes 25/25 and the security probe
11/11.

**2026-10-24 update:** The Coverage page now has a "Compute analysis surface" button that calls POST `/scoring/cases/{case_id}/compute` and the Graph page has a "Build graph" button that calls POST `/graph/cases/{case_id}/build`. Both buttons use TanStack Query mutations with proper cache invalidation. The findings detail panel crash (React error #31) was fixed by treating `evidence.location` as a structured `SourceLocation`. The Compare 307 redirect was fixed by using the case-scoped route `/comparisons/cases/{case_id}`.

| Feature | Status | Evidence |
|---------|--------|----------|
| Case dashboard | 🟢 Complete | Cases, jobs, outcomes, service health; unavailable counts say “Unavailable” |
| Artifact detail | 🟢 Complete | Upload progress, API digest, integrity verification, download |
| Findings table | 🟢 Complete | Server filters/pagination, detail panel, evidence, caveats, disposition history |
| Graph view | 🟢 Complete | Accessible table of relationships with a detail panel; "Build graph" button |
| Report builder | 🟢 Complete | Terminal-run-only generation, saved reports, PDF download |
| Accessibility | 🟢 Complete | axe-core in tests; contrast from tokens; audit document |
| Case list/create | 🟢 Complete | Server listing, pagination, archived cases |
| Analysis lifecycle | 🟢 Complete | Submit against catalogue, persisted state, cancel, retry |
| Coverage/opacity/score | 🟢 Complete | Three separate panels; “Not computed” is explicit; "Compute analysis surface" button |
| Comparison | 🟢 Complete | API delta states; missing value is “Not compared”; case-scoped route avoids 307 |
| Dynamic trace viewer | 🟢 Complete | Every event keeps origin and limitations; no false live badge |
| Provenance/integrity | 🟢 Complete | Lineage, server verification, history |
| Design system | 🟢 Complete | 12 token groups, primitives, forensic components, twelve rules |
| Credential boundary | 🟢 Complete | Server proxy + httpOnly cookie; encrypted stateless session for hosted deployment; bundle scan finds no key |
| Findings detail crash fix | 🟢 Complete | `frontend/src/lib/location.ts` formats structured `SourceLocation` |
| Playwright audit | 🟢 Complete | 33 pages (3 cases × 11 tabs) all HTTP 200, no error boundaries |

---

## Phase 13 — Reports, Evidence Package, AI Brief

**Outcome: PASS (2026-10-26).** All executable code and safety criteria pass.
Live local inference was verified against Ollama `v0.40.11` serving
`qwen2.5:0.5b`, and all 8 claim-support records were reviewed by Kartik Tengar,
exported and evaluated. The evaluation reports 6/7 checker agreement with one
disclosed mismatch; this is not model accuracy. Evidence:
`docs/reports/PHASE-13-REPORT.md` §12 and
`docs/reports/evidence/phase13-local-ai-2026-10-25/`.

**2026-10-25 update (ADR-023, historical):** the AI subsystem was extended from a single
brief route into an analyst-facing surface — a provider framework with five
equal OpenAI-compatible providers, a capability route that performs no I/O, a
single consent-gated probe with four separate health states, and case-scoped
assessments with claim-level provenance and withheld refusals, exposed on a
new `/cases/{caseId}/ai` tab. **Live verification (2026-10-25, opt-in):** with
an operator-supplied NVIDIA endpoint (`AI_PROVIDER=nvidia`,
`minimaxai/minimax-m3.1-flash`) the direct provider probe, the HTTP workflow
(consent present/absent, brief, assessment, withheld records, negative cases)
and a real browser run of the tab all pass. The run found and fixed two real
defects: a 401 reported as “not connected”, and a proxy origin check that
refused every browser POST. At that time the human claim review was still
pending and no local model was running; both were closed on 2026-10-26.

**2026-10-25 brief/package remediation:** a passing brief citation check is now
labelled `citation_resolved`, not `supported`, because it proves resolution and
classification compatibility rather than semantic entailment. Rejected brief
text remains in the stored record for audit but is withheld from ordinary
generate/list/read responses; only `GET .../briefs/{brief_id}?disclose_withheld=true`
returns it, still inside a rejected record. The reports page shows the reason,
claimed type and citations without the refused sentence. The package verifier
now reports malformed artifact paths and finding-id lists as named failures,
and a stored-package download re-verifies the recorded digest and refuses a
mismatch. Nine backend regressions and one frontend regression were added;
the reviewer worksheet is `docs/ai/BRIEF_CLAIM_REVIEW_WORKSHEET.md`.

| Feature | Status | Evidence |
|---------|--------|----------|
| JSON report | 🟢 Complete | Versioned `1.0`, digest, regeneration reproduces digest |
| PDF report | 🟢 Complete | ReportLab; escaped, bounded, stored as a derived artifact |
| Portable case export | 🟢 Complete (unsigned by decision) | Deterministic ZIP, manifest, offline + API verifier; stored download re-verifies the recorded digest; malformed metadata is a named failure; `signed=false` stated |
| AI brief | 🟢 Complete (bounded, structural label) | Claims cite findings; passing checks are labelled `citation_resolved`; rejected claims are retained for audit but their text is withheld by default; insufficient evidence is first-class |
| AI provider framework | 🟢 Complete (fake + live local) | `ollama \| openai_compatible \| openrouter \| nvidia \| groq` behind one client; legacy aliases normalized and always external; SSRF guard; env/`_FILE` config; credential redaction for bearer/basic/digest and bare vendor keys; ADR-023 |
| Capability + health routes | 🟢 Complete (live calls verified 2026-10-25) | `GET /ai/status` does no I/O (`connectivity=not_checked`); `POST /ai/health` is consent-gated for non-local endpoints and reports connectivity, model, generation and listing support separately; 19 route/behaviour tests; live NVIDIA and local-Ollama probes both answered `available` |
| AI assessments | 🟢 Complete (bounded context) | Claim-level provenance, citation check against the analyzed report, refusals stored as metadata and disclosed only on request, `insufficient_evidence` as a real result, one bounded repair with no auth/rate-limit retry, refusal audit committed before rollback; migration `b7c8d9e0f1a2`; live local assessment saved one cited statement |
| AI Analyst page | 🟢 Complete | `/cases/{caseId}/ai` tab: capability, one probe, statements with provenance badges, navigable supported citations and refusal records; 6 page tests; contract 67 models; production build; browser run drives a real consent-gated probe and generation |
| Local Ollama integration | 🟢 Complete (live 2026-10-25) | Ollama `v0.40.11` served `qwen2.5:0.5b` on the Docker bridge gateway with `OLLAMA_NO_CLOUD=true`; forced health, brief and assessment ran through the API with `external_transfer=false`; stopping Ollama produced `AI_UNAVAILABLE` with no stored brief/assessment and no remote fallback; model files stay outside the repo |
| External LLM opt-in | 🟢 Complete | Disabled by default; consent + reference + audit; fake-provider tests plus a live NVIDIA run (2026-10-25) |
| Live provider smoke | 🟢 Complete (opt-in, two paths) | 2026-10-25: direct probe, HTTP workflow and browser flow pass against `minimaxai/minimax-m3.1-flash`; local Ollama health/brief/assessment pass with a no-fallback negative control; OpenRouter, Groq and generic OpenAI-compatible vendors remain unverified |
| Human claim support | 🟢 Complete (2026-10-26) | Kartik Tengar reviewed 8/8 records; `pending=0`, `reviewed=8`, `unresolved=0`; export `docs/ai/brief-claim-reviewed-2026-10-22.jsonl`; 7 compared, 6 agreements, 1 disclosed mismatch (6/7 = 0.8571), 1 `manual_review` uncertain |

**Closure evidence:** `docs/reports/PHASE-13-REPORT.md` §12 and
`docs/reports/evidence/phase13-local-ai-2026-10-25/`. The packet is synthetic,
has 8 records (below the preferred 30) and one reviewer; the mismatch is
retained rather than relabelled. No model accuracy or general support rate is
claimed.

---

## Phase 14 — Threat Intelligence, Data Lifecycle

**Outcome: PASS (2026-10-26).** Offline matching, consent gating, retention and
the YARA pack lifecycle have executed evidence, and live MalwareBazaar/URLhaus
verification passed on 2026-10-26 (13 live tests plus a rebuilt-API HTTP
walkthrough). The 2026-10-25 offline closure audit fixed a set of implementation
defects and raised the focused suite to 42 tests; the live run raised it to 43
and fixed two provider-schema defects. The owner explicitly waived the Phase 13
sequencing dependency for Phase 14; Phase 13 was open at that point and closed
PASS later on 2026-10-26.

**2026-10-24 update:** A real YARA rule pack "DroidTrace Baseline" (pack `yara_ce462be3ab0c272e2a9e42b8`, 4 rules: `embedded_apk`, `dex_file`, `private_key_marker`, `cleartext_http`) has been created and activated. The YARA engine now scans and reports matches (e.g., cleartext HTTP URLs found in DVBA: `http://www.iec.ch`, `http://ns.adobe.com`, `http://www.w3.org`, `https://plus.google.com/`, `https://www.xe.com/`, `https://damn-vulnerable-bank.firebaseio.com`). The pack uses first-party rules under MIT license.

**2026-10-25 offline closure audit:** STIX URL/domain/IP values now use the
same shared normalizer as the graph, so graph digests compare exactly; an
invalid URL port skips one indicator with a warning instead of aborting the
import; SHA-256 indicators now match graph artifact nodes through their
artifact SHA-256; duplicate indicators keep deterministic per-record
provenance; cache tokens are bound to case/provider/query/digest via `v2` AAD
with legacy `v1` reads until expiry; malformed nonces and YARA surrogates are
typed errors; provider HTTP status is stored; provider bodies are streamed and
bounded; a hashless MalwareBazaar success is refused; and provider
availability includes the cache key. Evidence at that audit: 42 focused tests,
136 affected regression tests, full backend 1014 passed/8 skipped (83.08%),
worker 178/1, frontend 136, backend/worker mypy 103/72 files clean.

**2026-10-26 live-provider closure:** the temporary abuse.ch Auth-Key was
supplied through process environment variables and held in the gitignored
`backend/.env` during setup; it was never committed, and the final hygiene pass
removed it and disabled threat intel in that file. **13 live tests passed**
against the real MalwareBazaar and URLhaus APIs (hit, miss, URL and IPv4-host
lookups, IPv6 refusal before HTTP, cache write/read, stale fallback, purge,
consent, query-history privacy and missing-cache-key refusal). The Compose API image was
rebuilt and exercised over HTTP: MalwareBazaar hit (`RemcosRAT`) and cache hit,
URLhaus URL hit, IPv4 host hit (`url_count=9`), IPv6 HTTP 400 with no egress,
4 history rows, `purged=3`, both providers disabled and the disposable case
soft-deleted. The run fixed URLhaus flat URL-response parsing and the incorrect
IPv6 capability claim; `invalid_host` is now an error, not a miss. Evidence:
**43 focused tests**, **107 affected regression tests**, changed-file Ruff/mypy
clean, production DB head `c2d3e4f5a6b7`. Runtime was restored to
`THREAT_INTEL_ENABLED=false`, no provider/cache keys, both providers disabled,
and the gitignored `backend/.env` sanitized. At that point Phase 13 was still
8 pending/0 reviewed/0 unresolved; it closed PASS later on 2026-10-26. The
owner's waiver covered the Phase 13 sequencing dependency for Phase 14 only.

| Feature | Status | Evidence |
|---------|--------|----------|
| Offline STIX matching | 🟢 Complete | Bounded STIX 2.1 subset, one active snapshot, case-scoped matching; shared URL/domain/IP normalizer; graph-artifact SHA-256 matching; deterministic duplicate provenance; malformed URL port skipped with a warning; 43 focused tests |
| External TI opt-in | 🟢 Complete (live 2026-10-26) | Fixed MalwareBazaar/URLhaus endpoints, seven states, consent/reference/audit, encrypted case cache; HTTP status recorded; streamed 1 MiB response bound; `v2` context-bound cache; URLhaus advertises URL/domain/IPv4 only and IPv6 is refused before HTTP. **13 live provider tests passed**; rebuilt Compose API ran hit, cache-hit, URL/IPv4, history, purge and disablement checks. Provider key/cache key remain unset in the checked-in runtime defaults |
| Retention + legal hold | 🟢 Complete | Admin preview/run, per-case policy, durable events |
| Secure deletion | 🟢 Complete | Tombstones, shared bytes preserved, backup restore refused |
| Data export | 🟡 Complete, bounded | Intelligence JSON + Phase 13 package; no user accounts |
| YARA pack lifecycle | 🟢 Complete | Admin publish/activate, worker fetch + digest verification, supervised compile; invalid UTF-8/surrogates refused |
| Active YARA pack | 🟢 Complete | "DroidTrace Baseline" v1.0.0 (4 rules, MIT); live matches on DVBA |

**Closure evidence and remaining operator work:** Phase 14 is PASS on its plan
gates and live-provider evidence; the owner's 2026-10-26 waiver covers the
Phase 13 sequencing rule only. For a deployment that wants live lookups, supply
`INTEL_MALWAREBAZAAR_API_KEY`/`INTEL_URLHAUS_API_KEY` and
`INTEL_CACHE_ENCRYPTION_KEY` through `_FILE` secrets, enable both switches, and
run `DROIDTRACE_LIVE_TI_KEY=<key> uv run pytest backend/tests/test_phase14_live.py -v`.
Phase 13 closed PASS on 2026-10-26, so the sequencing dependency is satisfied;
Phase 15's own closure decision is separate and is not part of this phase.

---

## Phase 15 — Security Validation, Benchmarking, Quality

**Outcome: PASS (limited), closed 2026-10-26.** Technical gates are green and
the phase's own closure decision is recorded. The remaining limits are
owner-accepted external dependencies, not open engineering work.

| Feature | Status | Evidence |
|---------|--------|----------|
| Synthetic corpus | 🟢 Complete | 18-entry manifest: 16 generated fixtures + 2 unresolved external entries; no sample bytes committed |
| False-positive measurement | 🟡 Not claimed | No licensed, human-reviewed corpus; no precision/recall/accuracy/calibration reported (**X-03**) |
| Performance benchmark | 🟢 Complete, descriptive | 48 probe runs, 3 iterations, 0 deterministic failures; not a throughput/SLO claim |
| Security testing | 🟢 Complete for tested surfaces | 8 fuzz, 9 cross-surface security, 6 package-guard tests, 58 focused AI tests; live local-AI positive path and stopped-Ollama negative control; external pen test is **X-04** |
| Known limitations registry | 🟢 Complete | Threat model, residual-risk register, protocol, demo |
| Clean-room rehearsal | 🟢 Complete | Upload → analysis → findings → report → PDF → package → verify |
| Regression sensitivity | 🟢 Complete and enforced | Quality suite in CI; hosted run `40193638691` passed all six jobs; local mutation test detects a seeded regression |
| Local inference | 🟢 Complete (live 2026-10-25) | Ollama `v0.40.11` + `qwen2.5:0.5b`; forced health, brief and assessment passed; stopped-server control returned `AI_UNAVAILABLE` and stored nothing |
| Quality gates | 🟢 Complete | Backend and worker suites green, mypy/ruff clean, quality 36/36, contract in sync |
| Closure | 🟢 PASS (limited) 2026-10-26 | Own decision recorded in `PHASE-15-REPORT.md` §1/§8; external limits **X-03…X-05** |

---

## Phase 16 — Operations, Deployment, Release

**Outcome: PASS (limited), closed 2026-10-26.** The local operations slice has
executed evidence. Remote deployment, Helm/Vault, signing/provenance, VEX and
the disk-pressure drill are owner-accepted external exceptions.

| Feature | Status | Evidence / gap |
|---------|--------|----------------|
| Monitoring/metrics | 🟢 Complete for this slice | `/internal/metrics` (bounded, token-authenticated), `/api/v1/operations/status`, storage reconcile; bounded DB probe |
| Prometheus/Grafana | 🟢 Complete for this slice | Pinned images, 8 alert rules, 13-panel dashboard, static 4/4 and live 11/11 |
| Hosted Compose profile | 🟢 Complete for this slice | Only Caddy publishes; internal routes refused; staged hardening; remote public TLS is **X-06** |
| Worker drain | 🟢 Complete | SIGTERM drains, reports state, finishes in-flight task |
| Fault recovery | 🟢 Complete for tested faults | SIGKILL, DB interruption, queue backlog; disk pressure not injected (**X-11**) |
| Next.js 16 upgrade | 🟢 Complete | 16.4.2, React 18.3.1, flat ESLint 9; audit 0 production vulnerabilities |
| SBOM + container scans | 🟢 Complete for this slice | SBOMs/scans retained; Trivy 0.76.1 secret scan over 6 current images/13 targets: **0 secrets**. Findings not patched; no VEX/policy gate (**X-10**) |
| Vault/sealed-secrets | ⚪ External | Compose secrets remain the mechanism (**X-07**) |
| Helm chart | ⚪ External | No chart exists and none is claimed (**X-07**) |
| sigstore/SLSA | ⚪ External | No signatures/provenance (**X-08**) |
| Tagged/signed release | ⚪ External | No release tag or signed artifact (**X-09**) |

---

## Phase 17 — Advanced Research Extensions

**Outcome: PASS (limited), closed 2026-10-26.** Research extensions are
implemented and evaluated locally; the three external evidence gaps are
owner-accepted exceptions.

| Feature | Status | Evidence / gap |
|---------|--------|----------------|
| STIX/YARA interoperability | 🟢 Complete | Bounded `droidtrace-stix-2.1-subset/1.0`; 7 STIX + 17 signature + 21 report export tests |
| Detached package signatures | 🟢 Complete (mechanism) | Ed25519 trust store, revocation/expiry; key-possession proof only, no production custody/trust root (**X-13**) |
| Research cards 012/013 | 🟢 Complete | DAG caching/replay; collaborative feedback; reasons recorded |
| Decision matrix | 🟢 Complete | Ranking by dependency readiness and evidentiary value |
| Live sandbox/detonation | ⚪ External | No approved isolation boundary with reset/rollback/egress/escape verification (**X-12**) |
| Production signed packages | ⚪ External | No custody, rotation, revocation, trust-root publication or trusted timestamp (**X-13**) |
| Deferred streams 003–013 | ⚪ External | Awaiting representative corpora/datasets (**X-14**) |

---

## Phase 18 — Hackathon Readiness Audit

**Outcome: PASS (limited), closed 2026-10-26.** The readiness audit, traceability,
claims ledger and golden-path verification are complete. OQ-001 is the sole
external dependency (**X-15**). No code gap specific to Phase 18 was found.

---

## Phase 19 — Submission Compliance Audit

**Outcome: PASS (limited), closed 2026-10-26.** The checklist, video script,
claims ledger and compliance audit are complete. Recording, Drive upload, portal
submission and OQ-001 were not executed and are recorded as **X-16**/**X-17**.
The report's “no Git repository” statements are historical and superseded by the
private repository created in Phase 20.

---

## Phase 20 — Submission Recovery and Final Freeze

**Outcome: PASS (limited), closed 2026-10-26.** The repository, genuine commits,
CI and freeze verification exist. Remaining items are human actions.

| Feature | Status | Evidence |
|---------|--------|----------|
| Private GitHub repository | 🟢 Complete | `https://github.com/KartikTengar/droidtrace` (PRIVATE, `main`) |
| Genuine commits | 🟢 Complete for the work done | Real commits, no fabricated dates; iterative-history clarification is **X-19** |
| CI | 🟢 Complete | GitHub Actions runs lint, tests, quality, audit, build and smoke test |
| Recording checklist | 🟢 Complete | `docs/HACKATHON_RECORDING_CHECKLIST.md` |
| Video script | 🟢 Complete | `docs/HACKATHON_VIDEO_SCRIPT.md` (~9 minutes) |
| Video recorded | ⚪ External | No video file exists (**X-20**) |
| Google Drive upload | ⚪ External | Not uploaded (**X-20**) |
| Portal submission | ⚪ External | Owner action remaining (**X-20**) |
| Collaborators | ⚪ External | Team leader must add registered members (**X-18**) |
| Iterative commit history | ⚪ External | Cannot be created retroactively without fabricating records; clarification drafted but unsent (**X-19**) |

---

## Hosted deployment (out-of-band, 2026-10-24)

The stack is live on Vercel + Render + Supabase + Upstash. This is a demo
environment, not a production claim; see
`docs/deployment/DEPLOYMENT_ARCHITECTURE.md` for the topology and durability
table.

**2026-10-24 update:** Vercel deployment `droidtrace-kht35sh9a-kartiktengars-projects.vercel.app` (aliased to `https://droidtrace.vercel.app`) includes the Coverage "Compute analysis surface" button, Graph "Build graph" button, findings detail crash fix, and Compare 307 fix. The Render worker has the droidtrace-static NSC numeric ID resolution fix deployed (verified via live job `1b495bf7-ac3e-4976-bf34-9e1460d163bb`). YARA pack "DroidTrace Baseline" is active.

| Feature | Status | Evidence |
|---------|--------|----------|
| Authenticated frontend | 🟢 Complete | Unauthenticated proxy → 401; API-key sign-in → 200 `drill-analyst`; no API key in the browser bundle |
| API and dependency health | 🟢 Complete | `{"status":"ok"}` with database, Redis and artifact store healthy on `7d37bc4` |
| Worker execution | 🟢 Complete | Live job `04d2a345-…` claimed and executed by the Render worker; terminal `partial` with a declared coverage gap |
| Case → upload → findings → report → package workflow | 🟢 Complete | `scripts/live_e2e.py` → `E2E RESULT: PASS`; package `verified: true`; downloaded digest matched |
| Durable database and queue | 🟢 Complete | Supabase Postgres (32 tables) and Upstash Redis, eviction off |
| Durable artifact bytes | 🔴 Not provided | Render free tier has no persistent disk; a restart/redeploy wipes RustFS `/data`. Bucket is recreated and loss is surfaced, but bytes do not survive |
| Keep-alive | 🟢 Complete | Three QStash GET schedules every 10 min (API, worker, storage) |
| AI / threat intel / dynamic capture | ⚪ Not deployed | No provider credentials, no external egress, no device attached — pre-existing phase limitations |
| Vercel deployment | 🟢 Complete | `droidtrace-kht35sh9a-kartiktengars-projects.vercel.app` → `https://droidtrace.vercel.app` (production) |
| Playwright audit (post-deploy) | 🟢 Complete | 33 pages (3 cases × 11 tabs) all HTTP 200, no error boundaries |

The passing live run: case `540135d4-…`, artifact
`ddef9a07a95048474cf18cbb7e201ba57e3d78e677d5def9c22525d7de50fd64`,
job `04d2a345-…`, report `6920dfee…`, package digest
`2907a543318fd91ff480376ae0f8bdd8888073985a8800e95f765c1292e5a011`.

Latest E2E run: case `d4dc1b60-9a86-4701-ae68-be86a4492aee`, artifact
`28be2a51-7590-408a-a201-e902fcf85d9d`, job `1b495bf7-ac3e-4976-bf34-9e1460d163bb`,
report `ee4e4e60f4ac48499a081c449d8457a9`, package verified `true`.

---

## Cross-phase gates

| Gate | Status | Evidence |
|------|--------|----------|
| Raw outputs and originals preserved | 🟢 Complete | Content-addressed immutable store; raw reports as derived artifacts; digest checked on upload |
| Unknown/partial/failed/skipped distinct | 🟢 Complete | Twelve outcomes; state machine; no “clean” on failure |
| Every detector: positive/negative/edge + limitations | 🟡 Partial | All Phase 06/07 engines are integrated with focused tests and documented limitations; a few detectors still lack a dedicated negative fixture, and the real-world corpus is absent (X-03) |
| Every API route: request/response/error/auth tests | 🟢 Complete | Contract + IDOR + posture + review suites; 25/25 live workflow and 11/11 security probes |
| Every UI control: real action or disabled with reason | 🟢 Complete | Every control maps to an API call; disabled states carry reasons |
| No automatic third-party binary upload | ✅ Designed | ADR-007, ADR-010, ADR-014 |
| No unsupported accuracy/clean-scan claims | ✅ Designed | ADR-009; scoring is provisional; no detection metric claimed |
| Worker isolation | ✅ Enforced | Egress blocked, no Docker socket, read-only root, `/tmp` noexec, `cap_drop=ALL` |
| Secrets absent from Git | ✅ Enforced | `.gitignore` covers secrets and runtime data; only examples tracked |
| Backup/restore exercised + hashes verified | 🟢 Complete | Portable bundle, offline verification, tampered bundle refused |
| Licence/SBOM/dependency obligations tracked | 🟡 Partial | Inventory, container SBOMs and a 6-image secret scan exist; copyleft decision, CVE remediation, VEX and sigstore/SLSA are external exceptions X-08…X-10 |
| Release reproducible from docs on a named environment | 🟢 PASS (limited) | Verified Compose profiles, drills and smoke test on a named host; remote public-TLS deployment and a tagged/signed release are X-06/X-09 |
| Regressions fail CI | 🟢 Complete | GitHub Actions runs backend, worker, frontend, quality, contract, audit, build and smoke steps |

---

*Updated 2026-10-26 (final freeze). Phase 08 remains PARTIAL; every other
phase is PASS or PASS (limited) under the owner-accepted external exceptions in
`docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`. The project status audit is the
evidence index. No production-readiness, vulnerability-free or
detection-accuracy claim is made.*
