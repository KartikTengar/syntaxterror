# DroidTrace Architecture

**Version:** 1.0  
**Date:** 2026-10-26  
**Phase:** 01–14 (Phases 00–14 complete; 15–20 PASS limited under accepted exceptions)  
**Status:** Baseline architecture per ADRs 001–023

---

## 1. System Context

```mermaid
C4Context
    title System Context Diagram — DroidTrace

    Person(analyst, "Security Analyst", "Investigates suspicious Android applications")
    Person(forensics, "Forensics Examiner", "Preserves evidence chain of custody")
    Person(devsec, "AppSec Engineer", "Assesses first/third-party Android apps")

    System_Boundary(b0, "Analyst Workstation") {
        System(frontend, "Frontend (Next.js 16)", "Analyst workbench UI — cases, artifacts, findings, graph, reports")
    }

    System_Boundary(b1, "DroidTrace Platform (Local Docker Compose)") {
        System(api, "API (FastAPI)", "REST API — case/artifact/analysis management, auth, audit")
        SystemDb(db, "PostgreSQL 16", "Structured data — cases, artifacts, findings, graph, audit")
        SystemQueue(queue, "Redis 7", "Job queue, caching, rate limiting, worker coordination")
        System(store, "MinIO / RustFS (S3-compatible)", "Artifact storage — originals, derived, raw engine outputs")
        System(worker, "Analysis Worker (Python)", "Isolated static analysis — Androguard, APKiD, Quark, custom rules")
    }

    System_Ext(ti, "Threat Intel Providers", "MalwareBazaar, URLhaus — opt-in only, explicit consent")
    System_Ext(ai, "AI/LLM Providers", "Ollama (local), OpenAI-compatible — opt-in only, explicit consent")
    System_Ext(vuln, "Vulnerability DBs", "OSV, NVD, GitHub Advisory — offline-first, opt-in online")

    Rel(analyst, frontend, "HTTPS", "Investigate, upload, report")
    Rel(forensics, frontend, "HTTPS", "Case management, evidence export")
    Rel(devsec, frontend, "HTTPS", "Batch scan, SBOM, triage")

    Rel(frontend, api, "HTTPS/JSON", "All operations via API")
    Rel(api, db, "PostgreSQL protocol", "CRUD, audit, audit trail")
    Rel(api, queue, "Redis protocol", "Job submission, status polling")
    Rel(api, store, "S3 API", "Artifact upload/download")
    Rel(worker, queue, "Redis protocol", "Job claim, status update, result write")
    Rel(worker, store, "S3 API", "Read artifacts, write derived outputs")
    Rel(worker, api, "HTTPS (internal)", "Artifact store callbacks, signed URLs")

    Rel(api, ti, "HTTPS (opt-in)", "Indicator enrichment — explicit consent per call")
    Rel(api, ai, "HTTPS (opt-in)", "AI brief generation — explicit consent per call")
    Rel(api, vuln, "HTTPS (opt-in)", "CVE lookup — explicit consent per call")
```

---

## 2. Component Diagram

```mermaid
C4Component
    title Component Diagram — DroidTrace API & Worker

    Container(api, "API (FastAPI)", "Python 3.11", "REST API, auth, audit, OpenAPI")
    Container(worker, "Worker", "Python 3.11", "Job execution, engine adapters")
    ContainerDb(db, "PostgreSQL", "16", "Cases, artifacts, findings, graph, audit")
    ContainerQueue(queue, "Redis", "7", "Job queue, locks, pub/sub")
    Container(store, "MinIO/RustFS", "S3 API", "Artifacts, raw outputs, manifests")

    Component(api_cases, "Cases API", "FastAPI Router", "CRUD cases, artifacts, analyses")
    Component(api_artifacts, "Artifacts API", "FastAPI Router", "Upload, verify, download, manifest")
    Component(api_analysis, "Analysis API", "FastAPI Router", "Jobs, tasks, findings, dispositions")
    Component(api_graph, "Graph API", "FastAPI Router", "Snapshots, nodes, edges, timeline, correlations")
    Component(api_scoring, "Scoring API", "FastAPI Router", "Triage, opacity, coverage, contributions")
    Component(api_intel, "Intelligence API", "FastAPI Router", "STIX snapshots, indicators, matching, providers, YARA")
    Component(api_reports, "Reports API", "FastAPI Router", "Versioned reports, PDF, packages, AI briefs")
    Component(api_retention, "Retention API", "FastAPI Router", "Policies, soft/hard delete, backup/restore")
    Component(api_health, "Health API", "FastAPI Router", "Liveness, readiness, dependency checks")
    Component(api_auth, "Auth Module", "Python", "API key validation, roles, local-mode (ADR-006)")
    Component(api_audit, "Audit Service", "Python", "Immutable event logging, hash chain")
    Component(api_config, "Config", "Pydantic Settings", "Env validation, secrets via _FILE suffix")

    Component(worker_orch, "Orchestrator", "Python", "Job claim, state machine, resource limits, supervisor")
    Component(worker_andro, "Androguard Adapter", "Python", "Manifest, DEX, resources → findings (v1.0.0/1.1.0)")
    Component(worker_apkid, "APKiD Adapter", "Python", "Packer/obfuscator detection → findings")
    Component(worker_quark, "Quark Adapter", "Python", "Behavioural rules, data flows → findings (isolated venv)")
    Component(worker_cert, "Certificate Adapter", "Python", "Chain extraction, validation → findings (planned)")
    Component(worker_store, "Artifact Store Client", "Python", "MinIO/FS upload, download, verify")

    Rel(api_cases, db, "SQLAlchemy 2.0 async", "Read/write cases, artifacts")
    Rel(api_cases, queue, "Redis", "Submit jobs, check status")
    Rel(api_cases, store, "MinIO SDK", "Presigned URLs, metadata")
    Rel(api_health, db, "SELECT 1", "Liveness")
    Rel(api_health, queue, "PING", "Readiness")
    Rel(api_health, store, "bucket_exists", "Readiness")

    Rel(worker_orch, queue, "BRPOPLPUSH + Lua", "Atomic claim, status transitions")
    Rel(worker_orch, worker_andro, "subprocess", "Androguard analysis (bounded)")
    Rel(worker_orch, worker_apkid, "subprocess", "APKiD analysis (bounded)")
    Rel(worker_orch, worker_quark, "subprocess", "Quark analysis (bounded)")
    Rel(worker_orch, worker_cert, "subprocess", "Certificate analysis (bounded)")
    Rel(worker_andro, store, "MinIO SDK", "Read artifact, write raw output")
    Rel(worker_apkid, store, "MinIO SDK", "Read artifact, write raw output")
    Rel(worker_quark, store, "MinIO SDK", "Read artifact, write raw output")
    Rel(worker_cert, store, "MinIO SDK", "Read artifact, write raw output")
```

---

## 3. Request/Analysis Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Analyst
    participant Frontend
    participant API
    participant Queue as Redis Queue
    participant Worker
    participant Store as MinIO/RustFS
    participant DB as PostgreSQL

    Analyst->>Frontend: Upload APK
    Frontend->>API: POST /api/v1/artifacts/upload (multipart)
    API->>Store: Stage upload (streaming, size limit)
    API->>Store: Commit (verify SHA-256, move to objects/)
    API->>DB: Create Artifact record (sha256, metadata)
    API->>DB: Create AnalysisRun (case_id, artifact_id)
    API->>Queue: LPUSH job for each engine (androguard, apkid, quark, ...)
    API-->>Frontend: 201 Created {artifact_id, analysis_run_id}

    loop For each engine job
        Worker->>Queue: Atomic claim (Lua: QUEUED→RUNNING)
        Worker->>API: GET /internal/artifacts/{id}/download (signed URL)
        Worker->>Store: Download artifact to /tmp/work/{job_id}/
        Worker->>Worker: subprocess.run(engine, timeout, resource_limits)
        Worker->>Store: Upload raw output as derived artifact
        Worker->>Worker: Normalize → findings (evidence contract v1.0)
        Worker->>Queue: HSET job result + status (SUCCEEDED/PARTIAL/FAILED/SKIPPED)
        Worker->>Queue: LPUSH events (audit trail)
        Worker->>API: POST /internal/engine-runs (persist findings)
        API->>DB: INSERT findings (normalized, evidence refs)
    end

    Frontend->>API: GET /api/v1/analysis/jobs/{id}/findings
    API->>DB: SELECT findings with evidence refs
    API-->>Frontend: Findings list
    Frontend->>Analyst: Render findings table, graph, score
```

---

## 4. Trust Zones

```mermaid
graph TB
    subgraph Z0["Zone 0: Trusted (API, Frontend, DB, Queue, Store)"]
        direction TB
        API["API (FastAPI)"]
        FE["Frontend (Next.js)"]
        DB["PostgreSQL"]
        Q["Redis Queue"]
        Store["MinIO/RustFS"]
    end

    subgraph Z1["Zone 1: Semi-Trusted (Worker)"]
        direction TB
        W["Analysis Worker"]
        E1["Androguard"]
        E2["APKiD"]
        E3["Quark Engine"]
        E4["Custom Rules"]
    end

    subgraph Z2["Zone 2: Untrusted / External"]
        direction TB
        TI["Threat Intel APIs"]
        AI["LLM Providers"]
        VULN["Vuln DBs"]
    end

    FE -.->|HTTPS| API
    API ---|Internal Net| DB
    API ---|Internal Net| Q
    API ---|Internal Net| Store
    W -.->|Redis Protocol| Q
    W -.->|S3 API| Store
    W -.->|HTTPS (callback)| API

    API -.->|Opt-in, Consent| TI
    API -.->|Opt-in, Consent| AI
    API -.->|Opt-in, Consent| VULN

    classDef zone0 fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px;
    classDef zone1 fill:#fff3e0,stroke:#ef6c00,stroke-width:2px;
    classDef zone2 fill:#ffebee,stroke:#c62828,stroke-width:2px;
    class Z0,API,FE,DB,Q,Store zone0;
    class Z1,W,E1,E2,E3,E4 zone1;
    class Z2,TI,AI,VULN zone2;
```

| Zone | Components | Network | Trust Level |
|------|------------|---------|-------------|
| **Zone 0** | API, Frontend, PostgreSQL, Redis, MinIO/RustFS | Internal bridge (`internal: true` — no gateway) | Trusted — authenticated, authorized, audited |
| **Zone 1** | Worker, Analysis Engines | `network_mode: "none"` (or internal only, no gateway) | Semi-trusted — processes untrusted files, no egress, resource-limited |
| **Zone 2** | Threat Intel, AI, Vuln DBs | Internet (opt-in only) | Untrusted — explicit consent per call, data minimized |

---

## 5. Data Flows

### 5.1 Artifact Ingestion

```
User → Frontend → API (stream) → Staging (FS/MinIO) → SHA-256 verify → Objects/ (content-addressed)
                                                               ↓
                                                          DB: Artifact record
                                                               ↓
                                                          Queue: Jobs per engine
```

### 5.2 Analysis Execution

```
Worker → Queue (claim) → API/Store (fetch artifact) → /tmp/work/{job_id}/
     → subprocess(engine, args, timeout, limits) → stdout/stderr → Store (derived)
     → Normalize (evidence contract v1.0) → Queue (result + status) → API (persist findings)
```

### 5.3 Evidence & Findings

```
Engine Output (raw) → ArtifactStore (immutable, derived) → Adapter → Normalized Finding
                                                               ↓
                                                          Finding Table (DB)
                                                               ↓
                                                          Graph Nodes/Edges
                                                               ↓
                                                          Scoring Engine → Triage Score
                                                               ↓
                                                          Report / AI Brief (evidence-grounded)
```

### 5.4 External Calls (Opt-In)

```
User Action → Consent Dialog (shows: service, data, purpose, retention)
     → Audit Log (consent_record) → API Call (data minimized) → Response
     → Cache/Enrich Findings → Audit Log (external_call_record)
```

---

## 6. Security Boundaries

| Boundary | Enforcement | ADR |
|----------|-------------|-----|
| **API ↔ Worker** | Worker has no network to API; callback via signed URL or internal API only | ADR-004, ADR-007, ADR-011 |
| **Worker ↔ Internet** | `network_mode: none` — no DNS, no egress | ADR-007 |
| **Artifact Identity** | SHA-256 content-addressed; user filenames never used as paths | ADR-003 |
| **Secrets** | Docker secrets (`_FILE` suffix); never in env, logs, Git | ADR-007, ADR-008 |
| **Audit Trail** | Immutable append-only table with hash chain | ADR-014 |
| **AI Grounding** | Citations mandatory; no canonical data modification; local-first LLM | ADR-010 |
| **Package Integrity** | Digest over canonical content; offline verifier; packages unsigned (ADR-017) | ADR-017 |

---

## 7. Deployment Topology (Phase 1 — Local Workstation)

```
┌─────────────────────────────────────────────────────────────┐
│                    Docker Host (Laptop)                      │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │
│  │   Frontend   │  │     API      │  │     Worker       │  │
│  │  :3000       │  │  :8000       │  │  (no network)    │  │
│  │  Node 20     │  │  Python 3.11 │  │  Python 3.11     │  │
│  └──────┬───────┘  └──────┬───────┘  └────────┬─────────┘  │
│         │                 │                     │           │
│         │            ┌────┴────┐                │           │
│         │            │         │                │           │
│         ▼            ▼         ▼                ▼           │
│  ┌──────────────────────────────────────────────────────┐   │
│  │              Internal Bridge Network                  │   │
│  │  ┌─────────┐  ┌─────────┐  ┌─────────────────────┐  │   │
│  │  │PostgreSQL│  │  Redis  │  │      MinIO/RustFS    │  │   │
│  │  │  :5432  │  │  :6379  │  │      :9000          │  │   │
│  │  └─────────┘  └─────────┘  └─────────────────────┘  │   │
│  └──────────────────────────────────────────────────────┘   │
│                                                             │
│  Volumes: postgres_data, redis_data, minio_data             │
└─────────────────────────────────────────────────────────────┘
```

**Network Policy**:
- `internal` network: `internal: true` — no gateway, no internet
- `frontend` network: exposes port 3000 only
- API attached to both networks
- Worker: `network_mode: "none"` (no network egress whatsoever)

---

## 8. API Conventions

| Convention | Standard |
|------------|----------|
| Versioning | URL prefix `/api/v1/`; OpenAPI spec at `/api/v1/openapi.json` |
| Errors | RFC 7807 Problem Details: `{code, message, detail, correlation_id, retryable, provider_code, details}` |
| Pagination | Offset-based: `?limit=&offset=`; response: `{total, limit, offset, items}` |
| Filtering | `?field=value&field__in=a,b&field__gte=10` |
| Sorting | `?sort=created_at:desc,name:asc` |
| Request IDs | `X-Request-ID` header (generated if missing); logged, returned |
| Timestamps | ISO 8601 UTC: `2026-10-26T12:34:56.789Z` |
| UUIDs | UUID v7 (timestamp-ordered) for all IDs |
| Health | `/health/live` (liveness), `/health/ready` (readiness), `/api/v1/health` (aggregate) |

---

## 9. Non-Functional Architecture Decisions

| Concern | Decision | ADR |
|---------|----------|-----|
| Monorepo vs Multi-repo | Monorepo with `frontend/`, `backend/`, `worker/`, `shared/`, `infra/` | ADR-001 |
| Stack | Next.js/FastAPI/PostgreSQL/Redis/MinIO/Docker Compose | ADR-002 |
| Artifact Storage | Interface-first; local FS + MinIO adapters; content-addressed | ADR-003 |
| Job Queue | Redis + custom Lua state machine; no Celery/Temporal | ADR-004 |
| Evidence Contract | Versioned JSON Schema v1.0; loss-aware coverage; raw output refs | ADR-005 |
| Auth | Local-mode (no auth) → pluggable API keys (Phase 11); roles: admin/analyst/viewer/automation | ADR-006 |
| Network | Zero egress default; opt-in per external call | ADR-007 |
| Deployment | Docker Compose local workstation primary; air-gap capable | ADR-008 |
| Static vs Dynamic | Static always/deterministic; Dynamic opt-in replay-first | ADR-009 |
| AI Grounding | Evidence citations mandatory; no canonical modification; local-first | ADR-010 |
| Worker Isolation | No DB/OS credentials; reads artifact via signed URL; writes via internal API | ADR-011 |
| Evidence Contract Shared | Single source of truth in `shared/evidence-contracts/`; generated copies | ADR-012 |
| Dynamic Analysis | Replay-first; live capture Phase 8+ with gVisor/Firecracker | ADR-009, ADR-013 |
| Reports & Packages | Versioned reports, PDF, portable ZIP, offline verifier | ADR-014, ADR-017 |
| AI Brief Claims | Citation checking; `citation_resolved` ≠ supported; rejected claims auditable | ADR-010, ADR-016 |
| Key Lifecycle | API keys only; no OIDC/sessions in this release | ADR-006 |
| Scoring | Triage priority, opacity, coverage — **separate**, never merged | ADR-005, Phase 10 |
| External Calls | Per-request consent; consent reference; audit; data minimized | ADR-007 |
| Monitoring | Prometheus metrics at `/internal/metrics`; token-authenticated; readiness bounded (3s) | Phase 16 |

---

## 10. Data Model Overview

### 10.1 Core Entities

```
Case (owned by principal)
├── Artifact (content-addressed, SHA-256, parent→child transforms)
├── AnalysisRun (terminal = reportable)
│   ├── EngineRun (per engine, idempotent per run)
│   │   ├── EngineRunReport (raw output, immutable, derived artifact)
│   │   └── Finding (normalized, evidence contract v1.0)
│   │       ├── EvidenceRef (points to raw report location)
│   │       ├── SourceLocation (structured, extensible)
│   │       └── Provenance (run, engine, tool, ruleset, attempt)
│   └── NormalizationRun (re-normalization history)
├── GraphSnapshot (immutable evidence graph)
│   ├── GraphNode (indicators, artifacts, observations)
│   └── GraphEdge (relationships with evidence)
├── IntelSnapshot (STIX 2.1 bundle, activated/inactive)
│   └── IntelIndicator (parsed, normalized, revocable)
├── Report (versioned, canonical payload, SHA-256 digest)
│   ├── ReportRecord (saved, re-verified on read)
│   ├── PDF (derived artifact, ReportLab)
│   └── EvidencePackage (ZIP: report.json, report.pdf, artifacts/, manifest.json)
├── AI Brief (read-only, citation-checked, schema-validated)
│   └── Claim (cites finding IDs; rejected claims retained with reason)
├── RetentionPolicy (soft-delete → hard-delete → backup → tombstone)
└── AuditEvent (append-only, hash-chained)
```

### 10.2 Key Invariants

| Invariant | Enforcement |
|-----------|-------------|
| **Original artifacts immutable** | Write-once in object store; analysis runs on derived copies only |
| **Content-addressed identity** | SHA-256 computed on ingest; verified on commit; re-verified on read |
| **Provenance chain unbroken** | Every derived artifact has `parent_object_id`; transform metadata recorded |
| **Findings never rewritten** | Analyst disposition recorded beside finding; finding itself immutable |
| **Reports canonical** | Saved payload re-verified on read; regeneration over unchanged evidence = same digest |
| **Packages self-verifying** | Manifest digest, per-file digests, inventory; offline verifier needs no DB/network |
| **AI cannot mutate canonical data** | Service has no update path to findings, scores, graph, artifacts |

---

## 11. Worker Isolation Details

| Aspect | Implementation |
|--------|----------------|
| **Network** | `network_mode: "none"` — no DNS, no egress, no localhost |
| **Filesystem** | Read-only root; tmpfs `/tmp` (256 MiB, `noexec`) |
| **Capabilities** | `cap_drop: ALL`, `no-new-privileges: true` |
| **User** | `uid=1000(appuser)` — non-root |
| **Docker socket** | Never mounted |
| **Process limits** | `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE` per execution |
| **Wall clock** | `JOB_TIMEOUT_SECONDS` per task, enforced by supervisor |
| **Output capture** | 1 MiB per stream (stdout/stderr), truncation recorded |
| **Engine execution** | Fixed paths in `/app/engines/` (mode 0555); args list, no `shell=True` |
| **Credentials** | **No database credentials**, **no object-store credentials**; uses signed URLs + internal API |

---

## 12. Evidence Contract (ADR-005)

### 12.1 Three Versions

| Version | Value | Governs |
|---------|-------|---------|
| Contract | `1.0` | Shape of normalized finding (MAJOR = breaking, MINOR = additive) |
| Normalizer | `1.0.0` / `1.1.0` | Mapping from raw report → findings (never overwrites) |
| Raw report format | `droidtrace.androguard.report/1.0`, `apkid.json/1.0`, `quark.json/1.0`, `droidtrace.generic.stdout/1.0` | Input to normalizer; unknown format refused |

### 12.2 Finding Fields (Key)

- `schema_version`, `normalizer_version`, `finding_id` (stable)
- `rule_id`, `rule_version`, `rule_title`
- `title`, `description`, `remediation`
- `category`, `severity` (normalized), `native_severity`, `native_score`
- `confidence` (0..1), `evidence_strength` (`confirmed`/`corroborated`/`single_source`/`weak`/`unknown`)
- `evidence_classification` (`observed`/`inferred`/`heuristic`/`ai_interpretation`)
- `engine`, `engine_version`, `ruleset_version`
- `source_artifact` (with SHA-256), `source_location`
- `evidence[]` (typed, bounded, points to raw report)
- `issue_key` (engine-independent: `permission:<name>`, `component:<name>`, `url:<url>`, `api:<class>→<method>`, `behaviour:<text>`)
- `triage_status` (analyst decision, outside observation)

### 12.3 Execution Outcomes (Phase 03 Taxonomy, Reused)

| Outcome | Meaning |
|---------|---------|
| `succeeded_with_findings` | Engine completed, produced findings |
| `succeeded_no_findings` | Engine completed, no findings in its scope |
| `partial` | Surface could not be analysed |
| `unsupported_input` | Artifact type not readable by engine |
| `unsupported_capability` | Engine declared but not integrated |
| `tool_unavailable` | Tool not installed in image |
| `timeout` | Wall-clock limit exceeded |
| `cancelled` | Task cancelled by caller |
| `tool_failure` | Engine ran and failed |
| `invalid_output` | Output cannot be read |
| `infrastructure_failure` | Report storage or API failure |

---

## 13. Intelligence & Matching (Phase 14)

### 13.1 STIX Snapshot Lifecycle

```
Import (admin only) → Inactive → Activate (admin only) → Active (one at a time)
                                                      ↓
                                                Match against case graphs
                                                      ↓
                                                Matches with provenance
                                                      ↓
                                                Expire (valid_until) → Stale
```

### 13.2 Matching Logic

- Matches **latest graph snapshot** indicator digests against **active snapshot**
- Graph nodes: indicator digests + artifact SHA-256 (from `artifact` node attributes)
- Returns: `hit` (matches), `miss` (queried, no match), `not_queried` (no graph data), `stale` (snapshot expired)
- Provenance per match: `stix_id`, `indicator_name`, `indicator_type`, `indicator_value`, `artifact_id` (if artifact hash match)

### 13.3 Provider Lookups (Opt-In)

- **MalwareBazaar**: SHA-256 → family, tags, signature
- **URLhaus**: URL/domain/IPv4 → host status, blacklists, payloads
- **Cache**: Encrypted (AES-GCM), case-scoped, bound to context; expires → `stale`; disabled → `disabled` (never a miss)
- **Consent**: Required per lookup; audit event `INTEL_LOOKUP`

---

## 14. Reports, Packages, AI Briefs (Phase 13)

### 14.1 Versioned Report

- Schema `1.0`: case/artifact identity, engine outcomes, findings, graph, triage/opacity/coverage, package section
- `canonical_payload()` → `report_digest()` (SHA-256); export metadata excluded from digest
- Saved in `ReportRecord.payload`; re-verified on read; tampered payload refused

### 14.2 PDF

- ReportLab only (no HTML/browser engine)
- Analyst strings escaped/neutralized; bounds: 50 MiB, 50 pages, 200 findings
- Stored as derived artifact (`transform="report-pdf:1.0"`); integrity-checked before reuse

### 14.3 Evidence Package

- Deterministic ZIP (fixed 1980 timestamps): `report.json`, `report.pdf`, `artifacts/<sha256>`, `manifest.json`
- Manifest: package/report identity, case, analysis summary, per-artifact metadata, sorted inventory, manifest digest
- Self-verifies before storage; download re-verifies recorded package digest
- **Unsigned**: manifest `signed=false`/`signature=null`; verifier reports `signed=false`, `integrity_scope` statement

### 14.4 AI Brief (Read-Only)

- Context: persisted finding metadata + report summaries (bounded by count/bytes/chars)
- Claims must cite finding IDs; unknown/missing/classification-incompatible → rejected (`rejected_claims`)
- Status: `citation_resolved` (structural), `insufficient_evidence`, `rejected`
- Recommendations may cite findings but are not evidence
- Service only inserts `ai_briefs` + audit rows; **no update path to canonical data**

---

## 15. Future Evolution (Post-Phase 14)

| Evolution | Trigger | Approach |
|-----------|---------|----------|
| Kubernetes | Multi-host, HA, scaling | Helm charts; KEDA for worker autoscaling |
| Hosted Multi-tenant | Team/server deployment | Namespace isolation; RLS; Keycloak OIDC |
| Advanced Sandboxing | Dynamic analysis (Phase 8+) | gVisor/Firecracker for live capture |
| Plugin SDK | Custom engines, renderers (Phase 17) | WASM or subprocess protocol with contract |
| Backward Slice | AI brief call graph context | Separately gated capability (ADR-016) |
| Signed Packages | Supply chain attestation | Key lifecycle, trust roots, revocation (ADR-017) |

---

## 16. References

- `docs/architecture/ARCHITECTURE.md` — This document (baseline)
- `docs/architecture/PRODUCT_SCOPE.md` — Users, workflow, non-goals
- `docs/decisions/` — ADR-001 through ADR-023
- `docs/reports/PHASE-XX-REPORT.md` — Phase completion reports with executed evidence
- `docs/FEATURE_STATUS.md` — Honest implementation status per phase
- `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md` — Data classes C0–C4, consent, retention
- `docs/security/THREAT_MODEL.md` — Threat model
- `AGENTS.md` — Engineering invariants and phase operating rules
- `OPEN_SOURCE_TOOLS_AND_VERIFICATION.md` — Engines, licences, verification evidence
- `DROIDTRACE_USER_GUIDE.md` — Analyst workbench usage

---

*Document version: 1.0 | Phase 01–14 baseline | Based on ADR-001 through ADR-023*