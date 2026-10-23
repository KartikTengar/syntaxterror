# DroidTrace Architecture

**Version:** 1.0
**Phase:** 01 — Architecture, Repository, Developer Experience
**Date:** 2026-10-18
**Status:** Baseline architecture per ADRs

---

## 1. Context Diagram

```mermaid
C4Context
    title System Context Diagram — DroidTrace

    Person(analyst, "Security Analyst", "Investigates suspicious Android applications")
    Person(forensics, "Forensics Examiner", "Preserves evidence chain of custody")
    Person(devsec, "AppSec Engineer", "Assesses first/third-party Android apps")

    System_Boundary(b0, "Analyst Workstation") {
        System(frontend, "Frontend (Next.js)", "Analyst workbench UI — cases, artifacts, findings, graph, reports")
    }

    System_Boundary(b1, "DroidTrace Platform (Local Docker Compose)") {
        System(api, "API (FastAPI)", "REST API — case/artifact/analysis management, auth, audit")
        SystemDb(db, "PostgreSQL 16", "Structured data — cases, artifacts, findings, graph, audit")
        SystemQueue(queue, "Redis 7", "Job queue, caching, rate limiting, worker coordination")
        System(store, "MinIO (S3-compatible)", "Artifact storage — originals, derived, raw engine outputs")
        System(worker, "Analysis Worker (Python)", "Isolated static analysis — Androguard, Quark, APKiD, custom")
    }

    System_Ext(ti, "Threat Intel Providers", "VirusTotal, Maltiverse, AlienVault — opt-in only")
    System_Ext(ai, "AI/LLM Providers", "Ollama (local), OpenAI, Anthropic — opt-in only")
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

    Rel(api, ti, "HTTPS (opt-in)", "Indicator enrichment — explicit consent")
    Rel(api, ai, "HTTPS (opt-in)", "AI brief generation — explicit consent")
    Rel(api, vuln, "HTTPS (opt-in)", "CVE lookup — explicit consent")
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
    Container(store, "MinIO", "S3 API", "Artifacts, raw outputs, manifests")

    Component(api_cases, "Cases API", "FastAPI Router", "CRUD cases, artifacts, analyses")
    Component(api_health, "Health API", "FastAPI Router", "Liveness, readiness, dependency checks")
    Component(api_auth, "Auth Module", "Python", "JWT/OIDC/API key validation (Phase 11)")
    Component(api_audit, "Audit Service", "Python", "Immutable event logging, hash chain")
    Component(api_config, "Config", "Pydantic Settings", "Env validation, secrets via _FILE")

    Component(worker_orch, "Orchestrator", "Python", "Job claim, state machine, resource limits")
    Component(worker_andro, "Androguard Adapter", "Python", "Manifest, DEX, resources → findings")
    Component(worker_apkid, "APKiD Adapter", "Python", "Packer/obfuscator detection → findings")
    Component(worker_quark, "Quark Adapter", "Python", "Behavioral rules, data flows → findings")
    Component(worker_cert, "Certificate Adapter", "Python", "Chain extraction, validation → findings")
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
    participant Store as MinIO
    participant DB as PostgreSQL

    Analyst->>Frontend: Upload APK
    Frontend->>API: POST /api/v1/artifacts (multipart)
    API->>Store: Stage upload (streaming, size limit)
    API->>Store: Commit (verify SHA-256, move to objects/)
    API->>DB: Create Artifact record (sha256, metadata)
    API->>DB: Create AnalysisRun (case_id, artifact_id)
    API->>Queue: LPUSH job for each engine (androguard, apkid, ...)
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

    Frontend->>API: GET /api/v1/analysis-runs/{id}/findings
    API->>DB: SELECT findings with evidence refs
    API-->>Frontend: Findings list
    Frontend->>Analyst: Render findings table, graph, score
```

---

## 4. Trust Zones

```mermaid
graph TB
    subgraph Z0["Zone 0: Trusted (API, Frontend, DB, Queue)"]
        direction TB
        API["API (FastAPI)"]
        FE["Frontend (Next.js)"]
        DB["PostgreSQL"]
        Q["Redis Queue"]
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
    API ---|Internal Net| Store["MinIO"]
    W -.->|Redis Protocol| Q
    W -.->|S3 API| Store
    W -.->|HTTPS (callback)| API

    API -.->|Opt-in, Consent| TI
    API -.->|Opt-in, Consent| AI
    API -.->|Opt-in, Consent| VULN

    classDef zone0 fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px;
    classDef zone1 fill:#fff3e0,stroke:#ef6c00,stroke-width:2px;
    classDef zone2 fill:#ffebee,stroke:#c62828,stroke-width:2px;
    class Z0,API,FE,DB,Q zone0;
    class Z1,W,E1,E2,E3,E4 zone1;
    class Z2,TI,AI,VULN zone2;
```

| Zone | Components | Network | Trust Level |
|------|------------|---------|-------------|
| **Zone 0** | API, Frontend, PostgreSQL, Redis, MinIO | Internal bridge (no gateway) | Trusted — authenticated, authorized, audited |
| **Zone 1** | Worker, Analysis Engines | `network_mode: none` (or internal, no gateway) | Semi-trusted — processes untrusted files, no egress, resource-limited |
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
| **API ↔ Worker** | Worker has no network to API; callback via signed URL or internal API only | ADR-004, ADR-007 |
| **Worker ↔ Internet** | `network_mode: none` — no DNS, no egress | ADR-007 |
| **Artifact Identity** | SHA-256 content-addressed; user filenames never used as paths | ADR-003 |
| **Secrets** | Docker secrets (`_FILE` suffix); never in env, logs, Git | ADR-007, ADR-008 |
| **Audit Trail** | Immutable append-only table with hash chain | ADR-006 |
| **AI Grounding** | Citations mandatory; no canonical data modification; local-first LLM | ADR-010 |

---

## 7. Deployment Topology (Phase 1 — Local)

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
│  │  │PostgreSQL│  │  Redis  │  │      MinIO          │  │   │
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
- Worker: `network_mode: "none"` (or internal only)

---

## 8. API Conventions

| Convention | Standard |
|------------|----------|
| Versioning | URL prefix `/api/v1/`; OpenAPI spec at `/api/v1/openapi.json` |
| Errors | RFC 7807 Problem Details: `{type, title, status, detail, instance}` |
| Pagination | Cursor-based: `?cursor=&limit=`; response: `{items, next_cursor, has_more}` |
| Filtering | `?field=value&field__in=a,b&field__gte=10` |
| Sorting | `?sort=created_at:desc,name:asc` |
| Request IDs | `X-Request-ID` header (generated if missing); logged, returned |
| Timestamps | ISO 8601 UTC: `2026-10-18T12:34:56.789Z` |
| UUIDs | UUID v7 (timestamp-ordered) for all IDs |
| Health | `/health` (liveness), `/health/ready` (readiness) |

---

## 9. Non-Functional Architecture Decisions

| Concern | Decision | ADR |
|---------|----------|-----|
| Monorepo vs Multi-repo | Monorepo with `frontend/`, `backend/`, `worker/`, `shared/`, `infra/` | ADR-001 |
| Stack | Next.js/FastAPI/PostgreSQL/Redis/MinIO/Docker Compose | ADR-002 |
| Artifact Storage | Interface-first; local FS + MinIO adapters; content-addressed | ADR-003 |
| Job Queue | Redis + custom Lua state machine; no Celery/Temporal (Phase 1–3) | ADR-004 |
| Evidence Contract | Versioned JSON Schema v1.0; loss-aware coverage; raw output refs | ADR-005 |
| Auth | Local-mode (no auth) → pluggable OIDC/mTLS/API keys (Phase 11) | ADR-006 |
| Network | Zero egress default; opt-in per external call | ADR-007 |
| Deployment | Docker Compose local workstation primary; air-gap capable | ADR-008 |
| Static vs Dynamic | Static always/deterministic; Dynamic opt-in replay-first | ADR-009 |
| AI Grounding | Evidence citations mandatory; no canonical modification; local-first | ADR-010 |

---

## 10. Future Evolution (Post-Phase 1)

| Evolution | Trigger | Approach |
|-----------|---------|----------|
| Kubernetes | Multi-host, HA, scaling | Helm charts; KEDA for worker autoscaling |
| Hosted Multi-tenant | Team/server deployment | Namespace isolation; RLS; Keycloak OIDC |
| Advanced Sandboxing | Dynamic analysis (Phase 8+) | gVisor/Firecracker for live capture |
| Plugin SDK | Custom engines, renderers (Phase 17) | WASM or subprocess protocol with contract |

---

*Document version: 1.0 | Phase 01 deliverable | Based on ADR-001 through ADR-010*