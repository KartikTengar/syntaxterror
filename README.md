# DroidTrace

**AI-assisted Android application security and forensic analysis platform** (PS-02)

[![Phase Status](https://img.shields.io/badge/Phase-00--14%20complete-brightgreen)]()
[![License](https://img.shields.io/badge/License-MIT-blue)]()
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)]()
[![Node](https://img.shields.io/badge/Node-20%2B-green)]()
[![Docker](https://img.shields.io/badge/Docker-Compose%20v2-blue)]()

---

## Overview

DroidTrace accepts Android application packages (APKs), **preserves originals immutably**, runs **isolated static/dynamic analysis engines**, and presents **evidence-grounded findings**, investigation graphs, and **explainable triage scores** in an analyst workbench — with a **local-first, zero-egress-by-default** privacy posture.

### Key Principles

| Principle | Implementation |
|-----------|----------------|
| **Evidence integrity** | SHA-256 on ingest → verified on commit → re-verified on read; originals never overwritten |
| **Worker isolation** | `network_mode: none`, `cap_drop: ALL`, no Docker socket, read-only rootfs |
| **Honest states** | No "clean" results — `FAILED`, `PARTIAL`, `SKIPPED`, `NOT_APPLICABLE` are first-class |
| **Opt-in external calls** | Threat intel, AI, vuln DBs require **explicit per-operation consent** |
| **Local-first** | Zero network egress by default; local Ollama for AI; air-gap capable |

---

## Quick Start

### Prerequisites

| Tool | Version |
|------|---------|
| Docker Engine | 24+ |
| Docker Compose | v2+ (plugin) |
| Git | 2.40+ |

**Minimum host resources**: 8 GB RAM, 20 GB free disk

### Launch

```bash
# 1. Clone and enter
git clone <repository-url>
cd droidtrace

# 2. Generate secrets (first time only; idempotent)
scripts/generate-secrets.sh

# 3. Launch stack (uses verified RustFS S3 fallback — MinIO image not publicly pullable)
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build --wait

# 4. Verify
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml ps
# All services should show "healthy" (worker shows "running" — no HTTP healthcheck yet)

curl http://localhost:8000/health/live   # {"status":"alive"}
curl http://localhost:8000/health/ready  # {"status":"ready"}
curl http://localhost:8000/api/v1/health # {"status":"ok","services":{...}}
open http://localhost:3000               # Frontend loads
```

### Access Points

| Service | URL | Purpose |
|---------|-----|---------|
| **Frontend (Analyst Workbench)** | http://localhost:3000 | Cases, artifacts, findings, graph, reports |
| **API** | http://localhost:8000 | REST API |
| **API Docs (dev)** | http://localhost:8000/docs | OpenAPI/Swagger UI |
| **API Health** | http://localhost:8000/health | Liveness/readiness |
| **MinIO Console** | http://localhost:9001 | Object browser (with MinIO; disabled with RustFS) |

---

## Repository Layout

```
droidtrace/
├── frontend/                 # Next.js 16 / React 18 / TypeScript analyst workbench
├── backend/                  # FastAPI (Python 3.11+) REST API
├── worker/                   # Isolated analysis worker (Androguard, APKiD, Quark)
├── shared/                   # Generated contracts only (never hand-edited)
│   ├── api-contracts/        # OpenAPI + TypeScript types
│   └── evidence-contracts/   # JSON Schema + Python/TS types (v1.0)
├── infra/                    # Docker Compose, secrets, environment examples
├── docs/                     # Architecture, ADRs, requirements, security, reports
│   ├── architecture/         # ARCHITECTURE.md, PRODUCT_SCOPE.md
│   ├── decisions/            # ADR-001 through ADR-023
│   ├── reports/              # Phase completion reports with executed evidence
│   ├── security/             # Threat model, data classification, audit catalogue
│   └── testing/              # Phase 15 protocols
├── tests/                    # Cross-component integration tests
├── DroidTrace_Detailed_Phase_Plans/  # Phase plans and checklists
├── OPEN_SOURCE_TOOLS_AND_VERIFICATION.md  # Engines, licences, verification
├── DROIDTRACE_ARCHITECTURE.md            # System context, components, data flows
├── DROIDTRACE_USER_GUIDE.md              # Analyst workbench usage guide
├── THIRD_PARTY_NOTICES.md                # Third-party licences and integration
├── AGENTS.md                 # Engineering invariants (for contributors)
└── README.md                 # This file
```

---

## Architecture Snapshot

### Trust Zones

```
┌─────────────────────────────────────────────────────────────┐
│  Zone 0: Trusted (API, Frontend, PostgreSQL, Redis, MinIO) │
│  Internal bridge network — no gateway                       │
├─────────────────────────────────────────────────────────────┤
│  Zone 1: Semi-Trusted (Worker + Engines)                    │
│  network_mode: "none" — no DNS, no egress                   │
├─────────────────────────────────────────────────────────────┤
│  Zone 2: Untrusted/External (TI, AI, Vuln DBs)             │
│  Internet — opt-in only, explicit consent per call          │
└─────────────────────────────────────────────────────────────┘
```

### Core Components

| Component | Technology | Role |
|-----------|------------|------|
| **Frontend** | Next.js 16, React 18, TypeScript, Tailwind, Radix UI | Analyst workbench |
| **API** | FastAPI 0.110+, Python 3.11+, SQLAlchemy 2.0 async | REST API, auth, audit |
| **Worker** | Python 3.11+, subprocess orchestration | Static analysis execution |
| **Database** | PostgreSQL 16 | Cases, artifacts, findings, graph, audit |
| **Queue/Cache** | Redis 7 | Job queue, locks, rate limiting |
| **Storage** | MinIO / RustFS (S3-compatible) | Artifacts, raw outputs, manifests |

### Integrated Engines (Phase 04 — Verified)

| Engine | Version | Licence | Integration |
|--------|---------|---------|-------------|
| **Androguard** | 3.3.5 | Apache-2.0 | Library via runner program (`/app/engines/droidtrace-androguard`) |
| **APKiD** | 2.1.3 | GPL-3.0 (or commercial) | Executable wrapper (`/app/engines/apkid`) |
| **Quark Engine** | 26.10.1 | GPL-3.0 | Isolated venv (`/app/engines/quark-venv`) with vendored 280 rules |

> **Verified live**: All three engines executed end-to-end against synthetic APK, producing findings with preserved raw reports and stable fingerprints.

---

## Phase Status (2026-10-26)

| Phase | Scope | Status | Evidence |
|-------|-------|--------|----------|
| **00** | Requirements & Scope | ✅ COMPLETE | Traceability matrix, ADRs, data classification |
| **01** | Architecture, Repo, DevEx | ✅ COMPLETE | Docker Compose stack healthy; CI passes |
| **02** | Cases, Artifact Store, Provenance | ✅ COMPLETE | Content-addressed storage, detached manifests |
| **03** | Safe Analysis Orchestration | ✅ COMPLETE | Redis queue, worker state machine, honest statuses |
| **04** | Evidence Contract & Engine Adapters | ✅ COMPLETE | v1.0 contract, 3 real engines, re-normalization |
| **05** | Static Manifest, Resource, Bytecode | ✅ COMPLETE | Detectors with findings, coverage tracking |
| **06** | Certificates, SCA, SBOM, Vuln Matching | ✅ PASS (limited) | Supervised runners, integrated registries |
| **07** | Evasion, ZIP, Nested, Native | ✅ PASS (limited) | Normalizers, registries, live jobs |
| **08** | Dynamic Evidence, Replay, Capture | ⚠️ PARTIAL | Replay works; live capture not verified |
| **09** | Graph, Indicators, Comparison | ✅ COMPLETE | Evidence graph, correlations, case comparison |
| **10** | Scoring, Opacity, Coverage | ✅ COMPLETE | Three separate values, never merged |
| **11** | API Workflow, Access Control | ✅ COMPLETE | Case ownership, roles, API keys |
| **12** | Frontend Analyst Workbench | ✅ COMPLETE | 13 honest states, real API-backed screens |
| **13** | Reports, Evidence Package, AI Brief | ✅ COMPLETE | Local Ollama verified; human review 6/7 agreement |
| **14** | Threat Intelligence, Data Lifecycle | ✅ COMPLETE | Live MalwareBazaar/URLhaus; YARA packs; retention |
| **15–20** | Advanced phases | ✅ PASS (limited) | Closed under accepted exceptions X-01…X-20 |

> **Phase 08** remains PARTIAL: live ADB/Frida capture not executed (project rule forbids marking green on synthetic/replay evidence alone). See `docs/reports/PHASE-08-REPORT.md`.

---

## Core Workflows (Analyst Perspective)

### 1. Create Case → Upload APK → Analyze

```bash
# Via UI: http://localhost:3000 → Cases → New Case → Artifacts → Upload → Analysis → Start
# Via API:
curl -X POST http://localhost:8000/api/v1/cases -H "X-API-Key: $KEY" -d '{"name":"My Case"}'
curl -X POST "http://localhost:8000/api/v1/artifacts/upload?case_id=$CASE_ID" -H "X-API-Key: $KEY" -F "file=@app.apk"
curl -X POST http://localhost:8000/api/v1/analysis/jobs -H "X-API-Key: $KEY" -d '{"case_id":"...","artifact_id":"...","engines":[{"engine":"androguard"},{"engine":"apkid"},{"engine":"quark"}]}'
```

### 2. Explore Findings → Record Dispositions

- **Findings tab**: Filter by engine/severity; click for detail (evidence, location, remediation)
- **Disposition**: `accepted` / `rejected` / `investigating` — **requires justification**; finding never rewritten

### 3. Coverage & Graph

- **Coverage tab**: Triage priority, opacity (gaps), coverage (surface analyzed) — three separate values
- **Graph tab**: Immutable evidence graph from terminal run; filter relationships; click edges for evidence

### 4. Threat Intelligence Matching (Phase 14)

```bash
# Import STIX snapshot (admin)
curl -X POST http://localhost:8000/api/v1/intel/snapshots/import -H "X-API-Key: $ADMIN_KEY" -F "file=@intel.json" -F "name=Feed" -F "source=vendor" -F "source_version=1.0" -F "license=proprietary" -F "redistribution_notes=internal" -F "activate=true"

# Match case against active snapshot
curl -H "X-API-Key: $KEY" http://localhost:8000/api/v1/cases/$CASE_ID/intel/matches
# → { "status": "hit", "matches": [{ "indicator_value": "...", "indicator_type": "url", "stix_id": "...", "artifact_id": "..." }], "snapshot": {...} }

# Provider lookup (opt-in, consent required)
curl -X POST http://localhost:8000/api/v1/cases/$CASE_ID/intel/lookup -H "X-API-Key: $KEY" -d '{"provider":"malwarebazaar","query_type":"sha256","value":"...","consent":true,"consent_reference":"ticket-123"}'
```

### 5. Reports & Evidence Packages (Phase 13)

```bash
# Generate report from terminal analysis run
curl -X POST http://localhost:8000/api/v1/cases/$CASE_ID/generate -H "X-API-Key: $KEY" -d '{"analysis_run_id":"..."}'

# Download PDF (ReportLab, bounded: 50MB/50pages/200findings)
curl -H "X-API-Key: $KEY" http://localhost:8000/api/v1/cases/$CASE_ID/reports/$REPORT_ID/pdf -o report.pdf

# Create portable evidence package (ZIP: report.json, report.pdf, artifacts/, manifest.json)
curl -X POST http://localhost:8000/api/v1/cases/$CASE_ID/reports/$REPORT_ID/package -H "X-API-Key: $KEY"

# Verify package offline (no DB/network needed)
python -m droidtrace.tools.verify_package package.zip
# Exit: 0=verified, 1=failed, 2=unreadable
```

### 6. AI Brief (Phase 13, Opt-In)

- **Local Ollama** (default): `qwen2.5:0.5b` on private bridge, cloud disabled
- **External**: Requires `EXTERNAL_CALLS_ENABLED=true`, `AI_EXTERNAL_PROVIDER_ENABLED=true`, per-request consent
- **Safety**: Citations mandatory (`citation_resolved` ≠ supported); rejected claims auditable; **AI cannot modify canonical data**

---

## Documentation Map

| Document | Purpose |
|----------|---------|
| **DROIDTRACE_USER_GUIDE.md** | Complete analyst workbench usage (this is your manual) |
| **DROIDTRACE_ARCHITECTURE.md** | System context, components, trust zones, data flows, ADRs |
| **OPEN_SOURCE_TOOLS_AND_VERIFICATION.md** | Engines, licences, verification evidence, compliance |
| **docs/DEVELOPMENT.md** | Local dev, testing, troubleshooting, quality gates |
| **docs/FEATURE_STATUS.md** | Honest per-phase implementation status |
| **docs/reports/PHASE-XX-REPORT.md** | Phase completion with executed commands/outputs |
| **docs/decisions/ADR-XXX.md** | Architecture Decision Records (001–023) |
| **docs/api/api-reference.md** | Complete API reference with authorization policies |
| **docs/frontend/PAGES.md** | Every workbench screen, endpoints, operations |
| **docs/security/** | Threat model, data classification (C0–C4), audit catalogue |
| **AGENTS.md** | Engineering invariants and phase operating rules (contributors) |

---

## Security Posture

- **Original APKs immutable** — analysis runs on derived copies only
- **Worker isolation** — no network egress, no Docker socket, resource-limited containers
- **No APK execution in API** — engines run in worker via `subprocess.run(args_list, timeout, capture_output=True)`
- **Secrets in Docker secrets** (`_FILE` suffix) — never in env, logs, Git
- **External calls opt-in** — explicit consent per operation with audit trail
- **AI grounding** — citations mandatory; `citation_resolved` structural, not semantic; no canonical mutation

See `docs/security/THREAT_MODEL.md`, `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md`, `docs/decisions/ADR-007.md`.

---

## Testing & Quality Gates

```bash
# Full CI simulation (from repo root)
npm run ci
# Frontend: lint, typecheck, test, format, contract check, contrast check, build (egress-free)
# Backend: ruff, ruff-format, strict mypy, pytest (89% coverage gate), Alembic round-trip
# Worker: ruff, ruff-format, mypy (debt), pytest (39% coverage — informational)

# Component-specific
cd frontend && npm run test && npm run typecheck && npm run lint
cd backend && uv run pytest -v --tb=short && uv run ruff check src tests
cd worker && uv run pytest -v --tb=short && uv run ruff check src tests

# Integration (requires running stack)
pytest tests/integration -v

# Phase 15 quality/benchmark (synthetic corpus, no real malware)
PYTHONPATH=tests:shared/evidence-contracts/python:worker/src worker/.venv/bin/python -m tests.quality.benchmark --iterations 3
```

---

## Configuration

### Environment Variables (`.env` — gitignored)

| Variable | Purpose | Default |
|----------|---------|---------|
| `API_KEYS` | `name:key,name:key` for API key auth | (local mode if empty) |
| `API_KEY_ROLES` | `name=role,role` (admin/analyst/viewer/automation) | `analyst` default |
| `WORKER_API_TOKEN` | Internal worker↔API auth | Required for worker |
| `INTEL_CACHE_ENCRYPTION_KEY` | Base64 32-byte key for provider cache encryption | Required for Phase 14 |
| `EXTERNAL_CALLS_ENABLED` | Enable threat intel/AI external calls | `false` |
| `THREAT_INTEL_ENABLED` | Enable Phase 14 features | `false` |
| `AI_BRIEF_ENABLED` | Enable AI brief generation | `false` |
| `AI_PROVIDER` | `ollama` or `openai_compatible` | `ollama` |
| `AI_PROVIDER_BASE_URL` | Provider endpoint (e.g., `http://ollama:11434`) | Required if AI enabled |
| `DESTRUCTIVE_OPERATIONS_ENABLED` | Allow hard delete, backup restore | `false` |

See `infra/.env.example` for complete list with descriptions.

---

## Verification Evidence

All acceptance criteria are backed by **executed commands and actual outputs** recorded in phase reports:

- **Phase 04**: `python scripts/live_phase04_check.py` — 3 engines, 21 findings, re-normalization verified
- **Phase 13**: Local Ollama `qwen2.5:0.5b` health/brief/assessment passed; 8-record human review (6/7 agreement)
- **Phase 14**: Live MalwareBazaar/URLhaus queries with fixed endpoints, consent, encrypted cache
- **Worker isolation**: `CapEff: 0000000000000000`, `NoNewPrivs: 1`, no `/var/run/docker.sock`

> **UNVERIFIED in this environment**: GitHub Actions CI, MinIO product image (RustFS fallback used), real malware samples, hosted multi-tenant deployment.

---

## Licence

**MIT** for DroidTrace source code.

Third-party components have their own licences (see `THIRD_PARTY_NOTICES.md`):

| Component | Licence | Note |
|-----------|---------|------|
| Androguard | Apache-2.0 | ✅ Clear |
| APKiD | GPL-3.0 (or commercial) | ⚠️ Copyleft — distribution obligations open |
| Quark Engine | GPL-3.0 | ⚠️ Copyleft — isolated venv |
| Quark Rules | No upstream licence | ⚠️ Ambiguity recorded |
| MinIO | AGPL-3.0 | Using RustFS (Apache-2.0) fallback for local |

> The copyleft engines are invoked as **separate programs** (subprocess); DroidTrace does not link their code. On a common GPL reading this is "mere aggregation", but distribution of the worker image must still reproduce GPL text and offer source. This is a product decision (see `THIRD_PARTY_NOTICES.md` §4).

---

## Contributing

See `AGENTS.md` for engineering invariants, security rules, and phase operating instructions.

**Key rules**:
- No secrets in Git (`.env` gitignored)
- No binary artifacts in Git
- Small, reviewable commits with conventional messages
- Tests must actually pass (claim only what ran)
- No mock data in production paths
- One phase at a time; never skip prerequisites

---

## Support & Links

- **Issues**: GitHub Issues (when public)
- **Architecture**: `DROIDTRACE_ARCHITECTURE.md` + `docs/decisions/`
- **User Guide**: `DROIDTRACE_USER_GUIDE.md`
- **Verification**: `OPEN_SOURCE_TOOLS_AND_VERIFICATION.md` + `docs/reports/`
- **API Reference**: `docs/api/api-reference.md` + `/api/v1/openapi.json` (dev)

---

## Disclaimer

> DroidTrace is a **forensic analysis platform**, not an antivirus. It presents **evidence-grounded observations** for **analyst judgment** — the triage score is a **priority signal**, not a calibrated malware probability. Findings carry explicit classifications (`observed`/`inferred`/`heuristic`/`ai_interpretation`) and strength (`confirmed`/`corroborated`/`single_source`/`weak`/`unknown`). Always verify critical findings independently.

---

*DroidTrace — Local-first, evidence-grounded, analyst-centric Android security analysis*  
**Version**: 0.0.0 (Phase 00–14 complete) | **License**: MIT | **PS-02**