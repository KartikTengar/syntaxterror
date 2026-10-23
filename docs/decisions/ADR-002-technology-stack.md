# ADR-002: Core Technology Stack Selection

**Status:** Accepted
**Date:** 2026-10-18
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 01 — Technology Stack

## Context

DroidTrace requires a stack that supports:
- **Frontend**: Complex forensic workbench with graphs, tables, tree views, real-time job status
- **Backend**: Async API, PostgreSQL, Redis, file upload streaming, background job orchestration
- **Worker**: CPU/memory-intensive static analysis, subprocess isolation, multiple engine integration
- **Local-first deployment**: Docker Compose, no cloud dependencies
- **Type safety**: End-to-end TypeScript ↔ Python contract validation
- **Security**: No `shell=True`, subprocess sandboxing, resource limits

## Decision

| Layer | Technology | Version Pinning Strategy |
|-------|------------|--------------------------|
| **Frontend Framework** | Next.js 16.4.2 (App Router) | Exact version in `package.json`; lockfile committed; see ADR-020 |
| **UI Library** | React 18 + TypeScript 5 | Exact versions; React 18 is deprecated on Next.js 16 and must be upgraded before Next.js 17 |
| **Styling** | Tailwind CSS 3 + Headless UI / Radix UI | Exact versions; Tailwind is a build-time dependency |
| **State Management** | TanStack Query (React Query) + Zustand | Exact versions |
| **Graph Visualization** | Cytoscape.js / React Flow (evaluate in P09) | Deferred to P09 |
| **Charts** | Recharts / Tremor | Exact versions |
| **PDF Generation** | @react-pdf/renderer (client) + WeasyPrint (server) | Exact versions |
| **Backend Framework** | FastAPI 0.110+ (Python 3.11+) | Exact version in `pyproject.toml`; lockfile via `uv`/`pip-tools` |
| **Async ORM** | SQLAlchemy 2.0 (async) + Alembic | Exact versions |
| **Database** | PostgreSQL 16 | Version pinned in Docker Compose; PGVector for future embeddings |
| **Queue/Cache** | Redis 7 + BullMQ (Node) or Redis Queue (Python) — evaluate | Exact version in Compose; client lib pinned |
| **Worker Orchestration** | Custom state machine + Redis locks (Phase 3) | No external workflow engine (Temporal/Celery) until proven needed |
| **Artifact Storage** | Local FS (Phase 2) → S3-compatible adapter (MinIO for local) | Interface-first; MinIO in Compose for parity |
| **Static Analysis Engines** | Androguard, Quark Engine, APKiD, YARA | Pinned via `pip` constraints; compatibility tested in P01 |
| **Dynamic Analysis** | Frida (trace generation), custom replay parser | Frida not in worker container; traces imported |
| **Containerization** | Docker / Docker Compose v2 | Base images pinned (e.g., `python:3.11-slim`, `node:20-alpine`) |
| **CI/CD** | GitHub Actions | Reusable workflows; `act` for local testing |
| **Linting/Format** | Ruff (Python), ESLint + Prettier (TypeScript) | Config in repo; CI enforces |
| **Type Checking** | mypy (Python), tsc --noEmit (TypeScript) | CI enforces |
| **Testing** | pytest (Python), Vitest + Playwright (Frontend) | CI runs all; coverage thresholds |

## Alternatives Considered

| Layer | Alternative | Reason for Rejection |
|-------|-------------|---------------------|
| Frontend | Vue 3 / Svelte | Team expertise in React; Next.js ecosystem for auth/SSR |
| Backend | Django REST Framework, Node/Express | FastAPI: async native, OpenAPI auto-gen, Pydantic validation, Python engine ecosystem |
| Queue | Celery, Temporal, Kafka | Overhead for Phase 1–3; Redis + custom state machine sufficient; revisit at scale |
| Worker Isolation | gVisor, Kata Containers, Firecracker | Phase 3: subprocess + resource limits + no network; evaluate sandboxing in P08 |
| Database | SQLite (dev), MongoDB | PostgreSQL required for JSONB, advisory locks, audit triggers, production parity |
| PDF | ReportLab, WeasyPrint only | Hybrid: client preview (React-PDF), server authoritative (WeasyPrint) |

## Consequences

### Positive
- **Python-first for analysis**: Direct access to Androguard, Quark, APKiD, YARA, Frida Python bindings
- **TypeScript-first for UI**: Type-safe API consumption via generated clients
- **OpenAPI contract**: Single source of truth for API schemas
- **Local parity**: MinIO + PostgreSQL + Redis in Compose matches production topology
- **No vendor lock-in**: All OSS, self-hostable, air-gap compatible

### Negative
- **Two language ecosystems**: Python (backend/worker) + TypeScript (frontend) — requires contract sync discipline
- **Engine dependency conflicts**: Androguard/Quark/APKiD may have conflicting deps — *isolate per-engine in worker subprocesses*
- **Frida not in worker**: Dynamic traces generated externally, imported — adds workflow step but preserves isolation

### Risks
- **Engine version compatibility**: Androguard 3.x vs Quark Engine deps — *P01 task: clean-install test matrix*
- **Redis Queue vs BullMQ**: Choose one for consistency — *P01 spike: evaluate both with worker prototype*
- **PDF fidelity**: React-PDF (client) ≠ WeasyPrint (server) — *define authoritative renderer (server); client preview only*

## Validation

- [ ] `docker compose build` — all images build without version conflicts
- [ ] `cd backend && pip-compile --generate-hashes` — lockfile generates cleanly
- [ ] `cd frontend && npm ci` — lockfile clean; no audit high/critical
- [ ] Engine import test: `python -c "import androguard; import quark; import apkid"` in worker container
- [ ] OpenAPI spec generated from FastAPI → TypeScript client compiles in frontend

## References

- Phase 01 plan: `PHASE-01-ARCHITECTURE_REPOSITORY_DEVEX.md` §3
- Phase 04 plan: `PHASE-04-EVIDENCE_CONTRACT_ENGINE_ADAPTERS.md` (engine adapters)
- ADR-001: Monorepo Structure
- ADR-004: Job Queue and Worker Isolation

---

*Decision recorded during Phase 00. Revisit engine versions in P01 after compatibility testing. Revisit queue choice after P03 prototype.*