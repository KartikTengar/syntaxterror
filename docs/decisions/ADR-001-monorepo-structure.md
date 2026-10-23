# ADR-001: Monorepo Structure for Frontend, Backend, Worker

**Status:** Accepted
**Date:** 2026-10-18
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 01 — Repository Structure

## Context

DroidTrace comprises three primary runtime components:
1. **Frontend** — Next.js/React/TypeScript analyst workbench
2. **Backend (API)** — FastAPI/Python REST API with PostgreSQL/Redis
3. **Analysis Worker** — Python processes running static/dynamic analysis engines

We need a repository structure that supports:
- Shared TypeScript/Python types and contracts (API schemas, evidence contracts)
- Atomic cross-component commits (API change + frontend update + worker adapter)
- Single CI pipeline with component-specific jobs
- Independent deployment artifacts (frontend build, backend container, worker container)
- Clear module boundaries to prevent tight coupling

## Decision

**Adopt a monorepo with the following structure:**

```
droidtrace/
├── frontend/           # Next.js app (port 3000)
│   ├── src/
│   ├── package.json
│   └── Dockerfile
├── backend/            # FastAPI app (port 8000)
│   ├── src/
│   ├── pyproject.toml
│   └── Dockerfile
├── worker/             # Analysis worker (Python)
│   ├── src/
│   ├── pyproject.toml
│   └── Dockerfile
├── shared/             # Shared contracts (generated/copied)
│   ├── api-contracts/  # OpenAPI JSON + TypeScript types
│   └── evidence-contracts/  # JSON Schema + Python/TS types
├── docs/               # All documentation (this directory)
├── infra/              # Docker Compose, Kubernetes, Terraform
│   ├── docker-compose.yml
│   └── docker-compose.override.yml.example
├── tests/              # Cross-component integration tests
├── .github/workflows/  # CI pipelines
├── pyproject.toml      # Root Python config (tools, shared deps)
├── package.json        # Root Node config (tools, shared deps)
├── turbo.json          # Turborepo config (optional, for caching)
└── README.md
```

**Key conventions:**
- Each component (`frontend/`, `backend/`, `worker/`) is independently buildable and testable
- `shared/` contains generated artifacts — never hand-edited; generated from backend OpenAPI and evidence contract sources
- Component-specific dependencies in component `pyproject.toml` / `package.json`; root only for tooling
- Docker Compose orchestrates all services for local development
- CI runs component tests in parallel; integration tests in sequence

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **Separate repos** (frontend, backend, worker) | Independent releases, clear ownership | Contract drift, cross-repo PRs, version sync pain, CI complexity | Rejected — high friction for tight API/evidence contract coupling |
| **Monorepo with Nx/Turborepo** | Built-in caching, affected commands | Added tooling complexity; overkill for 3 components | Deferred — adopt if build times become problematic |
| **Single Python package with frontend as subdir** | Simpler Python tooling | Frontend tooling (npm, Vite) doesn't integrate well | Rejected — frontend needs first-class Node tooling |

## Consequences

### Positive
- Single source of truth for API and evidence contracts
- Atomic changes across API/frontend/worker
- Simplified CI: one pipeline, component-scoped jobs
- Easier onboarding: one clone, one `docker compose up`

### Negative
- Larger repo size (mitigated: no binary artifacts in Git)
- Component build tools differ (npm vs pip/poetry/uv)
- Risk of accidental cross-component coupling (mitigated: code review, `shared/` as only contract boundary)

### Risks
- **Shared dependency drift**: If backend and worker share Python deps, version conflicts may arise. *Mitigation: Separate `pyproject.toml` per component; only shared contracts in `shared/`.*
- **Frontend/backend version skew in CI**: *Mitigation: CI builds all components from same commit; integration tests verify compatibility.*

## Validation

- [ ] Fresh clone → `docker compose up` → all services healthy
- [ ] `cd frontend && npm ci && npm run build` succeeds
- [ ] `cd backend && pip install -e . && pytest` succeeds
- [ ] `cd worker && pip install -e . && pytest` succeeds
- [ ] Cross-component type check: backend OpenAPI → TypeScript types → frontend compiles

## References

- Phase 01 plan: `PHASE-01-ARCHITECTURE_REPOSITORY_DEVEX.md`
- Phase 02 plan: `PHASE-02-CASES_ARTIFACT_STORE_PROVENANCE.md` (artifact store in worker)
- ADR-002: Technology Stack Selection
- ADR-003: Artifact Storage Abstraction
- ADR-004: Job Queue and Worker Isolation

---

*Decision recorded during Phase 00. Revisit if component count grows >5 or team structure changes.*