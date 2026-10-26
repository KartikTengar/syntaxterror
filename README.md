# DroidTrace

**AI-assisted Android application security and forensic analysis platform** (PS-02).

DroidTrace accepts Android application packages (APK), preserves originals immutably, runs isolated static/dynamic analysis engines, and presents evidence-grounded findings, investigation graphs, and explainable triage scores in an analyst workbench — with a local-first, zero-egress-by-default privacy posture.

## Repository layout

| Directory | Purpose |
|-----------|---------|
| `frontend/` | Next.js 16 / React 18 / TypeScript analyst workbench |
| `backend/` | FastAPI (Python 3.11+) REST API |
| `worker/` | Isolated analysis worker (Androguard, APKiD, Quark, custom rules) |
| `shared/` | Generated API/evidence contracts (never hand-edited) |
| `infra/` | Docker Compose, secrets templates, environment examples |
| `docs/` | Architecture, ADRs, requirements traceability, security policy |
| `tests/` | Cross-component integration tests |

## Quick start

```bash
cd infra
cp .env.example .env          # adjust if needed
# secrets are generated on first launch by Docker Compose secrets; see docs/DEVELOPMENT.md
# The MinIO product image is no longer publicly pullable, so use the verified
# S3-compatible fallback for a local stack (see ADR-003 and the overlay header):
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build
```

> The production path in `docker-compose.yml` uses MinIO. Its product image
> cannot be pulled from Docker Hub or quay in this environment, so that path
> remains **unverified**; `docker-compose.s3-fallback.yml` uses the verified
> RustFS S3-compatible server with the same API contract.

- Frontend: http://localhost:3000
- API health: http://localhost:8000/health
- API docs (dev): http://localhost:8000/docs

Full setup, testing, and troubleshooting: [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md).

## Documentation map

- [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) — system context, components, trust zones
- [`docs/architecture/PRODUCT_SCOPE.md`](docs/architecture/PRODUCT_SCOPE.md) — users, workflow, non-goals
- [`docs/architecture/DROIDTRACE_ARCHITECTURE.md`](docs/architecture/DROIDTRACE_ARCHITECTURE.md) — expanded system architecture, data flow, stack rationale, trust zones and limitations
- [`docs/user-guides/DROIDTRACE_USER_GUIDE.md`](docs/user-guides/DROIDTRACE_USER_GUIDE.md) — end-to-end user workflows and troubleshooting
- [`docs/engineering/OPEN_SOURCE_TOOLS_AND_VERIFICATION.md`](docs/engineering/OPEN_SOURCE_TOOLS_AND_VERIFICATION.md) — integrated open-source engines, license notes and verification evidence
- [`docs/requirements/PS02_TRACEABILITY.md`](docs/requirements/PS02_TRACEABILITY.md) — requirement traceability matrix
- [`docs/decisions/`](docs/decisions/) — architecture decision records (ADR-001…ADR-010)
- [`docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md`](docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md) — data classes, consent, retention
- [`docs/FEATURE_STATUS.md`](docs/FEATURE_STATUS.md) — honest implementation status per phase
- [`docs/reports/`](docs/reports/) — phase completion reports with verification evidence
- [`AGENTS.md`](AGENTS.md) — engineering invariants and phase operating rules

## Security posture

- Original artifacts are immutable; analysis runs on derived copies only.
- Workers have no network egress and never receive the Docker socket.
- Uploaded APKs are never executed in the API process.
- External services (threat intel, AI, vulnerability DBs) are opt-in per operation with explicit consent.
- See [`docs/decisions/ADR-007-external-network-policy.md`](docs/decisions/ADR-007-external-network-policy.md).

## License

MIT (see `pyproject.toml` classifiers; final license file pending PS-02 submission requirements).