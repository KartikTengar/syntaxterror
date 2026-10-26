# DroidTrace — OpenCode Agent Instructions

This file contains immutable instructions for OpenCode agents working on the DroidTrace project. These rules are non-negotiable and apply to all phases.

---

## 1. Security Invariants (Non-Negotiable)

### 1.1 Evidence Integrity
- **Preserve raw evidence**: Original APKs, extracted files, engine outputs are immutable. Never overwrite.
- **Derived artifacts only**: All analysis operates on copies. Track parent → child with transform metadata.
- **Cryptographic verification**: SHA-256 computed on ingest, verified on commit, re-verified on read.
- **Detached manifests**: Every case export includes manifest with all object digests.

### 1.2 Isolation & Sandboxing
- **Worker isolation**: Analysis workers run in containers with:
  - `network_mode: "none"` (no network egress)
  - `--cpus`, `--memory`, `--pids-limit` enforced
  - Read-only root filesystem, tmpfs for `/tmp`
  - **No Docker socket access** — workers cannot spawn containers
- **API process safety**: Uploaded APKs **never executed** in API process. No `shell=True` with user input.
- **Subprocess safety**: Engine execution via `subprocess.run(args_list, timeout=..., capture_output=True)` only.

### 1.3 Privacy & Data Handling
- **Local-first**: Zero network egress by default (ADR-007).
- **Explicit consent**: Every external call (TI, AI, vuln DB) requires per-operation user consent.
- **No secrets in logs**: Structured logging redacts Authorization, API keys, file paths, passwords.
- **No secrets in Git**: `.env` gitignored; `.env.example` with placeholders only.
- **Data classification**: C0-PUBLIC through C4-RESTRICTED (see `docs/security/DATA_CLASSIFICATION_AND_PRIVACY.md`).

### 1.4 Honest State Representation
- **No "clean" results**: Engine failure = `FAILED` status, not "clean".
- **Distinct states**: `UNKNOWN`, `PARTIAL`, `SKIPPED`, `FAILED`, `NOT_APPLICABLE` are first-class.
- **Opacity & coverage**: Triage score accompanied by opacity (gaps) and coverage (analyzed surface).
- **AI grounding**: AI briefs cite evidence IDs; never modify canonical findings or scores (ADR-010).

---

## 2. Repository-First Rules

### 2.1 Code Organization
- **Monorepo structure** (ADR-001):
  ```
  frontend/     # Next.js/React/TypeScript
  backend/      # FastAPI/Python
  worker/       # Analysis worker/Python
  shared/       # Generated contracts only (never hand-edited)
  infra/        # Docker Compose, K8s, Terraform
  docs/         # All documentation
  tests/        # Cross-component integration tests
  ```
- **Component independence**: Each component has own `package.json` / `pyproject.toml`, Dockerfile, tests.
- **Shared contracts**: `shared/api-contracts/` (OpenAPI + TS types), `shared/evidence-contracts/` (JSON Schema + Python/TS types).

### 2.2 Git Hygiene
- **No secrets committed**: Ever. Use `.env` (gitignored) or Docker secrets.
- **No binary artifacts**: No APKs, test samples, model weights in Git.
- **Meaningful commits**: Small, reviewable changes with conventional commit messages.
- **Protected branches**: `main` requires PR review + CI pass.

### 2.3 Documentation as Code
- **ADRs for decisions**: All architectural decisions recorded in `docs/decisions/ADR-XXX.md`.
- **Traceability**: Requirements → subsystem → evidence → test (see `docs/requirements/PS02_TRACEABILITY.md`).
- **Feature status**: `docs/FEATURE_STATUS.md` updated per phase; never mark complete without evidence.

---

## 3. Testing Requirements

### 3.1 Test Categories
| Category | Command | Coverage Target |
|----------|---------|-----------------|
| Unit (Python) | `pytest backend worker` | ≥80% |
| Unit (Frontend) | `npm run test:frontend` | ≥70% |
| Integration | `pytest tests/integration` | Critical paths |
| Contract | `pytest tests/contract` | All API schemas |
| E2E (Frontend) | `npm run test:e2e` | Core workflows |

### 3.2 Test Quality Rules
- **Every detector**: Positive, negative, and edge-case fixtures + documented limitations.
- **Every API route**: Request/response/error/auth tests.
- **Every UI control**: Connects to real action or explicitly disabled with reason.
- **No mock data masquerading as real**: Test fixtures clearly labeled; no fake metrics.
- **Claim only what ran**: "Tests passed" only if command actually executed successfully.

### 3.3 Deterministic Testing
- **Version locking**: Engine versions, rule versions, config digests pinned per test run.
- **Reproducible fixtures**: Synthetic test APKs generated in CI, not downloaded.
- **Isolated test DB**: Separate test database per test run (transaction rollback or tmp DB).

---

## 4. Phase-by-Phase Operating Instructions

### Phase 00: Requirements & Scope ✅ COMPLETE
- Deliverables: Traceability matrix, product scope, ADRs, data classification, glossary.
- **Blocker**: OQ-001 (official PS-02 full statement) — UNRESOLVED.

### Phase 01: Architecture, Repository, DevEx ✅ COMPLETE
- **Goal**: Reproducible dev environment with monorepo, Docker Compose, CI.
- **Do not**: Implement analysis engines, AI features, full frontend.
- **Verify**: `cd infra && docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --wait` → all services healthy; GitHub Actions passes.
- **Note**: The MinIO product image (`minio/minio`) is no longer publicly pullable, so the verified local and CI path is the RustFS S3-compatible overlay (`docker-compose.s3-fallback.yml`). The MinIO path remains valid configuration but unverified.

### Phase 02: Case Model, Artifact Store, Provenance
- **Dependencies**: Phase 01 accepted.
- **Implement**: Case/artifact schemas, ArtifactStore interface + FS/MinIO adapters, upload validation, SHA-256, detached manifest.

### Phase 03: Safe Analysis Orchestration
- **Dependencies**: Phase 02 accepted.
- **Implement**: Redis job queue, worker state machine, honest status transitions, idempotency, raw output persistence.

### Phase 04: Evidence Contract & Engine Adapters
- **Dependencies**: Phases 02, 03 accepted.
- **Implement**: Normalized finding schema v1.0, Androguard/Quark/APKiD/certificate adapters, coverage tracking.

### Phase 05–17: Subsequent Phases
- Follow dependency order per `README.md` phase index.
- **Never skip prerequisites**.
- **One phase at a time**: Complete and verify before next phase.
- **Current status (2026-10-26 final freeze)**: Phases 00, 01–07 and 09–20 are
  PASS or PASS (limited). Phase 13 closed PASS with a live local Ollama run and
  an 8/8 human review (6/7 checker agreement, one disclosed mismatch). Phase 14
  closed PASS with live MalwareBazaar/URLhaus evidence after an explicit owner
  waiver of the Phase 13 sequencing dependency for that phase only. Phases 06
  and 07 are PASS (limited): supervised runners, normalizers, integrated
  registries and live jobs exist. Phases 15–20 close PASS (limited) under the
  owner-accepted external exceptions X-01…X-20 in
  `docs/reports/CLOSURE-EXCEPTIONS-2026-10-26.md`. **Phase 08 remains PARTIAL**:
  its live ADB/Frida capture was not executed, and the project rule forbids
  marking it green on synthetic/replay evidence alone. See
  `docs/reports/PHASE-13-REPORT.md` §12,
  `docs/reports/PROJECT-STATUS-AUDIT-2026-10-24.md` (final-freeze addendum) and
  `docs/reports/PHASE-08-REPORT.md`.

---

## 5. Implementation Workflow (Per Task)

For every piece of work:
1. **Inspect** existing files, dependencies, current state.
2. **Plan** — concise implementation checklist with file/contract impacts.
3. **Implement** — small, reviewable changes.
4. **Validate** — run actual commands, observe results.
5. **Fix** — investigate failures; never hide or bypass.
6. **Review diff** — check for regressions, security issues, missing tests.
7. **Document** — update docs, feature status, phase checklist with **actual** evidence.

---

## 6. Technology Stack (ADR-002)

| Layer | Technology | Version |
|-------|------------|---------|
| Frontend | Next.js 16.4.2, React 18, TypeScript 5 | Pinned in `package.json`; see ADR-020 |
| Styling | Tailwind CSS 3, Radix UI | Pinned; build-time dependencies |
| State | TanStack Query, Zustand | Pinned |
| Backend | FastAPI 0.110+, Python 3.11+ | Pinned in `pyproject.toml` |
| ORM | SQLAlchemy 2.0 (async), Alembic | Pinned |
| Database | PostgreSQL 16 | Pinned in Compose |
| Queue/Cache | Redis 7 | Pinned in Compose |
| Storage | MinIO (S3-compatible) | Pinned in Compose |
| Lint/Format | Ruff (Python), ESLint+Prettier (TS) | Config in repo |
| Type Check | mypy (Python), tsc (TypeScript) | CI enforced |
| Test | pytest, Vitest, Playwright | CI runs all |
| CI/CD | GitHub Actions | `act` for local |

---

## 7. Configuration Management

- **`.env.example`**: All required variables with safe placeholders.
- **`.env`**: Gitignored; generated by setup script or manual copy.
- **Secrets**: Via `_FILE` suffix (Docker secrets compatible) or `.env` (dev only).
- **Validation**: Pydantic Settings — fails fast on missing required config.

---

## 8. Reporting Requirements

When completing a phase, OpenCode must report:
1. **Outcome**: pass/partial/blocked/fail with evidence-based reason.
2. **Files changed**: Source, tests, migrations, config, docs.
3. **Contracts changed**: Schema/API/data model + backward-compatibility impact.
4. **Verification run**: Exact commands and **actual results**; label not-run tests.
5. **Security/forensics**: Integrity, privacy, provenance, authorization, error-state implications.
6. **Known limitations**: Unsupported inputs, false-positive risks, unverified assumptions.
7. **Exit-gate table**: Each checklist item marked pass/fail/blocked with evidence.
8. **Handoff**: Next dependency and follow-up work required.

---

## 9. Prohibited Actions

- ❌ Claim tests passed without running them
- ❌ Commit secrets, API keys, or real APK samples
- ❌ Use `shell=True` with user-controlled input
- ❌ Execute uploaded APKs in API process
- ❌ Expose Docker socket to workers
- ❌ Enable network egress by default
- ❌ Mark features complete without acceptance evidence
- ❌ Invent official PS-02 requirements not in verified source
- ❌ Represent triage score as calibrated malware probability
- ❌ Allow AI to modify canonical findings or scores
- ❌ Use mock data in production code paths
- ❌ Skip prerequisites to accelerate later phases

---

## 10. Escalation

If a blocker depends on a real product decision (e.g., OQ-001, authentication model):
1. Document the blocker precisely in `docs/GLOSSARY_AND_OPEN_QUESTIONS.md`.
2. Propose the safest reversible approach in an ADR (mark `Provisional`).
3. Ask **one concise question** to the user for decision.
4. Do not stall the entire phase if non-critical; continue independent work.

---

*This document is part of the Phase 01 deliverables. Update as project evolves.*