# Phase 01 Report — Architecture, Repository, Developer Experience

**Date:** 2026-10-18
**Phase:** 01 — Architecture, Repository and Developer Experience
**Report version:** 1.0

---

## 1. Outcome

**Complete (verified locally), with three explicitly unverified items.**

The reproducible development environment exists and runs: a three-component monorepo
(Next.js frontend, FastAPI backend, Python analysis worker) plus a six-service Docker
Compose stack, all with pinned dependencies, enforced quality gates, and empirically
verified worker isolation.

| Verification area | Result |
|---|---|
| Component quality gates (8 gates) | All pass — see §4 |
| Docker Compose stack | 6 containers running; 5 healthchecks `healthy`, worker `running` |
| API endpoints | `/health/live` 200, `/health/ready` 200, `/api/v1/health` 200 `"status":"ok"`, frontend 200 |
| Worker isolation | Egress blocked (TCP + DNS), no Docker socket, read-only rootfs, `/tmp` noexec, `cap_drop=ALL` |
| Reproducibility | `down -v` then `up` reproduces the full healthy stack |

**Not verified (stated plainly, not claimed as passing):**

1. **GitHub Actions workflow never ran.** No remote repository exists. Every step's logic
   was executed locally, but the workflow itself is unproven on a runner.
2. **MinIO service path unverified in this environment.** `docker pull minio/minio` fails
   with *"pull access denied"*. The ADR-003 MinIO configuration is authored and documented
   but not executed here. Verification used a documented RustFS (S3-API-compatible) fallback.
3. **Worker has no healthcheck.** It exposes no HTTP surface, so any probe would be
   theatre. Deferred to Phase 03 with the worker heartbeat.

---

## 2. Files changed

### Created — repository root
| File | Purpose |
|---|---|
| `README.md` | Onboarding, layout, docs map, security posture |
| `.gitignore` | **Critical:** excludes `infra/secrets/`, `.env`, node_modules, venvs, build artifacts |
| `package.json` | Tooling-only scripts delegating to component environments |
| `pyproject.toml` | Tooling-only: Ruff/mypy/pytest config. **No `[project]`** — installs nothing |
| `AGENTS.md` | Agent operating rules and security invariants |
| `scripts/generate-secrets.sh` | Idempotent local secret generation (also emits `rustfs.env`) |

### Created — backend (`droidtrace-backend`)
`Dockerfile` (uv two-phase build), `pyproject.toml`, `uv.lock`, `.python-version` (3.11),
`py.typed`, and `src/droidtrace/`: `main.py`, `core/config.py`, `core/logging.py`,
`db/session.py`, `api/v1/health.py`, `api/v1/cases.py`.
Tests: `tests/test_health.py`, `tests/test_config.py`, `tests/test_logging.py`.

### Created — worker (`droidtrace-worker`)
`Dockerfile`, `pyproject.toml`, `uv.lock`, `.python-version`, `py.typed`,
`src/droidtrace/{config.py,logging.py,orchestrator/__init__.py,orchestrator/main.py}`,
`tests/test_orchestrator.py`.

### Created — frontend (`frontend`)
`Dockerfile` (standalone Next.js output), `package.json`, `package-lock.json`,
`tsconfig.json`, `next.config.js`, `tailwind.config.ts`, `postcss.config.js`,
`vitest.config.ts`, `.eslintrc.json`, `public/{README.md,robots.txt}`,
`src/app/{layout.tsx,page.tsx,page.test.tsx}`, `src/components/ui/{button,card,badge}.tsx`,
`src/lib/utils.ts`, `src/styles/globals.css`, `src/test/setup.ts`, `src/types/env.d.ts`.

### Created — infrastructure & docs
`infra/docker-compose.yml`, `infra/docker-compose.s3-fallback.yml`,
`infra/.env.example`, `infra/docker-compose.override.yml.example`, `.github/workflows/ci.yml`,
`docs/DEVELOPMENT.md`, `docs/architecture/ARCHITECTURE.md`.

### Modified during Phase 01 verification
`DroidTrace_Detailed_Phase_Plans/CHECKLIST.md` (Phase 01 row),
`docs/FEATURE_STATUS.md` (v1.1).

---

## 3. Contracts changed

No external or cross-component contract changed. New surface only:

- **API routes** (placeholder quality): `GET /`, `GET /health/live`, `GET /health/ready`,
  `GET /api/v1/health`, and Phase-01 placeholders under `/api/v1/cases`.
  OpenAPI served at `/api/v1/openapi.json`.
- **Route-placement decision:** liveness/readiness live at the **root**, not under
  `/api/v1`. Probes are infrastructure-level; versioning them would break probes on any
  prefix change. The aggregate dependency check stays versioned at `/api/v1/health`.
- **Configuration contract:** environment variables with optional `*_FILE` Docker-secret
  indirection (`POSTGRES_PASSWORD_FILE`, `REDIS_PASSWORD_FILE`, `MINIO_*_FILE`,
  `SECRET_KEY_FILE`). Values resolved at settings construction.
- **Evidence contract:** unchanged — Phase 04 owns `evidence-contracts/` (ADR-005).

---

## 4. Verification run

All commands executed on this host; results are actual output, not expectations.

### Quality gates (each run individually; all exit 0)
```
npm run lint:frontend          → 0   (No ESLint warnings or errors)
npm run typecheck:frontend     → 0   (tsc --noEmit clean)
npm run test:frontend          → 0   (1 file, 3 tests passed)
npm run lint:python            → 0   (All checks passed — backend and worker)
npm run format:python:check    → 0   (13 + 5/6 files already formatted)
npm run typecheck:python       → 0   (Success: no issues found in 11 + 4/5 source files)
npm run test:python            → 0   (12 backend + 3 worker passed)
npm --prefix frontend run build→ 0   (✓ Compiled successfully; 98.4 kB First Load JS)
```

**Dependency resolution:** `uv lock` resolved backend (62 packages) and worker (85
packages). Androguard 3.3.5 and APKiD 2.1.3 resolve together without conflict —
evidence for the ADR-002 stack choice. `yara-python-dex` (an APKiD dependency) installs
and `import androguard, apkid` succeeds inside the running worker container.

### Stack lifecycle
```
scripts/generate-secrets.sh                                    → idempotent, secrets ready
docker compose config --quiet                                  → valid (base + fallback)
docker compose build --parallel                                → api, worker, frontend built
docker compose ... up -d --wait --wait-timeout 180              → all services started
docker compose down -v  →  up                                   → stack reproduces healthy
```

### Endpoints (running stack)
```
/health/live       → {"status":"alive"}                                   HTTP 200
/health/ready      → {"status":"ready"}                                   HTTP 200
/api/v1/health     → {"status":"ok","services":{"database":"healthy",
                      "redis":"healthy","minio":"healthy"}}                HTTP 200
:3000 (frontend)                                                     HTTP 200
```

### Service states
```
api|running|healthy   minio|running|healthy   frontend|running|healthy
postgres|running|healthy   redis|running|healthy   worker|running|(no healthcheck)
```

### Worker isolation (inspected and probed live)
```
ReadonlyRootfs=true   CapDrop=[ALL]   SecurityOpt=[no-new-privileges:true]
PidsLimit=100   Mem=4294967296 (4 GiB)   NanoCpus=2000000000 (2 CPUs)
docker.sock mounts: 0
TCP egress  -> 1.1.1.1:443      BLOCKED (OSError)
DNS egress  -> example.com      BLOCKED (gaierror)
write /etc/evil                 DENIED ("Read-only file system")
write /tmp/ok                   ALLOWED (tmpfs, required by engines)
execute /tmp/t                  DENIED ("Permission denied" — noexec)
```

### Secrets and hygiene
```
infra/secrets/   gitignored (.gitignore)      git status: no secrets tracked
Redis auth       enforced via --requirepass from docker secret (PONG verified with auth)
Redis unauth     rejected (requirepass set)
Postgres secret  mounted and consumed
MinIO/S3 auth    verified through the minio Python SDK (bucket created, listed)
```

### CI workflow
`.github/workflows/ci.yml` — YAML parses; 6 jobs. Step logic verified locally:
`uv export --project …` (both components), the service-state assertion script
(exits 0), and the scoped log-scan (catches real tracebacks — see §6).
**The workflow has never executed on a runner.**

---

## 5. Security and forensics implications

**Enforced and verified**
- Worker isolation matches AGENTS.md §1.2 exactly and is *proven*, not assumed.
- No Docker socket anywhere; the worker cannot spawn containers.
- Zero network egress from the worker (ADR-007) — verified by connection and DNS probes.
- Secrets are never in Git; generation is scripted and idempotent; regeneration is an
  explicit `--force` with a data-loss warning.
- Redis now requires authentication. Previously it accepted unauthenticated connections
  while the API and worker were configured with a password — a real (if internal-network
  scoped) authorization gap.
- Postgres and the API consume their credentials from Docker secrets, not environment
  variables, so they do not appear in `docker inspect`.
- Uploaded APKs are still never executed in the API process (no upload path exists yet).
- External service calls remain disabled by default
  (`EXTERNAL_CALLS_ENABLED=false`, `OSV_API_ENABLED=false`, `THREAT_INTEL_ENABLED=false`,
  `AI_PROVIDER_ENABLED=false`).
- The frontend build performs **no network egress** — `next/font/google` was removed in
  favour of a system font stack, so builds work air-gapped (ADR-007 aligned).

**Honesty invariants preserved**
- The worker has no fake healthcheck; the missing probe is documented rather than faked.
- Health degradation is surfaced honestly: `/api/v1/health` reports `"degraded"` with a
  per-service breakdown instead of collapsing failure into "clean".
- Phase 00's OQ-001 blocker is untouched; no official PS-02 requirement was invented.

---

## 6. Defects found and fixed during verification

Every item below was a real failure discovered by running the system, not by reading it.

| # | Defect | Impact | Fix |
|---|---|---|---|
| 1 | `PostgresDsn.build(path=f"/{db}")` produced `...//droidtrace` | **API crash-looped**; database never reachable | Pass the bare database name; regression test in `test_config.py` |
| 2 | `postgres` service never mounted `postgres_password` | Postgres refused to start | Added `secrets:` to the service |
| 3 | Redis ran with no `--requirepass` while clients sent a password | Unauthenticated job queue | `requirepass` from the docker secret; healthcheck authenticates |
| 4 | `JsonFormatter` `fmt` referenced renamed fields | **Silent**: every stdlib log record raised `KeyError: 'levelname'`, flooding stderr while the API stayed up | `fmt` uses stdlib names, `rename_fields` maps to output names; 4 regression tests |
| 5 | `create_async_engine(echo=settings.DEBUG)` | SQL statements logged twice (own handler + root handler) | Echo requires `LOG_LEVEL=DEBUG` explicitly |
| 6 | No `.gitignore` in the repository | Plaintext secrets in `infra/secrets/` were committable | Added `.gitignore` covering secrets, env, venvs, artifacts |
| 7 | `pytest-asyncio 0.23.0` incompatible with `pytest 8.2` | `INTERNALERROR`, zero tests collected | Bumped to 0.23.8 |
| 8 | Root `pyproject.toml` invalid TOML (JSON-style `per-file-ignores`) | Root config unparseable | Proper `[tool.ruff.lint.per-file-ignores]` table |
| 9 | mypy "passed" per component because it used **default** settings | Strict config silently not applied; 23 real violations hidden | Documented the gotcha; strict runs from the root; `mypy_path` + `py.typed` added; all violations fixed |
| 10 | CI: root `npm ci`, root `uv sync`, single `pytest` across two venvs, `grep droidtrace` image check, no secrets in CI | Workflow would have failed at nearly every step | Rewritten; each step verified locally |
| 11 | CI log scan inspected whole container lifetime | A *fixed* bug (defect 1) still failed the check | Scoped with `--since $(StartedAt)` |
| 12 | `docker compose` health status was empty for api/frontend/worker | `--wait` did not actually probe them | Added real healthchecks using tools present in each image |
| 13 | Frontend build fetched Google Fonts | Build-time egress; breaks air-gapped builds | Removed `next/font/google`; system font stack |
| 14 | `next build` failed: missing `public/` | Image build failed | Created `public/` with `robots.txt` (disallow-all) |
| 15 | Missing `tailwind-merge` dep, jest-dom types, typed env access | `tsc` failures; Vitest could not resolve | Dependency added, `src/test/setup.ts`, `src/types/env.d.ts` |
| 16 | Non-deterministic mypy failures from a stale shared cache | CI flake | `follow_imports = "silent"` for third-party, `ignore_missing_imports` for `async_timeout` |

Defects 1, 3, 4 and 6 are the significant ones: three were invisible without running the
stack, and one (secrets in Git) was a policy violation the repository structure invited.

---

## 7. Known limitations

1. **MinIO unverified here.** `minio/minio` cannot be pulled in this environment. ADR-003
   remains the production decision; the RustFS fallback exists only so development and
   CI can run. Production must re-verify the MinIO path.
2. **RustFS credentials come from an env file, not a secret file.** This workspace is on a
   FUSE filesystem that cannot represent `0600`; RustFS refuses world-writable secret
   files. On a POSIX filesystem, revert to the `_FILE` mechanism. Documented in the
   override header.
3. **CI unproven on a runner.** No remote repository; Actions never executed.
4. **Worker has no health endpoint.** Orchestration state lives only in logs and Redis.
5. **API container has network egress.** It must be reachable from the host, and it is
   attached to the non-internal `frontend` bridge. Worker egress is blocked; API egress
   is *code-gated* (all external calls default off) but not container-gated. Revisit when
   external integrations arrive (Phase 14).
6. **No integration/contract tests.** `tests/` cross-component suites are Phase 02+.
7. **Coverage far below the 80% target.** Phase 01 verifies infrastructure, not features;
   meaningful coverage arrives with real code.
8. **`/api/v1/cases` is a placeholder.** It returns empty lists and 404s and must not be
   presented as working persistence.
9. **Dependency audits not yet executed.** `pip-audit` and licence reporting are wired
   into CI but were not run here.
10. **Not a git repository.** No history, branches or PR review exist yet.

---

## 8. Exit-gate table

| Checklist item | Status | Evidence |
|---|---|---|
| Monorepo structure per ADR-001 | ✅ Pass | 3 independent components + `shared/`/`tests/` reserved; root tooling-only |
| Docker Compose dev environment | ✅ Pass (MinIO path unverified) | 6 services up; 5 healthy; reproduced after `down -v` |
| Reproducible dependency pinning | ✅ Pass | `uv.lock` ×2, `package-lock.json`; `--frozen` builds succeed |
| CI pipeline defined | 🟡 Defined, unrun | `ci.yml` 6 jobs; logic verified locally |
| Config validation with safe defaults | ✅ Pass | Pydantic `Settings`; `*_FILE` resolution; `test_config.py` |
| No secrets in Git | ✅ Pass | `.gitignore`; scripted generation; secrets dir ignored |
| Health/readiness endpoints | ✅ Pass | 3 routes; `test_health.py`; verified live |
| Structured logging | ✅ Pass | JSON with `level`/`timestamp`; `test_logging.py`; verified in container |
| AGENTS.md | ✅ Pass | Present with invariants and phase rules |
| Development documentation | ✅ Pass | `docs/DEVELOPMENT.md` with verified-results table |
| Worker isolation invariants | ✅ Pass | Live probes: no egress, no socket, read-only fs, caps, limits |
| Build-time zero egress | ✅ Pass | Font fetch removed; build clean offline |
| Test evidence | 🟡 Partial | 18 tests green; below 80% coverage target by design |
| Analysis engines / AI / full frontend | ✅ Correctly absent | Phase 01 scope; placeholders clearly marked |
| Phase 00 blocker OQ-001 | 🔴 Still open | Unchanged; PS-02 full statement still unavailable |

---

## 9. Handoff — Phase 02

**Ready:** Phase 01 deliverables are in place and verified. Phase 02 may proceed per
AGENTS.md dependency rules ("Phase 01 accepted"). Given the unrun CI workflow and
unverified MinIO path, treat those as tracked follow-ups rather than blockers.

**Phase 02 entry notes for the implementer**

1. `infra/secrets/` already exists with generated secrets; `scripts/generate-secrets.sh`
   is idempotent, so CI and new clones work immediately.
2. Start with the **artifact bucket bootstrap**: no bucket-creation step exists yet, and
   `/api/v1/health` currently ignores the `bucket_exists` boolean. Phase 02's
   `ArtifactStore` owns creation and should make health reflect the real result.
3. Use `POSTGRES_*` conventions already established (`*_FILE` indirection) — do not
   introduce plaintext credentials.
4. Alembic is declared as a dependency but not yet initialised (`alembic/` does not
   exist); the API currently calls `Base.metadata.create_all`. Migrating from
   `create_all` to Alembic is Phase 02 work.
5. `LOCAL_ARTIFACT_PATH=/var/lib/droidtrace/artifacts` is declared but **not mounted**.
   With a read-only worker rootfs, any local-store write will fail until a volume exists.
6. Local `create_all` produces no migration history; Phase 02 should establish Alembic as
   the single schema authority.
7. Keep the worker's zero-egress posture when adding engine execution — it already runs
   with `read_only`, `cap_drop=ALL` and `no-new-privileges`; engine temp files must land
   under the `/tmp` tmpfs.

**Carry-forward risks**

- CI has never run: expect first-run failures in Actions (runner image differences,
   registry access for MinIO). Fix forward rather than loosening gates.
- Confirm the MinIO path on a machine with Docker Hub access before relying on it.

---

*Generated per AGENTS.md §8. Every claim above traces to a command executed on
2026-10-18 or is explicitly labelled unverified.*