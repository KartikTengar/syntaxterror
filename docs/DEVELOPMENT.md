# DroidTrace Development Guide

**Version:** 1.0
**Phase:** 01 — Architecture, Repository, Developer Experience
**Status:** Living document

---

## 1. Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| Docker Engine | 24+ | [docker.com](https://docs.docker.com/engine/install/) |
| Docker Compose | v2+ | Included with Docker Desktop / `docker compose` plugin |
| Git | 2.40+ | `git-scm.com` |
| Node.js | 20+ | `nodejs.org` (for local frontend dev) |
| Python | 3.11+ | `python.org` (for local backend/worker dev) |
| uv | latest | `pip install uv` or `curl -LsSf https://astral.sh/uv/install.sh \| sh` |

**Minimum host resources**: 8 GB RAM, 20 GB free disk.

---

## 2. Quick Start (Docker Compose)

```bash
# 1. Clone repository
git clone <repository-url>
cd droidtrace

# 2. Generate secrets (first time only; idempotent, never overwrites existing ones)
scripts/generate-secrets.sh

# 3. Launch stack
#    The MinIO product image is not publicly pullable in this environment; the
#    verified RustFS S3-compatible fallback is used instead (see §2.1).
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build --wait

# 4. Verify
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml ps
# postgres, redis, minio (RustFS), api, frontend => healthy; worker => healthy
curl http://localhost:8000/health/live          # {"status":"alive"}
curl http://localhost:8000/health/ready         # {"status":"ready"}
curl http://localhost:8000/api/v1/health        # {"status":"ok","services":{...}}
open http://localhost:3000                      # Frontend loads
```

`infra/.env` is optional; every setting has a working default in
`infra/docker-compose.yml`.

**Running backend tests from the host.** Postgres and Redis are published on
`localhost:5432` / `localhost:6379` only when the developer supplies an
override file. When the compose stack is running with the default
internal-only networking, reach them by container IP instead:

```bash
docker start droidtrace-postgres droidtrace-redis
docker network inspect infra_internal \
  --format '{{range .Containers}}{{.Name}}={{.IPv4Address}} {{end}}'
# e.g. droidtrace-postgres=172.19.0.2 droidtrace-redis=172.19.0.3

docker exec droidtrace-postgres \
  sh -c 'PGPASSWORD=$(cat /run/secrets/postgres_password) \
         createdb -U droidtrace droidtrace_test'   # once
```

```bash
cd backend
POSTGRES_HOST=172.19.0.2 POSTGRES_USER=droidtrace POSTGRES_PASSWORD=<...> \
POSTGRES_DB=droidtrace_test \
REDIS_HOST=172.19.0.3 REDIS_PORT=6379 REDIS_PASSWORD=<...> \
ARTIFACT_STORE_TYPE=local .venv/bin/python -m pytest tests -q
```

Read the passwords from `infra/secrets/*.txt` rather than committing them.
Alembic needs the same variables plus `cd backend`.


```bash
cd infra && cp .env.example .env
```

### 2.1 If the MinIO image cannot be pulled

Some registries and CI runners deny `docker pull minio/minio`. Use the S3 fallback
override, which swaps MinIO for RustFS (S3-API-compatible) while keeping the service
name, hostname, credential contract, and `minio` Python SDK usage identical:

```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --wait
```

The repository root wraps this in `npm run dev:up` / `npm run dev:down`.
Production deployments should use the MinIO service from `docker-compose.yml` (ADR-003).

**Expected output** (verified):
```
NAME                      STATUS
droidtrace-postgres       healthy
droidtrace-redis          healthy
droidtrace-minio          healthy
droidtrace-api            healthy
droidtrace-worker         running    (no healthcheck: no HTTP surface until Phase 03)
droidtrace-frontend       healthy
```

> The `worker` service intentionally defines no healthcheck. It exposes no HTTP
> endpoint yet, so any probe would be theatre. A worker heartbeat lands in Phase 03.

---

## 2.2 Running the whole local check suite

```bash
export PATH="$HOME/.local/bin:$PATH"   # if uv is installed to ~/.local/bin
npm run ci                            # frontend lint/typecheck/test + python lint/format/typecheck/test
npm --prefix frontend run build        # production frontend build (egress-free)
```

Root scripts delegate to each component's own environment
(`uv run --project backend …`, `uv run --project worker …`) because backend and worker
are independent projects with separate virtualenvs; the repository root installs nothing.

---

## 3. Service Endpoints

### Analysis jobs (Phase 03)

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/analysis/jobs` | Schedule an analysis. Idempotent: the same case + artifact + engine set returns the same job |
| `GET /api/v1/analysis/jobs` | List the jobs in a case scope (`?case_id=`, `?status=`, `?limit=`, `?offset=`) |
| `GET /api/v1/analysis/jobs/{id}` | The state of a job and of its tasks, with the per-task outcome |
| `GET /api/v1/analysis/jobs/{id}/history` | Every attempt and every state transition |
| `POST /api/v1/analysis/jobs/{id}/cancel` | Request cancellation (409 if the job has already finished) |
| `POST /api/v1/analysis/jobs/{id}/retry` | Re-queue the failed or timed-out tasks |
| `GET /api/v1/analysis/queue` | Backlog, oldest waiting job, task counts, stale tasks, the priority bands |
| `GET /api/v1/analysis/workers` | The workers and when each was last heard from; a draining worker says so |
| `GET /api/v1/internal/worker/*` | The internal worker interface (token-authenticated) |

Status updates are **polled**; there is no server-sent-events channel.

### Operations (Phase 16)

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/operations/status` | Admin-only deployment diagnostics: dependency health, storage capacity and backup age, queue/worker summary and condition flags — state labels only, never paths, case ids, filenames or exception text |
| `GET /api/v1/operations/storage/reconcile` | Admin-only non-destructive consistency report: missing objects, orphan objects, orphan derived entries, corrupt metadata and staging entries reported separately; nothing is deleted |
| `GET /internal/metrics` | Prometheus-style text aggregates (not in the OpenAPI document — it is infrastructure, not analyst API). Authenticated by `X-Metrics-Token` (or `Authorization: Bearer`) whenever `METRICS_TOKEN` is set; hosted startup refuses to run with metrics enabled and no token |

**Readiness is bounded.** `/health/ready` (and the DB probe behind metrics and
operations status) gives up after 3 seconds. A stopped Postgres container can
otherwise leave the request blocked on driver/DNS retries for tens of seconds.
The endpoint then answers `503 {"detail": "Not ready: database unavailable"}`
while `/internal/metrics` stays scrapeable with
`droidtrace_dependency_up{service="database"} 0`.

Executed operational drills (disposable stack only; see `docs/OPERATIONS.md`
and `docs/reports/PHASE-16-REPORT.md` for the recorded results):

```bash
# Static monitoring config + PromQL whitelist + token-leak scan + promtool
python3 scripts/validate_monitoring.py --promtool-image prom/prometheus:v3.11.3

# Live scrape/dashboard/auth verification (host loopback or in-network)
python3 scripts/verify_monitoring_live.py \
  --prometheus-url http://127.0.0.1:19091 \
  --grafana-url http://127.0.0.1:13001 \
  --env-file /tmp/opencode/droidtrace-mon/deployment.env \
  --api-container droidtrace-mon-api-1

# Backup -> verify -> destroy -> restore -> digest/tamper/tombstone drill
docker exec -i droidtrace-mon-api-1 python - < scripts/backup_drill.py

# Scheduled runner (prepared systemd units; not enabled by default)
docker exec -i droidtrace-mon-api-1 python - < scripts/backup_run.py --max-age-hours 0

# Worker SIGTERM drain or SIGKILL lease-reclaim drill
python3 scripts/worker_drain_drill.py --project droidtrace-mon --drain-mode stop
python3 scripts/worker_drain_drill.py --project droidtrace-mon --drain-mode kill
```

`scripts/verify_monitoring_live.py` needs the deployed metrics/UI ports; the
`droidtrace-mon` drill used 19091/13001 because 3001 was already taken on the
host. The local monitoring overlay must be used for host-loopback binding
(Docker does not publish ports for an `internal: true`-only container; that
overlay adds a bridge and therefore egress — documented trade-off).

| Service | URL | Purpose |
|---------|-----|---------|
| Frontend | http://localhost:3000 | Analyst workbench (Phase 1 skeleton) |
| API | http://localhost:8000 | REST API |
| API Docs | http://localhost:8000/docs | OpenAPI/Swagger UI (dev only) |
| API Health | http://localhost:8000/health | Liveness check |
| API Ready | http://localhost:8000/health/ready | Readiness check |
| MinIO Console | http://localhost:9001 | Object browser (minioadmin / secret) |

---

## 4. Local Development (Without Docker)

### 4.1 Backend
```bash
cd backend
uv sync --frozen --all-extras
cp ../infra/.env.example .env
# Edit .env for local: POSTGRES_HOST=localhost, REDIS_HOST=localhost, MINIO_ENDPOINT=localhost:9000
uv run uvicorn droidtrace.main:app --host 0.0.0.0 --port 8000 --reload
```

### 4.2 Worker
```bash
cd worker
uv sync --frozen --all-extras
cp ../infra/.env.example .env
# Edit .env for local.
#
# WORKER_API_TOKEN is MANDATORY: it must be the same value the API uses.
# The API's internal worker interface is *closed* when no token is configured,
# so the worker refuses to start without one (it exits with code 2).
#
#   WORKER_API_TOKEN=some-local-token
#
# The worker also needs the API to be reachable (API_INTERNAL_URL, default
# http://api:8000) and Redis (REDIS_HOST / REDIS_PASSWORD).
uv run python -m droidtrace.orchestrator.main
```

The worker has **no database credentials and no object-store credentials**:
it reads the artifact it was assigned and stores its raw output through the
API's internal interface (see ADR-011).

### 4.3 Frontend
```bash
cd frontend
npm ci
# The browser talks only to the frontend's own origin; the frontend server
# proxies /api/v1 to the API. The upstream address is a *server-side* value:
#
#   DROIDTRACE_API_URL=http://localhost:8000
#
# There is no NEXT_PUBLIC_API_URL: a NEXT_PUBLIC_* value is compiled into the
# browser bundle, which is precisely where an internal address (let alone a
# credential) must not appear. See ADR-015 and ADR-020.
npm run dev
```

### 4.4 Dependencies (PostgreSQL, Redis, MinIO)
Use Docker Compose for just the infrastructure:
```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d postgres redis minio
```

### 4.5 Hosted profile (Caddy in front of the whole stack)

The hosted overlay is the rehearsal profile for a private-team deployment: only
the proxy publishes a host port; the API, frontend, database, Redis and object
store stay on the Compose network.

```bash
cd infra
cp .env.hosted.example .env.hosted   # fill API_KEYS, WORKER_API_TOKEN, METRICS_TOKEN
set -a; . .env.hosted; set +a
docker compose --env-file .env.hosted \
  -f docker-compose.yml -f docker-compose.hosted.yml \
  -f docker-compose.s3-fallback.yml up -d --build --wait

# Local TLS drill (isolated): swap the CADDYFILE to ./hosted/Caddyfile.local,
# then reach the deployment through Caddy on its published port, e.g.:
curl -sk --resolve localhost:18443:127.0.0.1 https://localhost:18443/api/v1/cases
```

What the hosted profile guarantees, and how to check each one:

- `docker compose ... config --quiet` passes for the three-file overlay set.
- Only the proxy publishes ports; `docker ps` shows no others.
- The public listener refuses the worker interface: `curl -sk
  https://…/api/v1/internal/worker/status` → 404.
- The browser's first request to the workbench proxy answers the API's own
  `unauthenticated` envelope — the server never injects a key into the browser.
- The operator surfaces behave as `/operations` documents above: metrics are
  401 without the configured token and 200 with it; `operations/status` and
  `operations/storage/reconcile` answer 401 unauthenticated and 403 for any key
  that does not hold the `admin` role.

> The hosted profile keeps `TRUSTED_HOSTS` containing the Compose-internal name
> `api` so the worker's heartbeat reaches the API with the right Host header.

---

## 5. Running Tests

### 5.1 All Tests (CI Simulation)
```bash
# From repo root — runs frontend lint/typecheck/test, then python
# lint/format/typecheck/test for both components.
npm run ci
```

> **Gotcha:** running `uv run mypy src` from inside `backend/` does **not** apply the
> strict `[tool.mypy]` settings, because mypy resolves configuration from the current
> directory and `backend/pyproject.toml` has no mypy section. Strict checking therefore
> runs from the repository root (`npm run typecheck:python`), where the root
> `pyproject.toml` config applies. A passing `uv run mypy src` from inside a component
> directory is **not** evidence of strict-mode compliance.

### 5.2 Frontend Tests
```bash
cd frontend
npm run test           # Unit tests (Vitest)
npm run test:ui        # With UI
npm run test:watch     # Watch mode
npm run lint           # ESLint
npm run typecheck      # tsc --noEmit
npm run format:check   # Prettier
```

### 5.3 Backend/Worker Tests
```bash
# Per component (each has its own venv and lockfile)
cd backend
uv sync --frozen --all-groups
uv run pytest -v --tb=short
uv run ruff check src tests
uv run ruff format --check src tests

cd ../worker
uv sync --frozen --all-groups
uv run pytest -v --tb=short
uv run ruff check src tests
uv run ruff format --check src tests

# Strict type checking, both components, from the repo root:
npm run typecheck:python
```

Backend and worker are tested in separate pytest processes: they are independent
projects with separate virtualenvs, so one process cannot import both.

### 5.4 Integration Tests
```bash
# After starting the docker compose stack
pytest tests/integration -v
```
Not yet implemented — added in Phase 02+.

### 5.5 Phase 15 quality, corpus and benchmark

The Phase 15 suite is test-only. It does not change production behavior.

```bash
# Regenerate the synthetic corpus and validate the manifest
PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
  worker/.venv/bin/python -m tests.quality.corpus

# Quality suite: corpus, benchmark, fuzz, security and mutation sensitivity
PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
  worker/.venv/bin/python -m pytest tests/quality -q

# Three-iteration benchmark; writes raw evidence under artifacts/
PYTHONPATH=tests:shared/evidence-contracts/python:worker/src \
  worker/.venv/bin/python -m tests.quality.benchmark \
  --iterations 3 --output artifacts/phase15/benchmark
```

The corpus is synthetic and generated under the gitignored
`tests/fixtures/phase15/`. No APK bytes are committed. The benchmark output
includes an environment manifest and raw results; it deliberately sets
`accuracy_claimed=false` and `real_malware_claimed=false`.

The clean-room workflow rehearsal is documented in
[`docs/testing/PHASE-15_CLEANROOM_DEMO.md`](testing/PHASE-15_CLEANROOM_DEMO.md).
It requires a running API/worker with a dedicated database, Redis namespace and
artifact root; it refuses to run against a non-empty case store unless
`--require-fresh` is omitted.

See [`docs/testing/PHASE-15_TEST_AND_BENCHMARK_PROTOCOL.md`](testing/PHASE-15_TEST_AND_BENCHMARK_PROTOCOL.md)
for the full protocol and the meaning of each status.

---

## 6. Common Operations

### 6.1 View Logs
```bash
cd infra
docker compose logs -f api          # API logs
docker compose logs -f worker       # Worker logs
docker compose logs -f frontend     # Frontend logs
docker compose logs -f postgres     # DB logs
```

### 6.2 Database Access
```bash
# Connect to PostgreSQL
docker compose exec postgres psql -U droidtrace -d droidtrace

# Run migrations (auto on API start, or manual)
cd backend
uv run alembic upgrade head
```

### 6.3 Redis CLI
Redis requires authentication (password from `secrets/redis_password.txt`):
```bash
cd infra
docker compose exec redis sh -c 'redis-cli -a "$(cat /run/secrets/redis_password)" --no-auth-warning'
```

### 6.4 MinIO Console
Open http://localhost:9001 with credentials from `secrets/minio_access_key.txt` and `secrets/minio_secret_key.txt`.
With the RustFS S3 fallback (`docker-compose.s3-fallback.yml`) the console is disabled
(`RUSTFS_CONSOLE_ENABLE=false`) and MinIO ports are not published; use the API instead.

### 6.5 Restart Services
```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml restart api          # Restart single service
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build api    # Rebuild and restart
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml down                 # Stop all (volumes persist)
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml down -v              # Stop and REMOVE volumes (DATA LOSS!)
```

### 6.6 Air-Gap Bundle Creation
```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml build
docker save $(docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml images -q) -o droidtrace-images.tar
tar czf droidtrace-bundle.tar.gz droidtrace-images.tar ../backend ../worker ../frontend ../docs ../infra
# Transfer droidtrace-bundle.tar.gz to air-gapped machine
# On air-gapped machine:
tar xzf droidtrace-bundle.tar.gz
docker load -i droidtrace-images.tar
cd infra && docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d
```

---

## 7. Project Structure

```
droidtrace/
├── frontend/                 # Next.js app
│   ├── src/
│   │   ├── app/             # App Router pages
│   │   ├── components/      # React components
│   │   ├── lib/             # Utilities
│   │   ├── hooks/           # Custom hooks
│   │   ├── types/           # TypeScript types
│   │   └── styles/          # Global CSS
│   ├── package.json
│   ├── tsconfig.json
│   ├── tailwind.config.ts
│   └── Dockerfile
├── backend/                  # FastAPI app
│   ├── src/droidtrace/
│   │   ├── api/v1/          # API routes
│   │   ├── core/            # Config, logging
│   │   ├── db/              # Database session, models
│   │   ├── models/          # SQLAlchemy models
│   │   └── services/        # Business logic
│   ├── pyproject.toml
│   └── Dockerfile
├── worker/                   # Analysis worker
│   ├── src/droidtrace/
│   │   ├── adapters/        # Engine adapters (Phase 4+)
│   │   ├── orchestrator/    # Job queue, execution
│   │   └── store/           # Artifact store client
│   ├── pyproject.toml
│   └── Dockerfile
├── shared/                   # Generated contracts (never hand-edit)
│   ├── api-contracts/       # OpenAPI + TS types
│   └── evidence-contracts/  # JSON Schema + Python/TS types
├── infra/                    # Infrastructure
│   ├── docker-compose.yml
│   ├── docker-compose.override.yml.example
│   ├── .env.example
│   └── secrets/             # Gitignored secrets
├── docs/                     # All documentation
│   ├── architecture/        # PRODUCT_SCOPE.md, ARCHITECTURE.md
│   ├── decisions/           # ADRs
│   ├── requirements/        # PS02_TRACEABILITY.md
│   ├── security/            # DATA_CLASSIFICATION_AND_PRIVACY.md
│   ├── DEVELOPMENT.md
│   ├── FEATURE_STATUS.md
│   └── GLOSSARY_AND_OPEN_QUESTIONS.md
├── tests/                    # Cross-component integration tests
├── .github/workflows/        # CI pipelines
├── pyproject.toml            # Root Python tooling
├── package.json              # Root Node tooling
├── AGENTS.md                 # OpenCode instructions
└── README.md
```

---

## 8. Adding New Dependencies

### 8.1 Python (Backend/Worker)
```bash
cd backend  # or worker
uv add <package>           # Runtime dependency
uv add --dev <package>     # Dev dependency
uv lock                    # Update lockfile
# Commit pyproject.toml and uv.lock
```

### 8.2 Node (Frontend)
```bash
cd frontend
npm install <package>           # Runtime
npm install -D <package>        # Dev
# Commit package.json and package-lock.json
```

**Rule**: Never pin versions without clean-install compatibility test.

---

## 9. Code Quality Gates

| Check | Command (from repo root) | Verified result |
|-------|--------------------------|-----------------|
| Python lint | `npm run lint:python` | ✅ All checks passed (both components) |
| Python format | `npm run format:python:check` | ✅ 158 backend/shared + 81 worker files formatted |
| Backend types (strict) | `npm run typecheck:python` (backend stage) | ✅ no issues in 103 source files |
| Worker types (strict) | `npm run typecheck:python` (worker stage) | ❌ 34 errors in 17 files — pre-existing worker debt; see Phase 15 report |
| Backend tests | `npm run test:python` (backend) | ✅ 994 passed, 8 skipped |
| Worker tests | `npm run test:python` (worker) | ✅ 165 passed, 1 skipped |
| Python coverage | `npm run coverage:python` | ✅ 89% backend, `fail_under = 80` enforced |
| Worker coverage | `npm run coverage:python:worker` | ℹ️ 39% lower bound; informational, `fail_under=0` |
| Phase 15 quality | `pytest tests/quality -q` | ✅ 36 passed |
| Frontend lint | `npm run lint:frontend` | ✅ 0 errors (4 pre-existing `no-img-element`/`no-console` warnings) |
| Frontend types | `npm run typecheck:frontend` | ✅ clean |
| Frontend format | `npm --prefix frontend run format:check` | ✅ all files match Prettier |
| Frontend tests | `npm run test:frontend` | ✅ 135 passed in 18 files |
| Frontend contract | `npm run check:frontend:contract` | ✅ 67 models, 0 disagreements |
| Frontend contrast | `npm run check:frontend:contrast` | ✅ 70 checks, 0 failures |
| Frontend build | `npm --prefix frontend run build` | ✅ builds with zero network egress |

The gates are configured in `npm run ci` and `.github/workflows/ci.yml`.
**Hosted-CI enforcement is not evidenced** because this workspace is not a Git
repository. The current worker type debt means the full `npm run ci` command is
not green; the Phase 15 report records that as a closure blocker.

### 9.1 Coverage measurement

`npm run coverage:python` measures the backend with
`concurrency = ["greenlet"]` (see `pyproject.toml`).

> **Why this matters:** SQLAlchemy's asyncio engine runs the database driver
> inside a greenlet. Without `concurrency = ["greenlet"]` coverage loses the
> trace at the first `await db…`, so every route handler is reported as
> untested — the measurement reads ~74% while the real figure is higher, and the
> gap is a measurement defect, not missing tests. Always measure with the
> repository's own configuration.

The Phase 15 backend measurement is **89%**. Worker coverage is measured
separately with `worker/coverage.rcfile`; it is an informational lower bound
(39%) because the worker suite does not execute every engine adapter/program.
The enforced coverage gate remains the backend's 80% threshold.

### 9.2 Worker profiles

The worker runs in two documented profiles. Neither of them is a full
sandbox — a container is a boundary, not a jail — and the *process* limits
are applied by the supervisor in addition to the container limits.

| | Development profile | Deployment profile |
|---|---|---|
| Container | `infra/docker-compose.yml` (worker service) | Same image, stricter limits |
| Filesystem | read-only root, tmpfs `/tmp` (256 MiB, `noexec`) | read-only root, tmpfs `/tmp` sized to the concurrency |
| Capabilities | `cap_drop: ALL`, `no-new-privileges` | identical |
| Docker socket | never mounted | never mounted |
| Network | `internal` network only (no gateway, no egress) | identical |
| CPU / memory / PIDs | 2 / 4 GiB / 100 | tighten to the measured peak |
| Process limits | `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE` per execution | identical |
| Wall clock | `JOB_TIMEOUT_SECONDS` per task, enforced by the supervisor and recorded in the database | identical |
| Output capture | 1 MiB per stream, truncation recorded | identical |

The worker image installs the engine executables in a **fixed directory**
(`/app/engines`, mode `0555`). A request names an *engine*, never a path, so
no uploaded value can choose what is executed.

```bash
# Run a job through the live stack and watch it
curl -X POST http://localhost:8000/api/v1/analysis/jobs \
  -H 'Content-Type: application/json' \
  -d '{"case_id":"<uuid>","artifact_id":"<uuid>",
       "engines":[{"engine":"harness","engine_version":"1.0.0"}]}'

curl -s http://localhost:8000/api/v1/analysis/queue | python3 -m json.tool
curl -s http://localhost:8000/api/v1/analysis/workers | python3 -m json.tool
```

### 9.3 Live object-store tests

The storage contract can be exercised against a real S3-compatible server
(MinIO or RustFS). These tests are skipped unless an endpoint is configured:

```bash
DROIDTRACE_LIVE_S3_ENDPOINT=localhost:9000 \
DROIDTRACE_LIVE_S3_ACCESS_KEY=minioadmin \
DROIDTRACE_LIVE_S3_SECRET_KEY=<secret> \
uv run --project backend pytest backend/tests/test_object_store_live.py -v
```

The endpoint must be reachable from the host. The Compose stack does not
publish the object-store port; use a local server or add a port mapping via an
override file.

---

## 10. Troubleshooting

### Analysis jobs (Phase 03)

| Symptom | Cause | What to do |
|---|---|---|
| `401` from `/api/v1/internal/worker/*` | The worker's token does not match the API's | Both must read the same `WORKER_API_TOKEN` (or `WORKER_API_TOKEN_FILE`) |
| `503` from `/api/v1/internal/worker/*` | No token is configured | Set `WORKER_API_TOKEN` on the API. The interface fails closed on purpose |
| The worker exits with code 2 at start | `WORKER_API_TOKEN` is not set in the worker | Set it in the worker environment |
| A job stays `queued` and the queue depth is 0 | The task was never published | The reconciler republishes it within `RECONCILER_INTERVAL_SECONDS`; check the API logs for `queue_publish_failed` |
| A job stays `running` after the worker died | The lease has not expired yet | The reconciler reclaims it when `JOB_LEASE_SECONDS` passes; check `stale_tasks` in `/api/v1/analysis/queue` |
| A task is `skipped` with `unsupported_capability` | The engine is declared but not integrated | Expected in Phase 03: the real adapters arrive in Phase 04 |
| `GET /api/v1/analysis/workers` is empty | The worker has never reached the API | The worker retries; check `docker logs droidtrace-worker` and the API's reachability from the worker |

| Issue | Solution |
|-------|----------|
| `docker compose up` hangs | Check `docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml logs <service>`; ensure ports 3000, 8000 free (5432/6379/9000 stay internal) |
| API exits with `database "/droidtrace" does not exist` | The Postgres DSN must contain a single slash before the database name. Verify `POSTGRES_DB` and that the API's `database_url` is built with `path=self.POSTGRES_DB` (no leading `/`). Regression test: `backend/tests/test_config.py` |
| Postgres exits immediately with `No such file or directory` for `/run/secrets/postgres_password` | The service is missing `secrets: [postgres_password]` under it in `infra/docker-compose.yml` |
| `redis-server` rejects `AUTH` | Redis is started with `--requirepass` from the docker secret; use `redis-cli -a "$(cat /run/secrets/redis_password)"` |
| MinIO image cannot be pulled | Use the S3 fallback: `docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --wait` (§2.1) |
| Artifact store exits: `RUSTFS_ACCESS_KEY_FILE points to an unreadable file` | RustFS refuses world-writable secret files. Run `scripts/generate-secrets.sh` (which writes `secrets/rustfs.env`), and note that filesystems without POSIX permissions (exFAT/FUSE) cannot hold `0600` modes |
| API can't connect to DB | Verify `POSTGRES_HOST=postgres`; check `docker compose ps` for healthy postgres |
| Worker not picking jobs | Check Redis connection; verify `REDIS_HOST=redis`; check worker logs |
| Frontend shows "API unreachable" | Verify `DROIDTRACE_API_URL` (the frontend server's own environment, not a `NEXT_PUBLIC_*` value); check `/health/live`; CORS origins |
| API logs full of `KeyError: 'levelname'` | A `JsonFormatter` `fmt` referenced renamed fields. `fmt` must use stdlib names (`%(levelname)s`) while `rename_fields` maps them to output keys. Regression test: `backend/tests/test_logging.py` |
| Duplicate log lines (plain + JSON) | `create_async_engine(echo=...)` installs its own handler. SQL echo now requires `LOG_LEVEL=DEBUG` |
| `uv sync --frozen` fails at repo root | The root is tooling-only and has no `uv.lock`. Sync per component: `uv sync --project backend --frozen --all-groups` |
| `uv: command not found` | uv installs to `~/.local/bin`; `export PATH="$HOME/.local/bin:$PATH"` |
| Out of disk space | `docker system prune -a --volumes` (CAUTION: removes all unused images/volumes) |

---

## 11. Useful Commands Reference

```bash
# Generate new secret
openssl rand -hex 32

# Check Docker resource usage
docker stats --no-stream

# Inspect network
docker network inspect infra_internal

# Execute command in running container
docker compose exec api bash
docker compose exec worker python -c "import androguard; print('androguard ok')"

# View OpenAPI spec
curl http://localhost:8000/api/v1/openapi.json | jq .

# Run database migration manually
docker compose exec api uv run alembic upgrade head

# Create new migration
docker compose exec api uv run alembic revision --autogenerate -m "description"
```

---

*Updated: 2026-10-18 | Phase 01 deliverable*