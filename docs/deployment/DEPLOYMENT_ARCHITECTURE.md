# DroidTrace Hosted Deployment Architecture

Status: **live deployment, free-tier hosting**. This document describes what is
actually deployed, where each piece runs, and which guarantees the platform does
and does not provide. It is not a production-readiness claim.

Last verified: 2026-10-24.

## 1. Topology

| Layer | Provider | Resource | URL |
|-------|----------|----------|-----|
| Analyst UI | Vercel (Hobby) | project `droidtrace`, root directory `frontend` | https://droidtrace.vercel.app |
| API | Render (free web service) | `droidtrace-api` (`srv-dbe57ri9lscs73a0tt40`), Singapore | https://droidtrace-api.onrender.com |
| Analysis worker | Render (free web service) | `droidtrace-worker` (`srv-dbe59ifb9u1s73c7lq80`), Singapore | https://droidtrace-worker.onrender.com |
| Artifact store | Render (free web service) | `droidtrace-minio` (`srv-dbe594rncjis73e73730`), RustFS pinned by digest | https://droidtrace-minio.onrender.com |
| Database | Supabase (free) | project `ptictisbycjnftpiqvso`, `ap-south-1` | pooler `aws-0-ap-south-1.pooler.supabase.com:5432` |
| Queue / cache | Upstash Redis (free) | `droidtraceprod` (`500d0188-09d1-4e2d-8550-b3ee6a5138f5`), `ap-southeast-1` | TLS-only public endpoint |

The worker is a Render **web service** rather than a background worker because
Render's free plan only offers web services. It runs the orchestrator plus a
small HTTP health server (`worker/health_server.py`) so the platform has a
liveness surface.

RustFS uses the same image digest as the verified local S3 fallback in
`infra/docker-compose.s3-fallback.yml` and is built from `infra/Dockerfile`.

## 2. Request and data flow

```
Browser
  │  same-origin HTTPS, httpOnly session cookie
  ▼
Vercel / Next.js  ── server-side proxy ──►  Render API  ──►  Supabase Postgres
  (no API key in the browser bundle)           │
                                               ├──►  Upstash Redis (job queue, leases)
                                               └──►  RustFS S3 (artifacts, reports, packages)

Render worker ──► Upstash Redis (claim/lease) ──► Render API (internal worker routes)
      └──► RustFS S3 (input bytes, raw engine output)
```

Trust boundaries:

- The browser never receives an API key. `POST /api/session` validates a key
  against the API and stores it server-side; the browser gets an opaque,
  encrypted, httpOnly cookie.
- The Vercel deployment deliberately has **no** `DROIDTRACE_API_KEY`. A visitor
  must sign in, so the hosted UI is not anonymously authenticated.
- Internal worker routes require `WORKER_API_TOKEN`; metrics require
  `METRICS_TOKEN`.
- The API and worker talk to the artifact store over its public HTTPS endpoint.
  No Docker socket, no host network.
- The frontend proxy is a Vercel Function, so Vercel caps a proxied request
  body at 4.5 MB. The UI enforces a 4.4 MB upload limit; the API remains
  reachable directly for larger artifacts (up to `MAX_UPLOAD_SIZE`, 100 MB).

### 2.1 Hosted isolation trade-off

The local Compose profile runs the worker with `network_mode: "none"`, a
read-only root filesystem and an in-network queue/store. That topology cannot be
reproduced on Render's free tier: the worker must reach the managed Upstash
Redis, the public API and the public RustFS endpoint, and Render does not expose
a read-only-root-filesystem control.

What still holds on the hosted worker:

- it runs as the non-root `appuser`;
- it has no Docker socket and cannot spawn containers;
- every engine program comes from the fixed `/app/engines` directory (mode
  `0555`), and a request names an engine, never a path;
- the application tree is root-owned; the writable paths are the scratch area,
  the user's home and the system temp directory.

What is weaker: outbound egress is not filtered, and the root filesystem is not
mounted read-only. The hosted deployment is therefore a **demo environment**,
not a production isolation claim. Restoring the local guarantees requires a
private network with an allow-list and a platform that supports read-only
rootfs.

## 3. Configuration contract

Names only; values live in the provider dashboards and are never committed.

**Vercel (Production)**

| Variable | Purpose |
|----------|---------|
| `DROIDTRACE_SESSION_SECRET` | 64 hex characters; encrypts the server-side session |
| `DROIDTRACE_API_URL` | `https://droidtrace-api.onrender.com` |
| `DROIDTRACE_API_KEY` | **intentionally unset** so sign-in is mandatory |

**Render API**

`ENVIRONMENT=production`, `DEBUG=false`, `POSTGRES_HOST/PORT/USER/PASSWORD/DB`,
`REDIS_HOST/PORT/PASSWORD`, `REDIS_TLS=true`, `MINIO_ENDPOINT/ACCESS_KEY/
SECRET_KEY/BUCKET/SECURE`, `ARTIFACT_STORE_TYPE=minio`, `TRUSTED_HOSTS`,
`CORS_ORIGINS`, `API_KEYS`, `API_KEY_ROLES`, `WORKER_API_TOKEN`, `SECRET_KEY`,
`METRICS_TOKEN`, `ANALYSIS_ENGINE_CATALOGUE`.

The Supabase password is supplied **URL-encoded** (`@` → `%40`, `#` → `%23`)
because the DSN builder does not escape the password component.

**Render worker**

`WORKER_ID`, `WORKER_CONCURRENCY`, `REDIS_HOST/PORT/PASSWORD`, `REDIS_TLS=true`,
`API_INTERNAL_URL`, `API_TIMEOUT`, the same `MINIO_*` object-store settings and
`WORKER_API_TOKEN`.

**Render storage**

`RUSTFS_ACCESS_KEY`, `RUSTFS_SECRET_KEY`, `RUSTFS_VOLUMES=/data`,
`RUSTFS_CONSOLE_ENABLE=false`.

## 4. Durability and availability

| Concern | Behaviour | Mitigation / status |
|---------|-----------|---------------------|
| Database | Supabase Postgres, Alembic schema applied on API start | Durable |
| Queue | Upstash Redis, eviction disabled, auto-upgrade disabled | Durable across worker restarts |
| Idle spin-down | All three Render free web services sleep after ~15 minutes without traffic | Three Upstash QStash schedules ping `/health/live` (API, worker) and `/minio/health/live` (storage) every 10 minutes |
| Cold start | The platform proxy answers `502` while a container starts | `MinioArtifactStore` retries `502/503/504` with backoff and a 180 s read timeout |
| Storage volume | Render free web services have an ephemeral filesystem: a restart or deploy wipes RustFS `/data` | The store recreates the bucket and the API reports healthy; **previously stored objects are gone**. The application refuses to call a missing object clean (the artifact verify route reports the failure), but byte-level durability across restarts is not provided by the free tier |
| Lost bucket | RustFS restart can remove `droidtrace-artifacts` | `_ensure_bucket()` runs on health checks and before writes; `NoSuchBucket` on commit retries once after recreating |

The storage limitation is a platform constraint, not a code defect. A durable
deployment requires one of: a Render persistent disk on a paid instance, a
managed S3 bucket with static credentials, or an equivalent object store. Until
then, the deployment must be treated as a **demo environment**: artifacts
survive while the storage service stays warm, not across redeploys.

## 5. Deployment shape

- API and worker build from the repository (`backend/`, `worker/`) on every push
  to `main`; Render's Docker builder applies the service root directory.
- The API entrypoint (`backend/docker-entrypoint.sh`) runs
  `python scripts/migrate.py` (Alembic, advisory-locked) before uvicorn starts.
- The worker image creates its start wrapper before dropping to `appuser`; the
  process runs as a non-root user with `/tmp/droidtrace-scratch` as its only
  writable path.
- The storage service is pinned by image digest and exposes the S3 API and the
  `/minio/health/live` probe.

## 6. What is *not* deployed

- No AI provider: `/api/v1/reports/ai/status` reports the capability as
  unavailable; AI briefs cannot be generated in this deployment.
- No threat-intelligence provider or external egress: intel routes answer from
  local/allow-listed data only.
- No live ADB/Frida capture: dynamic-trace ingestion is not exercised because no
  device is attached.
- No persistent artifact volume (see §4).

## 7. Related documents

- `docs/deployment/OPERATIONS_RUNBOOK.md` — how to operate and verify.
- `docs/reports/DEPLOYMENT-RECOVERY-REPORT.md` — defects found and fixed while
  bringing the stack up.
- `docs/decisions/ADR-003-artifact-storage.md`, ADR-007 (no default egress),
  ADR-010 (AI cannot alter findings).
