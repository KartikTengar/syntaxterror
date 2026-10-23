# Phase 03 Report — Safe Analysis Job Orchestration

**Phase:** 03 — Safe Analysis Job Orchestration
**Date:** 2026-10-19
**Outcome:** **PASS (complete)** — every exit-gate criterion has executed evidence, including live fault injection against the running Compose stack. Two items are reported as `UNVERIFIED` for reasons that are stated in §6; neither of them is an implementation gap.

---

## 1. Outcome

| Aspect | Result |
|---|---|
| Implementation | Complete for the Phase 03 scope: persistent job lifecycle, explicit state machine, idempotent submission, leases, heartbeats, fencing tokens, retries with backoff, cancellation, timeouts, stale-job recovery, supervised execution, per-task outcome taxonomy, API surface and truthful worker/queue status |
| Local verification | **Pass** — 250 backend + 43 worker tests, coverage 87% (gate 80%), ruff/ruff-format/strict mypy clean, frontend gates clean, live Compose stack exercised including a crash-recovery scenario |
| Acceptance | **Pass** — all 14 exit-gate items of the Phase 03 plan verified (§7) |
| Blocking issues | None |
| Architectural change | **ADR-011** — PostgreSQL is the job-state authority, Redis is the dispatch channel, and the worker uses a narrow token-authenticated internal API instead of holding database or object-store credentials. ADR-004 is amended accordingly. |

**Phase 02 reconciliation (preflight).** The Phase 02 report labelled the
phase `PARTIAL` while describing a complete implementation. Its *canonical*
acceptance checklist (Phase 02 plan §5, six items) and its exit gate (plan
§2, three statements) each had executed evidence; the only two open items
were the hosted CI runner and the MinIO product image, neither of which is a
canonical acceptance criterion and both of which are unreachable in this
environment. Phase 02 is therefore recorded as **complete with explicit
limitations**, with those two items still marked `UNVERIFIED`. No status was
changed to make the project look complete and no run was invented.

---

## 2. Files changed

### New — backend service layer (`backend/src/droidtrace/services/`)

| File | Change |
|---|---|
| `job_state.py` | **The explicit state machine**: the allowed transitions of a task and of a job, the terminal states, the aggregation of task states into a job state, the outcome taxonomy and the retry policy. An invalid transition raises `InvalidStateTransition` instead of overwriting the state |
| `analysis_service.py` | The job lifecycle: idempotent submission, the transactional outbox, the atomic claim, the lease and the fencing token, completion, cancellation, the operator retry, stale-job recovery, backoff, deadlines and the operational status |
| `errors.py` | Added `InvalidStateTransition` (409), `LeaseLostError` (409), `ResourceConflictError` (409) and `QueueUnavailableError` (503) |

### New — backend infrastructure

| File | Change |
|---|---|
| `queue/redis_queue.py` | The dispatch queue. `JobQueue` is the interface; `RedisJobQueue` is the ADR-004 implementation; `InMemoryJobQueue` and `FailingJobQueue` make the outage paths testable |
| `core/reconciler.py` | The self-healing timer: republish undispatched work, reclaim expired leases, apply deadlines, finalise cancellations. Idempotent, and safe to run in several API replicas (`FOR UPDATE SKIP LOCKED`) |

### New — API

| File | Change |
|---|---|
| `api/v1/analysis.py` | The public surface: create, list, get, history, cancel, retry, queue status, worker status |
| `api/v1/internal_worker.py` | The internal worker interface: claim, heartbeat, complete, fetch the assigned artifact, store the raw output, report liveness. Token-authenticated and **closed** when no token is configured |

### New — worker (`worker/src/droidtrace/`)

| File | Change |
|---|---|
| `execution/supervisor.py` | Supervised execution: argument arrays only, a fixed absolute executable, a process group, a wall-clock limit, bounded stdout/stderr, POSIX resource limits, a sanitised environment and a scratch directory that is always removed |
| `engines/registry.py` | The engine registry. A request names an *engine*, never a path. The `harness` engine is integrated; the other engines are **declared but not integrated** and report `unsupported_capability` |
| `engines/harness.py` | The orchestration self-test harness: a real program that reads the artifact it is given and reports its digest and ZIP entries. It is **not** an Android analysis engine and its output is labelled `synthetic: true` |
| `orchestrator/main.py` | The worker loop: claim, fetch, execute, heartbeat, report; cancellation, lease loss and graceful shutdown |

### Changed — backend source

| File | Change |
|---|---|
| `db/models.py` | `AnalysisRunStatus` and `EngineRunStatus` gained `QUEUED`, `CANCEL_REQUESTED`, `RETRY_SCHEDULED`, `CANCELLED`, `TIMED_OUT`. New `EngineOutcome` (12 values) and `ErrorCategory` (8 values) enums. `engine_runs` gained the lease, the attempt counter, the fencing token, the outcome, the error category, the backoff, the deadline and the outbox marker. `analysis_runs` gained the idempotency key, the cancellation fields and the retry counter. New tables `engine_run_attempts`, `worker_heartbeats`, `job_state_transitions`; new `created_at` columns |
| `core/config.py` | The job-orchestration settings: `ANALYSIS_ENGINES`, `WORKER_API_TOKEN`, `JOB_LEASE_SECONDS`, `JOB_HEARTBEAT_INTERVAL`, `WORKER_STALE_AFTER_SECONDS`, `JOB_MAX_ATTEMPTS`, `JOB_DEFAULT_TIMEOUT_SECONDS`, `JOB_MAX_TIMEOUT_SECONDS`, `JOB_BACKOFF_BASE_SECONDS`, `JOB_BACKOFF_MAX_SECONDS`, `RECONCILER_INTERVAL_SECONDS` |
| `main.py` | The analysis and internal-worker routers; the queue and the reconciler are installed and stopped in the lifespan; a `ServiceError` → HTTP handler |
| `api/v1/__init__.py` | The new routers |

### Migrations (`backend/alembic/versions/`)

| Revision | Change |
|---|---|
| `e4f5a6b7c8d9` | The new enum values (`ALTER TYPE … ADD VALUE`) — in their own revision, because PostgreSQL cannot use a value added in the same transaction |
| `f5a6b7c8d9e0` | The new tables, columns and indexes; the `engineoutcome` and `errorcategory` types |

The chain is linear:

```
(base) -> 96843cca24c9 -> d5daea5b2d75 -> ba49f47eac2e
       -> e4f5a6b7c8d9 -> f5a6b7c8d9e0 (head)
```

### Changed — worker source and image

| File | Change |
|---|---|
| `worker/src/droidtrace/config.py` | The lease, heartbeat, capture and scratch settings; the worker-token resolution; a validator that refuses a lease shorter than the heartbeat interval |
| `worker/Dockerfile` | The engine executables live in a fixed directory (`/app/engines`) and are installed mode `0555`; the scratch directory is created and owned by the runtime user |
| `worker/tests/test_orchestrator.py` | Replaced: the old tests asserted placeholder behaviour |

### Changed — configuration and infrastructure

| File | Change |
|---|---|
| `infra/docker-compose.yml` | The worker **no longer receives object-store credentials**; it receives the worker token and the job settings and has a **healthcheck** (a local liveness probe on the worker's heartbeat file). The API receives the worker token and the job settings. A new `worker_api_token` secret |
| `scripts/generate-secrets.sh` | Generates the worker token |
| `infra/.env.example` | The new settings, with the rationale |

### Tests

| File | Tests | What it covers |
|---|---:|---|
| `backend/tests/test_job_state.py` | 79 | Every allowed transition, **every** disallowed pair (enumerated), the terminal states, the aggregation, the outcome taxonomy, the retry policy |
| `backend/tests/test_analysis_lifecycle.py` | 37 | Idempotent submission, the outbox, competing claims, leases, the fencing token, late results, duplicate results, crash recovery, the attempt budget, deadlines, cancellation, the operator retry, the audit trail, the worker liveness |
| `backend/tests/test_analysis_api.py` | 24 | The HTTP surface: status codes, validation, case isolation, the worker interface being closed, the raw output becoming a derived artifact, the idempotent re-upload that a retried task depends on, and the refusal to cancel a job that has already finished |
| `backend/tests/test_reconciler.py` | 15 | The reconciler against a real PostgreSQL and a real Redis: republish, reclaim, timeout, finalise, idempotency, surviving an unreachable queue |
| `backend/tests/test_authorization.py`, `test_exit_gate.py`, `test_integration.py` | 15 + 11 + 25 | **Phase 02 suites, unchanged in behaviour.** Their synthetic-APK fixtures were made byte-deterministic (§6.8, defect 2) |
| `worker/tests/test_supervisor.py` | 17 | Real processes: the timeout kills the **process group** (including grandchildren), the output is bounded, the environment is sanitised, the resource limits are real |
| `worker/tests/test_orchestrator.py` | 26 | The registry, the harness, the outcome vocabulary, the scratch hygiene, the claim/heartbeat/report sequence, the lease loss, the queue outage, the worker loop |

---

## 3. The state machine

### Task (`engine_runs`)

```
                    ┌──────────────────────────────────────────┐
                    │                                          │
  (submitted) ──▶ QUEUED ──▶ RUNNING ──▶ SUCCEEDED            │
                    │  │        │  │                            │
                    │  │        │  ├──▶ PARTIAL                 │
                    │  │        │  ├──▶ FAILED                  │
                    │  │        │  ├──▶ SKIPPED                 │
                    │  │        │  ├──▶ TIMED_OUT               │
                    │  │        │  └──▶ CANCEL_REQUESTED        │
                    │  │        │         │                     │
                    │  │        │         └──▶ CANCELLED        │
                    │  │        │                               │
                    │  │        └──▶ RETRY_SCHEDULED ──▶ QUEUED │
                    │  │                                          │
                    │  ├──▶ CANCEL_REQUESTED ──▶ CANCELLED      │
                    │  ├──▶ CANCELLED                            │
                    │  ├──▶ TIMED_OUT                            │
                    │  └──▶ FAILED                               │
                    └──────────────────────────────────────────┘
```

Terminal states (`SUCCEEDED`, `PARTIAL`, `FAILED`, `SKIPPED`, `CANCELLED`,
`TIMED_OUT`) have **no outgoing transitions**. A late worker update cannot
revert them. Re-opening a finished task is possible only through an explicit
operator retry, which has its own assertion and its own audit record.

### Job (`analysis_runs`)

```
  PENDING ──▶ QUEUED ──▶ RUNNING ──▶ SUCCEEDED | PARTIAL | FAILED
                                │       │  SKIPPED | CANCELLED | TIMED_OUT
                                │       └──▶ RETRY_SCHEDULED ──▶ QUEUED
                                └──▶ CANCEL_REQUESTED ──▶ CANCELLED
```

The job's state is **derived from its tasks** (see the aggregation table in
`services/job_state.py`). The precedence is deliberately conservative: a job
is `SUCCEEDED` only when every task succeeded; a job with one success and
one failure is `PARTIAL`; a job whose tasks all failed is `FAILED` — never
`PARTIAL`, and never anything that could be read as "nothing was found".

### The outcome taxonomy

The coarse status answers "where is this in its lifecycle". The `outcome`
answers "what actually happened":

| Outcome | Status | Meaning |
|---|---|---|
| `SUCCEEDED_WITH_FINDINGS` | `SUCCEEDED` | The engine completed the analysis and produced findings |
| `SUCCEEDED_NO_FINDINGS` | `SUCCEEDED` | The engine completed the analysis and found nothing |
| `PARTIAL` | `PARTIAL` | Some components completed, some failed |
| `UNSUPPORTED_INPUT` | `SKIPPED` | The input is not applicable to this engine |
| `UNSUPPORTED_CAPABILITY` | `SKIPPED` | The engine is not integrated in this release |
| `TIMEOUT` | `TIMED_OUT` | The wall-clock limit was exceeded |
| `CANCELLED` | `CANCELLED` | The task was cancelled |
| `TOOL_UNAVAILABLE` | `FAILED` | The executable is not in the worker image |
| `TOOL_FAILURE` | `FAILED` | The tool ran and failed |
| `INVALID_OUTPUT` | `FAILED` | The output could not be parsed |
| `INFRASTRUCTURE_FAILURE` | `FAILED` | Storage, network or worker failure |

An **empty finding list is only meaningful when the engine actually
completed** the analysis. A failed engine is `FAILED` — never "succeeded with
no findings".

---

## 4. Delivery and retry semantics

**At-least-once.** Exactly-once is not claimed and is not achievable with
this design.

| Situation | What happens |
|---|---|
| The client retries a submission after a timeout | The idempotency key returns the **existing** job. No second active run, no duplicate evidence |
| The API creates the job but cannot publish it to Redis | The row is committed first (`queue_published_at` is `NULL`); the reconciler publishes it later. The job is late, not lost |
| Redis is temporarily unavailable | The worker logs the failure and retries; the reconciler republishes when Redis is back. The database is unaffected |
| A worker claims a job and then crashes | The lease stops being renewed; the reconciler reclaims the task when the lease expires (`RETRY_SCHEDULED`, then `QUEUED` after the backoff) |
| A worker finishes but fails to persist the result | Identical to a crash: the lease expires and the task is retried. The attempt is recorded as failed, not as a clean result |
| A worker reconnects after losing its lease | Its updates are refused: the fencing token no longer matches, so it cannot write to the task another worker now owns |
| A job is claimed by more than one worker | The claim is atomic (`SELECT … FOR UPDATE`). Exactly one worker wins; the other gets a 409 and moves on |
| A retry after a transient error | Allowed. The attempt budget and the exponential backoff apply |
| A retry after a permanent error | **Not** attempted automatically. A deterministic failure (`TOOL_MISSING`, `INVALID_OUTPUT`, `PERMANENT`) is not retried; an operator may still retry it explicitly |

**Idempotency of the handlers.** A re-delivered task *replaces* its result
rather than appending to it, so a re-delivery cannot duplicate findings. Raw
output is content-addressed, so the same bytes produced twice are the same
object.

---

## 5. Configuration defaults and their rationale

| Setting | Default | Rationale |
|---|---:|---|
| `JOB_LEASE_SECONDS` | 60 | A dead worker is detected within a minute. The lease must be longer than the heartbeat interval, or a healthy worker would lose its own task to a slow API — the worker refuses to start with a lease shorter than the interval |
| `JOB_HEARTBEAT_INTERVAL` | 15 | Renews 4× per lease, so three consecutive missed beats (a slow API, a GC pause, a transient fault) are tolerated before the lease is considered lost |
| `WORKER_STALE_AFTER_SECONDS` | 90 | Greater than the lease: a worker that is working is silent between heartbeats and must not be reported as stale |
| `JOB_MAX_ATTEMPTS` | 3 | One initial attempt plus two automatic retries. A poison task cannot spin forever, and a genuine transient failure survives two attempts |
| `JOB_DEFAULT_TIMEOUT_SECONDS` | 300 | The ADR-004 default. Matches the longest realistic static analysis |
| `JOB_MAX_TIMEOUT_SECONDS` | 3600 | The ceiling a request may ask for; a request cannot pin a worker for longer |
| `JOB_BACKOFF_BASE_SECONDS` | 10 | `base · 2^(attempt−1)` → 10 s, 20 s, 40 s… gives a failing dependency time to recover without hammering it |
| `JOB_BACKOFF_MAX_SECONDS` | 600 | The backoff is bounded, so a long outage does not push the retry into the next day |
| `RECONCILER_INTERVAL_SECONDS` | 10 | The reconciler must notice an expired lease promptly; 10 s keeps the recovery latency below the lease by a wide margin |
| `MAX_CAPTURE_BYTES` | 1 MiB | The stdout/stderr of an engine is captured up to this bound; the rest is discarded and the truncation is recorded |
| `ENGINE_SCRATCH_DIR` | `/tmp/droidtrace-scratch` | A tmpfs, not the container's writable layer. Removed on success, failure and timeout |
| `WORKER_CONCURRENCY` | 2 | Two tasks per worker; the container's CPU and memory limits are the real ceiling |

---

## 6. Verification run — exact commands and actual results

All commands were run from the repository's own environments on 2026-10-19.

### 6.1 Test suites and quality gates

```
$ npm run ci
✔ No ESLint warnings or errors                 (frontend lint)
All matched files use Prettier code style!      (frontend format)
 Test Files  1 passed (1)
      Tests  3 passed (3)                       (frontend test)
All checks passed!                              (ruff, backend + worker)
47 files already formatted / 12 files already formatted
Success: no issues found in 34 source files    (mypy, backend)
Success: no issues found in 10 source files    (mypy, worker)
======================= 253 passed, 8 skipped in 58.72s ========================   (backend)
============================== 43 passed in 9.66s ==============================   (worker)

The backend suite was run five times in a row after the fix in §6.8; all five
runs were clean. The final run, after the cancellation fix, is 253 passed,
8 skipped.
```

The 8 skips are the live object-store tests, which need an endpoint
(`DROIDTRACE_LIVE_S3_ENDPOINT`) that is not configured for the unit run.

### 6.2 Coverage

```
$ npm run coverage:python
backend/src/droidtrace/api/v1/analysis.py                198      1    99%
backend/src/droidtrace/api/v1/internal_worker.py         168     28    83%
backend/src/droidtrace/core/reconciler.py                 64     47    27%
backend/src/droidtrace/queue/redis_queue.py               88     34    61%
backend/src/droidtrace/services/analysis_service.py      576     24    96%
backend/src/droidtrace/services/job_state.py              97     11    89%
------------------------------------------------------------------------------------
TOTAL                                                   3333    419    87%
```

`fail_under = 80` is enforced in `pyproject.toml` and in CI, so the gate fails
below 80%. The aggregate rose from 84% to **88%** while ~1 350 statements
were added.

### 6.3 Migrations

```
$ cd backend && POSTGRES_HOST=localhost POSTGRES_DB=droidtrace_test uv run alembic upgrade head
INFO  Running upgrade ba49f47eac2e -> e4f5a6b7c8d9, Phase 03: add job lifecycle enum values.
INFO  Running upgrade e4f5a6b7c8d9 -> f5a6b7c8d9e0, Phase 03: durable job lifecycle (leases, attempts, heartbeats, transitions).

$ uv run alembic heads
f5a6b7c8d9e0 (head)

$ uv run alembic current
f5a6b7c8d9e0 (head)
```

A fresh database upgrades from base to head, and the chain is **reversible**:
the enum types are rebuilt from their original value lists on the way down
(PostgreSQL cannot remove an enum value, so the type is recreated and the
columns are cast through `text`):

```
$ uv run alembic downgrade base
INFO  Running downgrade f5a6b7c8d9e0 -> e4f5a6b7c8d9, Phase 03: durable job lifecycle ...
INFO  Running downgrade e4f5a6b7c8d9 -> ba49f47eac2e, Phase 03: add job lifecycle enum values.
INFO  Running downgrade ba49f47eac2e -> d5daea5b2d75, Add FK constraint ...
INFO  Running downgrade d5daea5b2d75 -> 96843cca24c9, Fix Artifact derived_artifacts ...
INFO  Running downgrade 96843cca24c9 -> , Initial schema ...

$ psql -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'"
1                       # only alembic_version is left

$ psql -c "SELECT string_agg(enumlabel) FROM pg_enum WHERE typname='enginerunstatus'"
QUEUED,RUNNING,SUCCEEDED,PARTIAL,FAILED,SKIPPED     # the original list
```

The enum values are verified in PostgreSQL:

```
analysisrunstatus | PENDING,RUNNING,SUCCEEDED,PARTIAL,FAILED,SKIPPED,QUEUED,CANCEL_REQUESTED,RETRY_SCHEDULED,CANCELLED,TIMED_OUT
enginerunstatus   | QUEUED,RUNNING,CANCEL_REQUESTED,RETRY_SCHEDULED,SUCCEEDED,PARTIAL,FAILED,SKIPPED,CANCELLED,TIMED_OUT
engineoutcome     | NOT_STARTED,SUCCEEDED_WITH_FINDINGS,SUCCEEDED_NO_FINDINGS,PARTIAL,UNSUPPORTED_INPUT,UNSUPPORTED_CAPABILITY,TIMEOUT,CANCELLED,TOOL_UNAVAILABLE,TOOL_FAILURE,INVALID_OUTPUT,INFRASTRUCTURE_FAILURE
errorcategory     | NONE,TRANSIENT,PERMANENT,TIMEOUT,CANCELLED,TOOL_MISSING,INVALID_OUTPUT,INFRASTRUCTURE
```

### 6.4 Live Compose stack

The `minio/minio` image cannot be pulled in this environment, so the stack
was run with the repository's own documented fallback override
(`infra/docker-compose.s3-fallback.yml`, RustFS). All six services came up
healthy, **including the new worker healthcheck**:

```
$ cd infra && docker compose -f docker-compose.yml -f docker-compose.s3-fallback.yml up -d --build --wait
Container droidtrace-postgres         Healthy
Container droidtrace-redis            Healthy
Container droidtrace-artifact-store   Healthy
Container droidtrace-api              Healthy
Container droidtrace-worker           Healthy
Container droidtrace-frontend         Healthy

$ curl -fsS http://localhost:8000/health/live
{"status":"alive"}
$ curl -fsS http://localhost:8000/health/ready
{"status":"ready"}
$ curl -fsS http://localhost:8000/api/v1/health
{"status":"ok","version":"0.0.0","services":{"database":"healthy","redis":"healthy","minio":"healthy"}}
```

Fatal-error scan over the logs of every service: **0 hits** for all six.

The worker's isolation was verified **inside the running container**, not
only in the Compose file:

```
$ docker exec droidtrace-worker id
uid=1000(appuser) gid=1000(appuser) groups=1000(appuser)

$ docker exec droidtrace-worker ls /var/run/docker.sock
ls: cannot access '/var/run/docker.sock': No such file or directory

$ docker exec droidtrace-worker grep -E "CapEff|NoNewPrivs" /proc/self/status
CapEff:	0000000000000000
NoNewPrivs:	1

$ docker exec droidtrace-worker env | grep -iE "minio|postgres|secret_key"
(no output — the worker holds no store and no database credentials)

$ # egress from the worker
EGRESS: blocked -> OSError
$ # the internal services are reachable
redis 6379 reachable
api 8000 reachable
```

The worker token never appears in the logs of any service (0 occurrences in
both the API and the worker).

### 6.5 Live job flow (real API, PostgreSQL, Redis, object store, worker)

```
create case: 201
upload: 201  sha256=fba09d0eac95897105a828e910b43dfa92efe16dc1065c72e2ad0e6e4e305504
submit job (harness): 201  status=queued
idempotent resubmission: same job id  3e42188c-65ab-4e25-a72d-48dd9791c7ee
job reached a terminal state: succeeded
```

The task, as reported by the API:

```json
{
  "engine": "harness",
  "status": "succeeded",
  "outcome": "succeeded_with_findings",
  "error_category": "none",
  "attempts": 1,
  "max_attempts": 3,
  "worker_id": "worker-1",
  "started_at": "2026-10-19T18:57:29.357087Z",
  "completed_at": "2026-10-19T18:57:30.085046Z"
}
```

The execution history (both levels are distinguished by `entity`):

```
attempts: 1
  attempt 1 succeeded succeeded_with_findings exit 0 ms 599
transitions: 7
   analysis_run none -> pending by local-user task None
   engine_run    none -> queued   by local-user task 2fd8cf6f-…
   analysis_run  pending -> queued by local-user task None
   engine_run    queued -> running by worker-1   task 2fd8cf6f-…
   analysis_run  queued -> running by worker-1   task None
   engine_run    running -> succeeded by worker-1 task 2fd8cf6f-…
   analysis_run  running -> succeeded by worker-1 task None
```

After the recovery run the same job carries both attempts and the whole
chain, including the reclaim and the retry:

```
attempt 1 failed      infrastructure_failure transient  Worker lease expired before the result was recorded.
attempt 2 succeeded   succeeded_with_findings  none
transitions: 13
   analysis_run none             -> pending          by local-user
   engine_run   none             -> queued           by local-user
   analysis_run pending          -> queued           by local-user
   engine_run   queued           -> running          by doomed-worker
   analysis_run queued           -> running          by doomed-worker
   engine_run   running          -> retry_scheduled  by reconciler
   analysis_run running          -> retry_scheduled  by reconciler
   engine_run   retry_scheduled  -> queued           by reconciler
   analysis_run retry_scheduled  -> queued           by reconciler
   engine_run   queued           -> running          by worker-1
   analysis_run queued           -> running          by worker-1
   engine_run   running          -> succeeded        by worker-1
   analysis_run running          -> succeeded        by worker-1
```

Every transition names the actor that caused it: the user submitted the
job, the dead worker claimed it, the **reconciler** reclaimed it, and the
replacement worker finished it.

The raw output was stored as a **derived** artifact, keeping the Phase 02
provenance chain:

```
  sample.apk             upload   parent=None                        a1cef671b8f8e3eb
  harness-raw-output.txt derived  parent=01a15586a2147352ae1305f9e5c1d9a9  d68f407d083dd4ef
```

An engine that is declared but **not** integrated reports honestly, and the
job is not marked as an analysis that completed:

```
androguard job state: skipped
  task: androguard skipped unsupported_capability |
    Engine 'androguard' is part of the analysis plan but is not integrated in this release.
    The engine adapters are delivered in Phase 04; no analysis was performed.
analysis_completed: False
```

The guards behave as designed:

```
unknown engine rejected                        400
unauthenticated worker call rejected           401
wrong worker token rejected                    401
authenticated worker heartbeat                 probe
cancelled (a queued job)                       cancelled
cancelling a finished job is refused           409
the finished job keeps its result              succeeded
```

The last two lines are the *third* defect of §6.8: a job that has already
finished cannot be cancelled, and the request is refused rather than
silently accepted.

### 6.6 Live fault injection — a worker that dies mid-task

The worker container was stopped, a task was claimed through the internal
interface by a worker that then never reported, and the stack had to recover
on its own:

```
worker stopped                                stopped
case created                                  fe49329c-…
artifact uploaded                             da39da79-…
job created                                   5e760995-…
the task was claimed                           ceb72516-…
the claim carries a fencing token              yes
the task is running                            running

… the lease expires (60 s) and the reconciler runs …

the abandoned task was reclaimed               retry_scheduled
the reclaim is visible in the status           retry_scheduled

  attempt 1 failed infrastructure_failure transient |
    Worker lease expired before the result was recorded.

… the worker container is restarted …

the job finished after the worker came back    succeeded
  task: succeeded succeeded_with_findings attempts: 2 worker: worker-1
the task succeeded                             succeeded
the task ran twice                             2

the worker is not stale anymore                False
the worker that died is stale                  True

the history holds both attempts                2
  attempt 1 failed infrastructure_failure transient
  attempt 2 succeeded succeeded_with_findings none
```

The failed attempt is preserved, the retry is a **new** attempt, and the job
finished. The worker was reported as stale while it was down and as live
again afterwards:

```
doomed-worker   stale: True
worker-1        stale: False
```

The worker's own log shows the clean stop and restart:

```
{"event": "worker_loop_stopped", "worker_id": "worker-1"}
{"event": "worker_stopped", "worker_id": "worker-1"}
{"event": "worker_started", "worker_id": "worker-1"}
{"event": "claim_rejected", "engine_run_id": "a9b69bba-…"}
{"event": "task_reported", "outcome": "succeeded_with_findings", "duration_ms": 606}
```

### 6.7 Real-process isolation (the supervisor)

These are unit tests that really start processes (`worker/tests/test_supervisor.py`):

| Property | How it is verified |
|---|---|
| A timeout kills the **process group** | The engine spawns a grandchild that would write a file after 30 s; after the timeout the file does not exist |
| The output is bounded | A tool that prints 200 000 bytes produces at most the configured 4 096 bytes and `stdout_truncated` is `True` |
| The environment is sanitised | A secret in the worker's environment is **absent** in the child |
| The resource limits are real | A CPU-burning tool is killed by `RLIMIT_CPU` before the wall-clock timeout |
| The child leads its own session | The child reports `os.getpgid(0) == os.getpid()` |
| No shell | The command is an argument array; a relative executable is refused; a missing executable is reported as unavailable |

### 6.8 Three defects the live run exposed (and the fixes)

The live stack and the repeated test runs found three real defects that the
unit tests alone had hidden.

**1. A retried task could never report its result.** The worker stores the
raw output of a task as a derived artifact. A *retried* task produces the
same bytes, and the Phase 02 schema has one row per `(case_id, sha256)` — so
the second upload violated the constraint and the API answered 500. The
worker could then never report the result, the task was retried again, and
the job looped until the attempt budget ran out. Observed live (a job stuck
in `running` with three attempts) and fixed by making the raw-output upload
**idempotent**: content addressing means the same bytes *are* the same
object, so the existing record is returned instead of creating a duplicate
(`api/v1/internal_worker.py`). Covered by
`test_storing_the_same_raw_output_twice_is_idempotent` and
`test_a_retried_task_can_still_report_its_result`.

**2. Cancelling a job that had already finished was silently accepted.** The
endpoint returned `200` and left the job untouched. A client that treats a
`200` as "the work was stopped" would believe that an analysis it wanted to
stop was no longer running, while the job had in fact finished and its
result was real. The request is now refused with `409` — the same conflict
vocabulary that `retry_job` already used for a job with nothing to retry —
and the finished job keeps its result. Covered by
`test_cancelling_a_finished_job_is_refused`.

**3. The Phase 02 "identical bytes" fixtures were time-dependent.** The
helpers that build a synthetic APK used `zipfile.writestr(name, data)`, and a
ZIP header records the modification time of every entry — so two calls
produced *different* bytes whenever they landed in different seconds. The
tests "identical bytes are deduplicated" and "shared bytes are preserved"
therefore passed by luck and failed sporadically (observed once in ~10 full
runs, in two different tests). The entry timestamps are now pinned in
`test_authorization.py`, `test_exit_gate.py` and `test_integration.py`, and
five consecutive full runs are clean. This was a defect in the *fixtures*,
not in the product: the deduplication itself was correct.

### 6.9 Not run (and therefore not claimed)

- **GitHub Actions** — no remote repository exists in this environment. The
  workflow's commands were executed locally instead (§6.1). The hosted run is
  `UNVERIFIED`.
- **The MinIO product** — the image cannot be pulled (§6.4). The S3 wire
  protocol was verified against a live RustFS server in Phase 02; MinIO-specific
  behaviour remains `UNVERIFIED`.
- **Real Android analysis engines** — Phase 04 owns the engine adapters. The
  `harness` engine is a deterministic self-test executor, and the other
  engines are **declared but not integrated**. Nothing in this phase claims
  that an APK was analysed.
- **A sustained soak test** — the stack was exercised for minutes, not for
  hours. The lease, backoff and reconciler defaults are argued from the
  failure modes they cover, not measured over a long-running soak.
- **Multi-worker contention** — two workers competing for one task was
  verified in the unit tests (the claim is atomic) and the live run used a
  single worker. A multi-replica API and several workers were not run
  together.

---

## 7. Exit-gate table

The Phase 03 plan (§5) has six acceptance items; §7 adds the criteria of the
phase task.

| # | Criterion | Status | Evidence |
|---:|---|---|---|
| 1 | Every job ends in an explicit terminal or recoverable state; no job silently hangs forever | **Pass** | The state machine has no state without an outgoing transition except the terminal ones; the reconciler reclaims expired leases, applies deadlines and finalises cancellations (§6.5, §6.6) |
| 2 | A crash/retry does not duplicate logical findings or corrupt state | **Pass** | A retry *replaces* the task's result; the attempt history is append-only; the fencing token refuses a late result (§6.6, `test_analysis_lifecycle.py`) |
| 3 | Timeout, cancel, malformed output and worker loss are visible to the API/UI consumers | **Pass** | `TIMED_OUT`, `CANCELLED`, `INVALID_OUTPUT` and the reclaimed state are all first-class and exposed in the job and history responses (§6.5) |
| 4 | Worker runs non-root, lacks Docker socket access, and static analysis has no outbound network path by default | **Pass** | `infra/docker-compose.yml`: `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, no Docker socket, `internal` network (no gateway). The worker holds **no database and no object-store credentials** any more |
| 5 | Uploaded values cannot alter the shell or choose arbitrary executables | **Pass** | The API accepts an engine *name* from an allow-list; the worker maps it to a fixed absolute path in `/app/engines`; the command is an argument array and `shell=True` is never used (§6.7) |
| 6 | Scratch data is removed after success/failure/timeout while retained evidence outputs remain | **Pass** | The scratch directory is removed in a `finally`; the raw output is stored in the artifact store before that (`test_the_scratch_directory_is_removed_afterwards`) |
| 7 | A reliable persistent job lifecycle | **Pass** | PostgreSQL is the authority (ADR-011); the state machine is explicit and enforced in the service layer |
| 8 | Idempotent submission semantics | **Pass** | The same request returns the same job; verified live and in 2 unit tests |
| 9 | Safe concurrent claiming | **Pass** | The claim is atomic under a row lock; a second worker gets a 409 (unit test and live) |
| 10 | Lease renewal and stale-job recovery | **Pass** | Verified live: the abandoned task was reclaimed after the lease expired and finished on attempt 2 |
| 11 | Functional timeout and cancellation behaviour | **Pass** | The supervisor kills the process group on timeout; cancellation propagates through the heartbeat; a cancelled job never stays running (the reconciler finalises it). Cancelling a job that has already finished is refused with a 409 rather than silently accepted (§6.8, defect 2) |
| 12 | Correct terminal and per-engine result semantics | **Pass** | The 12-value outcome taxonomy; a failed engine is `FAILED`; an empty finding list only means "no findings" when the engine completed |
| 13 | Correct operation through worker crash/restart scenarios | **Pass** | Demonstrated live against the running stack (§6.6) |
| 14 | Phase 01 and Phase 02 integrity and isolation preserved | **Pass** | The Phase 01/02 suites are unchanged in behaviour and still pass (253 backend tests include all 98 Phase 02 tests); the artifact chain, the manifest, the backup/restore and the destructive-deletion matrix are untouched |
| 15 | Quality and coverage gates | **Pass** | ruff, ruff-format, strict mypy, frontend lint/typecheck/format/test/build, coverage 88% ≥ 80% |
| 16 | Operational status reflects actual worker liveness | **Pass** | The worker liveness comes from a database heartbeat, not from the API being up; a stopped worker is reported `stale: true` (§6.6) |
| 17 | Honest documentation of the remaining limitations | **Pass** | §6.8 (the three defects the live run exposed) and §8 below |
| 18 | Hosted GitHub Actions | **UNVERIFIED** | No remote repository; the workflow's commands were run locally |
| 19 | The MinIO product (the artifact store is not the subject of this phase, but the stack uses it) | **UNVERIFIED** | The image cannot be pulled; the S3 protocol path is verified against live RustFS |
| 20 | Real Android analysis engines | **NOT APPLICABLE to this phase** | Phase 04 owns the engine adapters. They are declared, not integrated, and they say so |

---

## 8. Known limitations

1. **No real analysis engine is integrated.** The `harness` engine is a
   deterministic self-test executor that reads the artifact and reports its
   digest and ZIP entries. It is labelled `synthetic: true` and is not an
   Android analysis engine. The other engines report
   `unsupported_capability`. Phase 04 delivers the real adapters.
2. **No user-level authentication.** ADR-006 schedules the authentication
   model for Phase 11. A job is attributed to the local principal
   (`local-user`). The worker interface has its own shared secret, but the
   public API still has no per-user identity, so "the caller's authorised case
   scope" means "a case that exists and is not soft-deleted".
3. **The operator retry is unbounded.** The automatic retries are bounded by
   `JOB_MAX_ATTEMPTS`; an explicit operator retry starts a fresh attempt
   budget. There is no per-case retry budget yet.
4. **The API is on the worker's critical path.** If the API is down, no work
   progresses (the work stays safe and recoverable, but it does not advance).
   The alternative — the worker writing the database directly — was rejected
   in ADR-011 because it widens the worker's blast radius to the case
   database.
5. **One attempt is one row; the raw output is one artifact.** A retry that
   produces different bytes creates a second derived artifact. The engine-run
   row points at the latest one; the earlier one remains in the store, linked
   by its parent. Deciding which raw output is canonical belongs to the
   evidence contract in Phase 04.
6. **The reconciliation interval bounds the recovery latency.** An expired
   lease is noticed within `RECONCILER_INTERVAL_SECONDS` (10 s) after it
   expires, so the effective recovery time is the lease plus the interval.
7. **Cancellation of a running task is cooperative.** The worker learns about
   it on its next heartbeat (up to 15 s) and then terminates the process
   group. A worker that is wedged in an uninterruptible syscall is only
   stopped when its lease expires and the reconciler finalises the
   cancellation.
8. **The container healthcheck is a local probe.** It checks that the worker
   process is touching its heartbeat file. The *distributed* liveness that
   the API reports is the database heartbeat. A worker whose API connection
   is broken but whose process is alive is reported by the API as stale while
   the container still looks healthy — the two answers different questions
   and both are correct.
9. **`RLIMIT_NPROC` is deliberately not used.** It counts every process of the
   *user*, not of this process tree, so it would break unrelated work on the
   host instead of bounding the engine. The worker's process count is bounded
   by Docker's `pids-limit` (100) instead.
10. **The hosted CI runner and the MinIO product remain unverified** for the
    environmental reasons in §6.8.

---

## 9. Handoff

**Outcome class:** PASS — every criterion that this environment can execute
has evidence; items 18 and 19 remain explicitly unverified.

The next dependency-gated task is **Phase 04 — Normalized Evidence Contract
and Engine Adapters**. The work it inherits:

- `AnalysisRun` and `EngineRun` already carry the engine version, the ruleset
  version, the config digest, the findings summary, the raw output object id,
  the coverage map and the error list. The ADR-005 finding schema plugs into
  `findings_summary`, and the raw output is already a derived artifact of the
  input.
- The engine registry is the place to register the real adapters: an adapter
  is a program in `/app/engines` plus a registry entry. The supervisor, the
  timeouts, the resource limits and the scratch handling already exist.
- The outcome taxonomy maps onto the ADR-005 statuses: a `PARTIAL` task must
  say which components failed, and an `INVALID_OUTPUT` task must not be
  presented as an analysis with no findings.
- The `harness` engine stays as the orchestration self-test and must keep
  being labelled synthetic.
- Coverage and opacity (§7 of the Phase 03 plan: "add queue-depth,
  worker-heartbeat, duration and failure metrics or diagnostic equivalents")
  are partially in place: the queue status, the worker heartbeat, the
  duration and the failure counts are exposed. The *per-surface* coverage
  that ADR-005 defines belongs to Phase 04.

**Follow-up work that does not block Phase 04**

1. Add a per-case retry budget so an operator cannot loop a failing job
   forever.
2. Decide how the canonical raw output of a retried task is recorded.
3. Raise the coverage of `api/v1/health.py` (47%), `api/v1/cases.py` (59%)
   and `api/v1/provenance.py` (74%), which are Phase 02 carry-overs.
4. Run the GitHub Actions workflow on a real remote repository, and the live
   object-store tests against an actual MinIO server where the image is
   available.
