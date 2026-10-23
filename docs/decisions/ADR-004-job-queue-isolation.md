# ADR-004: Job Queue and Worker Isolation Model

**Status:** Accepted (amended by ADR-011)
**Date:** 2026-10-18
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 03 — Safe Analysis Orchestration

> **Amendment (2026-10-19, Phase 03).** This ADR was written before the
> Phase 02 provenance schema existed. Two of its decisions did not survive
> contact with the implementation and are **superseded by ADR-011**:
>
> 1. §1 and §2 keep the *job state* in Redis (`job:{job_id}` hash, lock,
>    events list). The implementation keeps the **state in PostgreSQL** and
>    uses Redis only as the **dispatch channel**, because the Phase 02
>    provenance rows and the job state would otherwise be two truths that can
>    disagree, and because lease recovery, per-attempt history and the
>    explicit state machine all need transactional storage.
> 2. §2's "Worker cannot reach API, DB, internet, or Docker daemon" is
>    narrowed: the worker still has **no database credentials, no
>    object-store credentials, no Docker socket and no egress**, but it does
>    use a narrow, token-authenticated **internal API** to claim work and
>    store its output — as the Phase 03 plan itself requires ("write outputs
>    through approved service interfaces").
>
> The queue structures (`queue:jobs:{priority}`), the worker isolation
> model, the state-machine intent, the idempotency key and the
> "no built-in retries, explicit policy" decision all stand as written.

## Context

Analysis jobs (static, dynamic, evasion, certificate, SCA) must:
- Run **outside the API process** — uploaded code never executes in trusted context
- Be **individually bounded** — CPU, memory, time, disk, network limits per job
- Report **honest state transitions** — QUEUED → RUNNING → (PARTIAL/FAILED/SKIPPED/SUCCEEDED)
- Preserve **raw engine output** — never lose data even if normalization fails
- Support **idempotency** — safe retry without duplicate side effects
- Enable **priority** — user-facing triage vs. background bulk

## Decision

### 1. Queue: Redis + Custom State Machine (No Celery/Temporal in Phase 1–3)

**Redis Data Structures:**
```
queue:jobs:{priority}          # LIST of job_ids (LPUSH/RPOP for FIFO per priority)
job:{job_id}                   # HASH: status, payload, timestamps, retries, worker_id
job:{job_id}:lock              # SET with TTL (worker heartbeat)
job:{job_id}:events            # LIST of state transition events (audit)
job:{job_id}:result            # STRING (JSON) — normalized findings summary
job:{job_id}:raw_output_ref    # STRING — artifact_store object_id for raw engine output
worker:{worker_id}:heartbeat   # KEY with TTL — liveness
```

**Job Payload (JSON):**
```json
{
  "job_id": "uuid-v7",
  "case_id": "uuid",
  "artifact_id": "uuid",
  "engine": "androguard|quark|apkid|certificates|sca|evasion|custom",
  "engine_version": "3.3.5",
  "ruleset_version": "2024.10",
  "config_digest": "sha256:...",
  "priority": 10,
  "timeout_seconds": 300,
  "resource_limits": {"cpu_seconds": 120, "memory_mb": 2048, "disk_mb": 512},
  "idempotency_key": "sha256:{artifact_id}:{engine}:{engine_version}:{ruleset_version}:{config_digest}"
}
```

### 2. Worker Process Model

**Each worker:**
- Runs as **separate container** (Docker Compose: `worker` service, scalable)
- **No network egress** (network_mode: "none" or isolated bridge with no gateway)
- **No Docker socket access** — cannot spawn containers
- **Resource limits** via Docker `--cpus`, `--memory`, `--pids-limit`, `--ulimit`
- **Filesystem**: Read-only root; writable `/tmp` (tmpfs, size-limited); artifact store mounted read-only for input, write-only for derived output (via API callback)
- **Communication**: Polls Redis queue; updates job hash; writes raw output to artifact store via authenticated API call (or direct FS if local adapter)

**Job Execution Flow:**
```
1. Worker claims job (Lua script: atomic check-and-set status QUEUED→RUNNING)
2. Worker fetches artifact bytes via API (signed URL or direct FS read)
3. Worker writes to isolated /tmp/work/{job_id}/
4. Worker runs engine via subprocess (NO shell=True; args list; timeout)
5. Engine stdout/stderr → captured; raw output → artifact store (derived artifact)
6. Worker normalizes → findings JSON → writes to job:{job_id}:result
7. Worker updates job status: SUCCEEDED | PARTIAL | FAILED | SKIPPED
8. Worker releases lock; next poll
```

### 3. State Machine (Explicit, No Implicit Transitions)

```
QUEUED → RUNNING → SUCCEEDED
                ↘ PARTIAL   (some engines succeeded, some failed)
                ↘ FAILED    (engine crashed, timeout, OOM, validation error)
                ↘ SKIPPED   (engine not applicable, e.g., no DEX for APKiD)
```

**Terminal states:** SUCCEEDED, PARTIAL, FAILED, SKIPPED
**No "CLEAN" or "PASS" state** — findings carry their own severity/confidence.

### 4. Idempotency

- `idempotency_key` = hash of (artifact_id, engine, engine_version, ruleset_version, config_digest)
- On job submit: `SETNX job:idemp:{key} {job_id}` — if exists, return existing job_id
- Worker checks key before work; if completed, returns cached result

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **Celery + Redis** | Mature, retries, scheduling | Complex; broker+result backend; worker runs in same trust zone | Rejected — overkill; custom state machine simpler for audit |
| **Temporal** | Durable execution, retries, visibility | Heavy; new runtime; over-engineered for Phase 3 | Deferred — evaluate if workflow complexity grows |
| **Direct API calls (no queue)** | Simple | No durability; API process does work (violates isolation) | Rejected |
| **Database-backed queue (SKIP LOCKED)** | ACID, no Redis | Polling overhead; less natural for priority queues | Rejected — Redis already in stack for caching |

## Consequences

### Positive
- **Strong isolation**: Worker cannot reach API, DB, internet, or Docker daemon
- **Honest states**: PARTIAL/FAILED/SKIPPED are first-class; no silent "success"
- **Raw output preserved**: Every engine run produces artifact-store object (even on failure)
- **Replayable**: Idempotency key enables safe re-analysis after engine/rule updates
- **Observable**: Redis structures inspectable; events list = audit trail

### Negative
- **Custom code**: More boilerplate than Celery — *mitigated: small, focused, well-tested*
- **No built-in retries**: Explicit retry policy in worker (max 2, exponential backoff) — *explicit is better*
- **Priority inversion**: High-priority jobs wait for low-priority if single worker — *mitigated: multiple workers, priority queues*

### Risks
- **Worker crash mid-job**: Job stays RUNNING → stale lock TTL expires → re-queued — *idempotency key prevents duplicate work*
- **Resource limit evasion**: `subprocess` may fork — *`--pids-limit` + `prlimit` in subprocess wrapper*
- **Artifact store access**: Worker needs write access for derived artifacts — *API callback with scoped token; or direct FS with append-only mount*

## Validation

- [ ] Worker container starts with `--network=none`, `--cpus=1`, `--memory=2g`, `--pids-limit=100`
- [ ] Job submit → queue → worker picks up → status transitions recorded in Redis
- [ ] Engine timeout → job status FAILED; raw output stored; API not blocked
- [ ] OOM kill → Docker kills worker; job re-queued after lock TTL; idempotency prevents duplicate
- [ ] Idempotency: Submit same job twice → same job_id returned; second submit no new work
- [ ] Network egress test: Worker `curl example.com` → fails (no route)

## References

- Phase 03 plan: `PHASE-03-SAFE_ANALYSIS_ORCHESTRATION.md` §3–5
- Phase 04 plan: `PHASE-04-EVIDENCE_CONTRACT_ENGINE_ADAPTERS.md` (engine adapters run in worker)
- ADR-002: Technology Stack (Redis, Docker)
- ADR-003: Artifact Storage (worker writes derived artifacts)
- ADR-007: External Network Policy (worker has no egress)

---

*Decision recorded during Phase 00. Implementation in Phase 03. Revisit Temporal/Celery if workflow complexity exceeds custom state machine capacity.*