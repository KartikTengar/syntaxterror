# ADR-011: Durable Job State Authority and the Worker Interface

**Status:** Accepted
**Date:** 2026-10-19
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 03 — Safe Analysis Job Orchestration
**Amends:** ADR-004 (§2 worker process model, §4 idempotency)

## Context

ADR-004 (Phase 03 plan) described a job model in which **Redis holds the
state** of a job:

```
job:{job_id}                   # HASH: status, payload, timestamps, retries, worker_id
job:{job_id}:lock              # SET with TTL (worker heartbeat)
job:{job_id}:events            # LIST of state transition events (audit)
```

and it listed, as a *positive* consequence, that the "Worker cannot reach
API, DB, internet, or Docker daemon", with the worker writing raw output
"directly to the artifact store" (or through an API callback).

Phase 02 established two facts that make that design unworkable as written:

1. **The database is already the authority for provenance.** `AnalysisRun` and
   `EngineRun` rows exist, with statuses, timestamps, engine versions, ruleset
   versions, config digests, findings summaries and `raw_output_object_id`. If
   the job state lived only in Redis, the Phase 02 provenance records and the
   job state would be two different truths that can disagree, and a case
   export would have to reconcile them.
2. **The worker needs to be recoverable.** A worker that dies mid-task must
   not strand the job. With the state in Redis, the recovery logic lives in
   Redis' key expiry, which cannot express "re-queue after the backoff", "do
   not retry a permanent failure", "record the failed attempt" or "the
   operator cancelled this".

Two further requirements from the Phase 03 plan make the Redis-only model
insufficient: *honest* state transitions (an invalid transition must be an
error, not a silent overwrite) and *per-attempt* history that a retry must
not erase. Both need transactional storage.

The worker also cannot have both "no access to the API" and "writes its
output somewhere the API can see". The plan resolves this itself (Phase 03
plan §3.3): "constrained analysis workers fetch internal artifact IDs and
write outputs through approved service interfaces".

## Decision

### 1. PostgreSQL is the authority; Redis is the dispatch channel

| Fact | Lives in | Why |
|---|---|---|
| Job and task state, lease, attempt counter, fencing token | PostgreSQL (`analysis_runs`, `engine_runs`) | Transactional, queryable, survives a Redis outage, already the provenance authority |
| Attempt history | PostgreSQL (`engine_run_attempts`) | Append-only; a retry never erases the previous attempt |
| State-transition log | PostgreSQL (`job_state_transitions`) | Append-only audit trail, correlated with `audit_events` |
| Worker liveness | PostgreSQL (`worker_heartbeats`) | The same authority as the work it performs |
| **Which task to run next** | Redis (`queue:jobs:{priority}`) | A transport, not a truth. Losing Redis delays work; it never loses it |

The Redis structures of ADR-004 are kept for the dispatch channel
(`queue:jobs:{priority}`), but the per-job hash, lock and event list are
**not** used as the state store.

### 2. The job row is the transactional outbox

A submission writes the job and its tasks in **one transaction** and only
then publishes the task ids to Redis. If publishing fails — Redis is down,
the API is killed between the commit and the publish — the task row is still
there, `queue_published_at` is still `NULL`, and the **reconciler** publishes
it on its next pass. The API never reports a job as accepted without it being
durably recorded, and a queue outage degrades latency rather than losing
work.

### 3. The worker talks to the API, not to the database and not to the store

The worker holds **no database credentials and no object-store credentials**.
It uses:

* Redis — to take an engine-run id off the dispatch queue;
* the API's **internal worker interface** — to claim a task, renew its lease,
  report a result, fetch the bytes of the artifact it was assigned, store its
  raw output, and report its liveness.

The interface is authenticated with a shared secret (`X-Worker-Token`) and
**fails closed**: with no token configured it refuses every call. It is
narrow — a worker can read exactly the artifact it was given, and it can
neither delete anything nor list cases.

This is the change from ADR-004's "the worker cannot reach the API". The
trade-off is one HTTP hop per lease renewal; at the scale this phase targets
that is acceptable, and it buys a strictly smaller blast radius: a
compromised worker cannot query the case database, cannot delete evidence,
and cannot reach the artifact store.

### 4. Leases, fencing tokens and at-least-once delivery

* **Claim** — atomic (`SELECT … FOR UPDATE`). Two workers racing for the
  same task produce exactly one winner; the loser gets a 409.
* **Lease** — a claim sets `lease_expires_at` and the worker renews it on
  every heartbeat. A worker that stops renewing is not trusted: the
  reconciler reclaims the task when the lease expires.
* **Fencing token** — every claim issues a random `dispatch_token`. Every
  later update must present it. A worker whose lease expired and whose task
  was taken over presents a stale token and is refused, so two workers can
  never write to the same active execution state.
* **Delivery is at-least-once.** A task is re-delivered when a worker dies
  mid-execution and when a worker finishes but fails to persist its result.
  Exactly-once is *not* claimed. The consequences are handled rather than
  hidden: the attempt history is append-only, a retry *replaces* the task's
  findings rather than appending to them, and raw output is content-addressed
  so the same bytes produced twice are the same object.

### 5. The state machine is explicit

Transitions are declared in `backend/src/droidtrace/services/job_state.py`
and enforced in the service layer, not implied by whichever code happens to
assign a status. An invalid transition raises `InvalidStateTransition`
(HTTP 409) instead of silently overwriting the current state. Terminal states
have no outgoing transitions, which is what makes a late worker update
harmless.

Re-opening a *finished* task is the one deliberate exception, and it has its
own assertion (`assert_operator_retry_transition`): an operator retry is a
deliberate, audited action, and it is still impossible for a worker to
resurrect a task on its own.

### 6. The reconciler is the self-healing component

A timer in the API process performs four passes: republish undispatched
work, reclaim expired leases, apply deadlines, and finalise cancellations
whose worker never came back. It takes row locks with
`FOR UPDATE SKIP LOCKED`, so several API replicas can run it concurrently.

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|---|---|---|---|
| Keep the state in Redis (ADR-004 as written) | Simple; fast | Two sources of truth with the Phase 02 provenance rows; no transactional attempt history; recovery cannot express backoff, cancellation or permanent-vs-transient failures | Rejected |
| Celery / Temporal / Kafka | Mature retries, scheduling | A new runtime and a new state store; ADR-002 deferred both; overkill for one job type | Rejected (unchanged from ADR-002) |
| The worker writes PostgreSQL directly | No HTTP hop; simplest data path | The worker would need database credentials and full write access to the case database; the transition rules would be split between two processes | Rejected — the API remains the only writer of job state |
| The worker writes the artifact store directly | Fewer hops for the output | The worker would hold object-store credentials, widening its blast radius to every case in the store | Rejected — the API stores the output, as a derived artifact of the input, keeping the Phase 02 provenance chain |
| A separate outbox table | Explicit | The task row already carries the outbox marker (`queue_published_at`); a second table would duplicate the same state | Rejected |
| Redis Streams / BullMQ | Consumer groups, acknowledgements | A second queue model to maintain, and the acknowledgement semantics would not replace the lease the database provides | Deferred — revisit only if Redis dispatch is shown to be the bottleneck |

## Consequences

### Positive

- One source of truth: the job state, the provenance and the audit trail live
  in the same database and in the same transaction.
- A queue outage delays work instead of losing it.
- A dead worker cannot strand a job: the lease expires and the reconciler
  reclaims it (demonstrated live).
- A zombie worker cannot corrupt a task: the fencing token refuses it.
- The worker's blast radius shrank: no database credentials, no object-store
  credentials, no Docker socket, no egress.
- The state machine is documented in one place and enforced everywhere.

### Negative

- One HTTP hop per heartbeat and per state change.
- The API is on the worker's critical path: if the API is down, no work
  progresses. (The work is still safe and still recoverable; it simply does
  not advance.)
- The internal worker interface is a second API surface that must be kept
  narrow and authenticated.

### Neutral

- Redis is still used and still required, but it is now a transport rather
  than a store. A Redis outage is a latency problem, not a data-loss problem.

## References

- ADR-002: Technology Stack (Redis, PostgreSQL, custom state machine)
- ADR-003: Artifact Storage (derived artifacts, content addressing)
- ADR-004: Job Queue and Worker Isolation Model (amended by this ADR)
- ADR-007: External Network Policy (the worker has no egress)
- Phase 03 plan: `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-03-SAFE_ANALYSIS_ORCHESTRATION.md`

---

*Decision recorded during Phase 03. The implementation is in
`backend/src/droidtrace/services/analysis_service.py`,
`backend/src/droidtrace/services/job_state.py`,
`backend/src/droidtrace/core/reconciler.py`,
`backend/src/droidtrace/api/v1/internal_worker.py` and
`worker/src/droidtrace/orchestrator/main.py`.*
