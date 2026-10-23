# The DroidTrace API reference

**Contract:** [`shared/api-contracts/openapi-v1.json`](../../shared/api-contracts/openapi-v1.json)
— 64 paths, 70 operations, generated from the application.
**Surface:** `/api/v1`. The liveness and readiness probes live outside
the versioned surface (`/health/live`, `/health/ready`) because they
belong to the deployment, not to the product.

The tables below give, for every route: who may call it, what it
returns, and what it does to the deployment. The machine-readable
contract is the authority on the request and response bodies; this
document is the authority on the *policy*.

**Reading the "Who" column**

| Word | Meaning |
|------|---------|
| *owner* | The principal that owns the case the object belongs to |
| *admin* | A principal with the `admin` role; it reaches every case |
| *any* | Any authenticated principal, but only for the cases it may see |
| *analyst+* | A principal whose role permits the action: `analyst` or `admin` |
| *worker* | The internal worker interface, closed unless `WORKER_API_TOKEN` is configured |

---

## Cases

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `GET` | `/cases` | any | the caller's cases | `limit`/`offset`; `include_deleted`; a foreign case is never in the list |
| `POST` | `/cases` | analyst+ | the created case | Needs the `create` permission; the creator becomes the owner; audited |
| `GET` | `/cases/{case_id}` | owner, admin | the case | A foreign case is `404` |
| `PATCH` | `/cases/{case_id}` | owner (write), admin | the case | Audited |
| `DELETE` | `/cases/{case_id}` | owner (archive), admin | `204` | A **soft** delete: the case stops being listed, its evidence stays |
| `POST` | `/cases/{case_id}/restore` | owner, admin | the case | Brings back a soft-deleted case |
| `POST` | `/cases/{case_id}/ownership` | admin | the case | Hands the case to another principal; audited with its reason |
| `GET` | `/cases/{case_id}/activity` | owner, admin | the audit trail of the case | Readable exactly like the case it describes |

## Artifacts

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `POST` | `/artifacts/upload` | owner (create), admin | the artifact | Streamed, validated, digested; the rate limit is `upload`; audited |
| `GET` | `/artifacts` | any | the caller's artifacts | `case_id` filter, `limit`/`offset` |
| `GET` | `/artifacts/{artifact_id}` | owner, admin | the artifact | |
| `GET` | `/artifacts/{artifact_id}/download` | owner, admin | the bytes | The export of evidence: audited with the digest |
| `GET` | `/artifacts/{artifact_id}/verify` | owner, admin | the verification | The digest is recomputed and compared; audited |
| `GET` | `/artifacts/case/{case_id}/manifest` | owner, admin | the detached manifest | Every artifact is verified on the way; audited as an export |
| `DELETE` | `/artifacts/{artifact_id}` | admin | `204` | Destroying an **original** needs the destructive policy; a refusal is audited. A *derived* artifact may be removed by an ordinary analyst |

## Analysis

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `POST` | `/analysis/jobs` | owner (create), admin | the job | Idempotent on the request; the rate limit is `analysis` |
| `GET` | `/analysis/jobs` | any | the caller's jobs | `case_id` and `status` filters; the count is the caller's count |
| `GET` | `/analysis/jobs/{job_id}` | owner, admin | the job and its tasks | |
| `GET` | `/analysis/jobs/{job_id}/history` | owner, admin | every attempt and transition | |
| `POST` | `/analysis/jobs/{job_id}/cancel` | owner (write), admin | the job | Audited |
| `POST` | `/analysis/jobs/{job_id}/retry` | owner (write), admin | the job | Only the failed and timed-out tasks are re-queued; audited |
| `GET` | `/analysis/jobs/{job_id}/findings` | owner, admin | the findings | Filterable by `engine`, `severity`, `normalizer_version`; carries the contract and normalizer versions |
| `GET` | `/analysis/jobs/{job_id}/finding-groups` | owner, admin | the groups | |
| `POST` | `/analysis/jobs/{job_id}/findings/{finding_id}/disposition` | owner (write), admin | the disposition | The analyst's conclusion; the finding itself is never rewritten; a refused disposition is audited |
| `GET` | `/analysis/jobs/{job_id}/dispositions` | owner, admin | the history | |
| `POST` | `/analysis/engine-runs/{engine_run_id}/renormalize` | owner (write), admin | the new representation | The raw report is re-normalized; the artifact is **not** scanned again; the previous representation stays |
| `GET` | `/analysis/queue` | any | the queue status | The counts are the caller's; the queue's own depth is the deployment's |
| `GET` | `/analysis/workers` | admin | the workers | The hostnames and versions of the workers are not the caller's business |

## Provenance

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `POST` | `/provenance/analysis-runs` | owner (create), admin | the analysis run | The artifact must belong to the case of the run |
| `GET` | `/provenance/analysis-runs/{run_id}` | owner, admin | the run | |
| `POST` | `/provenance/analysis-runs/{run_id}/start` | owner (write), admin | the run | |
| `POST` | `/provenance/analysis-runs/{run_id}/complete` | owner (write), admin | the run | The `score` in the body is the engine's own score; it is **not** the triage priority |
| `POST` | `/provenance/engine-runs` | owner (create), admin | the engine run | Idempotent on the key, **within the analysis run**; a second run of the same engine under the same run is `409` |
| `GET` | `/provenance/engine-runs/{run_id}` | owner, admin | the engine run | |
| `POST` | `/provenance/engine-runs/{run_id}/start` | owner (write), admin | the engine run | |
| `POST` | `/provenance/engine-runs/{run_id}/complete` | owner (write), admin | the engine run | |

## Graph, comparison, timeline

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `GET` | `/graph/cases/{case_id}` | owner, admin | the graph | The stored snapshot; it is immutable |
| `POST` | `/graph/cases/{case_id}/build` | owner (create), admin | the graph | The rate limit is `expensive`; audited |
| `GET` | `/graph/cases/{case_id}/nodes` | owner, admin | the nodes | |
| `GET` | `/graph/cases/{case_id}/edges` | owner, admin | the edges | |
| `GET` | `/graph/edges/{edge_id}/evidence` | owner, admin | the evidence behind the edge | The edge's own case decides, not the caller's query |
| `GET` | `/graph/cases/{case_id}/timeline` | owner, admin | the timeline | Every event carries its trace origin |
| `GET` | `/graph/cases/{case_id}/correlations` | owner, admin | the correlations | Heuristic; they never claim a causation |
| `POST` | `/comparisons` | owner (create), admin | the comparison | The rate limit is `expensive`; audited |
| `GET` | `/comparisons` | any | the caller's comparisons | |
| `GET` | `/comparisons/cases/{case_id}` | owner, admin | the comparisons of a case | |
| `GET` | `/comparisons/{comparison_id}` | owner, admin | the comparison | A comparison of another case is `404` |

## Scoring, opacity, coverage

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `GET` | `/scoring/cases/{case_id}` | owner, admin | the analysis surface | The three values — triage priority, opacity, coverage — are **separate** and are never merged into one number |
| `POST` | `/scoring/cases/{case_id}/compute` | owner (create), admin | the analysis surface | The rate limit is `expensive`; three audit events, one per value; the score is stored immutably under its policy digest |
| `GET` | `/scoring/cases/{case_id}/scores/{triage_score_id}/contributions` | owner, admin | the contributions | The explanation of the number; `truncated` says when it is not the whole explanation |

## Dynamic traces

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `POST` | `/dynamic-traces/cases/{case_id}/traces` | owner (create), admin | the trace | Bounded JSONL, digested, the rate limit is `upload` |
| `GET` | `/dynamic-traces/artifacts/{artifact_id}` | owner, admin | the trace status | |
| `POST` | `/dynamic-traces/artifacts/{artifact_id}/replay` | owner (create), admin | the replay initiation | Only a *committed* dynamic trace may be replayed |

## Retention

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `GET` | `/retention/policies/{case_id}` | owner, admin | the policy | |
| `POST` | `/retention/policies` | owner (archive), admin | the policy | |
| `POST` | `/retention/cases/{case_id}/soft-delete` | admin | the policy | The destructive policy applies |
| `POST` | `/retention/cases/{case_id}/restore` | admin | the policy | The destructive policy applies |
| `DELETE` | `/retention/cases/{case_id}` | admin | `204` | A **hard** delete: the destructive policy applies |
| `GET` | `/retention/cases/{case_id}/backup-info` | owner (export), admin | the backup information | |
| `POST` | `/retention/cases/{case_id}/backup` | owner (export), admin | the bundle | The rate limit is `expensive`; the bundle is a copy of the evidence, and it travels with the owner |
| `POST` | `/retention/backups/{backup_id}/restore` | owner (export), admin | the restored case | The bundle's own case decides; a restore never hands the case to the restorer |

## The worker interface

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `POST` | `/internal/worker/heartbeat` | worker | the heartbeat | Closed unless `WORKER_API_TOKEN` is configured; then `503 service_unavailable` |
| `POST` | `/internal/worker/engine-runs/{engine_run_id}/claim` | worker | the claim | The run's own case decides |
| `POST` | `/internal/worker/engine-runs/{engine_run_id}/heartbeat` | worker | the heartbeat | The lease is renewed |
| `POST` | `/internal/worker/engine-runs/{engine_run_id}/complete` | worker | the result | |
| `POST` | `/internal/worker/artifacts/raw-output` | worker | the stored object | Scoped to the engine run it names |
| `GET` | `/internal/worker/artifacts/{artifact_id}/content` | worker | the bytes | Only the artifact of the named engine run |

## Health

| Method | Path | Who | Returns | Notes |
|--------|------|-----|---------|-------|
| `GET` | `/api/v1/health` | any | the aggregate health | |
| `GET` | `/health/live` | any | the liveness | Outside the versioned surface |
| `GET` | `/health/ready` | any | the readiness | Outside the versioned surface |

---

## The state transitions a client can expect

| From | To | How |
|------|----|-----|
| `queued` | `running` | A worker claimed the task |
| `running` | `succeeded` / `failed` / `timed_out` | The worker completed it |
| `queued` / `running` | `cancelled` | The caller cancelled the job |
| `failed` / `timed_out` | `queued` | The caller retried the job |
| any | `failed` | The engine failed — never "clean" |

The client polls. The state is persisted, so a poll after a restart
returns the persisted state and not a lost one. **There is no SSE in
this release**: streaming was deliberately deferred (see the phase
report), because a stream that loses a transition is worse than a poll
that is one second late.

## Not in this release

- **SSE / progress streaming** — deferred; polling is the fallback.
- **A report endpoint** — Phase 13.
- **User accounts, OIDC, sessions** — API keys only; see ADR-006 §2.
- **Cursor pagination** — offset pagination; see the pagination contract.
