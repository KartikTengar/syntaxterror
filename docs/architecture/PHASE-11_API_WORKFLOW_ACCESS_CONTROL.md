# Phase 11: Case Workflow, Versioned API Contracts and Access Control

**Status:** implemented
**Date:** 2026-10-22
**Plan:** `DroidTrace_Detailed_Phase_Plans/PHASES/PHASE-11-API_WORKFLOW_ACCESS_CONTROL.md`
**Decision:** [ADR-014](../decisions/ADR-014-authorization-model.md)
**Report:** [`docs/reports/PHASE-11-REPORT.md`](../reports/PHASE-11-REPORT.md)

---

## 1. The shape of the phase

Phase 10 made the numbers explainable. Phase 11 makes them *reachable*:
a versioned API, one error shape, one authorization policy, an audit
trail that cannot be rewritten, and limits on the operations that cost
something.

The phase is seven slices, and each one is a thing a user of the API
would notice:

| Slice | What it delivers |
|-------|-----------------|
| **A — the error contract** | One envelope, one stable code vocabulary, a correlation id, a `retryable` flag, field-level validation detail |
| **B — the contract** | A generated, published OpenAPI document and a drift check in CI |
| **C — the identity and the policy** | The principal, the roles, the ownership, the order of the checks |
| **D — the routes** | Every route of the workflow authorized, with the case scoping the object routes |
| **E — the limits** | The upload, analysis and expensive-operation limits, and the startup refusal of an unsafe configuration |
| **F — the trail** | The audit events, the disposition history, and the append-only guard |
| **G — the frontend and the documentation** | A typed client, the error handling in the UI, the API reference, the policy, the catalogue |

## 2. The error contract

`backend/src/droidtrace/api/errors.py` defines one envelope:

```json
{
  "code": "object_not_found",
  "message": "Case not found.",
  "detail": "Case not found.",
  "correlation_id": "9f1c2b7ad3e24f0c",
  "retryable": false,
  "details": []
}
```

The rules are in [`docs/api/error-contract.md`](../api/error-contract.md).
The three that matter most:

- **The code is stable.** A client branches on it. A new situation gets a
  new code, never a re-interpretation of an old one.
- **The message is safe.** No stack trace, no host path, no credential,
  no raw tool stderr. The operator's detail goes to the log, keyed by
  the correlation id.
- **`retryable` means it.** It is `true` only where repeating the same
  request can change the answer.

The handlers in `backend/src/droidtrace/main.py` cover the API failure,
the service errors, FastAPI's own `HTTPException`, the validation error
and the unexpected exception. The unmatched route answers in the same
shape as everything else.

## 3. The contract

`scripts/generate_api_contract.py` publishes
`shared/api-contracts/openapi-v1.json` from the running application:
**64 paths, 70 operations**. `--check` fails when the published document
and the application disagree, and `backend/tests/test_api_contract.py`
runs that check as a test.

The contract is generated rather than written, so it cannot drift from
the code. Every router declares `responses=ERROR_RESPONSES`, so the
published document says what a caller may receive from *any* route, not
only from the ones that happen to raise. The security scheme
(`X-API-Key`) is published, so a client generated from the contract
knows how to authenticate.

## 4. The identity and the policy

`backend/src/droidtrace/services/authorization.py` is the whole policy in
one module: the `Principal`, the `Role`, the `Action`, the ownership
rule, the order of the checks, the API key parsing, the deployment
refusal.

The decision itself is in
[ADR-014](../decisions/ADR-014-authorization-model.md); the operational
statement is in [`docs/api/auth-policy.md`](../api/auth-policy.md). The
short version:

```
object -> its own case -> ownership (404) -> role (403)
```

The order is the decision. A `403` on a case the caller does not own
would tell them the case exists.

Three consequences that shape the routes:

- **The object's own case decides.** A route that addresses an object by
  its own id authorizes against the case that owns the object, never
  against the case in the request. The nested-id case is therefore
  refused with `404`, not `403`.
- **The list is filtered in the query.** The count and the page are
  computed from the same filtered statement, so a page cannot reveal
  the existence of another principal's records by its length.
- **One mode, two postures.** `ENVIRONMENT` decides; the local
  environments are an allow-list.

## 5. The routes

The workflow is complete: the case, the artifact, the analysis, the
findings, the graph, the comparison, the provenance, the verification,
the retention, the scoring, and the worker interface. The full table,
with the authorization of each route, is in
[`docs/api/api-reference.md`](../api/api-reference.md).

Two routes deserve a note:

- **`POST /analysis/jobs` is idempotent** on the request, and a repeat
  with the same key returns the same job instead of a second one. The
  idempotency key of the *engine* runs is scoped to the analysis run:
  a key of another case's run never returns that run.
- **The renormalization is a write.** It plants findings in a job, so it
  is authorized as a write on that job's case, not as a read.

## 6. The limits

Three limits, per principal, per minute, in a process-local sliding
window: uploads (60), analysis submissions (30), expensive operations
(30). Over the limit is `429 rate_limited` with a `Retry-After` header.

They are not a defence against an authenticated attacker, and the
configuration says so: a deployment behind several workers needs a
shared counter, and the reverse proxy is the right place for it.

## 7. The trail

`audit_events` and `finding_dispositions` are append-only **at the
database level**: a trigger refuses every `UPDATE` and every `DELETE`,
except the unlink that the deletion of a parent causes. There is no
escape hatch.

The catalogue of the events is in
[`docs/security/AUDIT_EVENT_CATALOGUE.md`](../security/AUDIT_EVENT_CATALOGUE.md).

The **disposition** is the analyst's conclusion about a finding. It is
recorded *beside* the finding, never inside it: the finding is the
engine's observation, and its payload is never rewritten by an analyst.
A change of mind is a new row that names the one it replaced.

## 8. The frontend

`frontend/src/lib/evidence-api.ts` carries a typed client: the error
envelope, the list envelope, the case and the artifact, and the
functions the evidence page uses. The page distinguishes a refused
credential, a refused role, a missing object and a retryable failure —
it does not show the same sentence for all four.

## 9. What is deliberately not here

- **SSE / progress streaming.** The plan asks for it "after polling and
  job state transitions are reliable". The state transitions are
  reliable and persisted, but a stream that loses a transition is worse
  than a poll that is one second late, and the reconnect semantics
  would need their own phase. Polling is the fallback, and it is
  documented as the supported path.
- **Cursor pagination.** Offset pagination is what the plan asked for;
  its weakness is documented in the pagination contract rather than
  papered over.
- **OIDC, sessions, user accounts.** API keys only (ADR-006 §2).
- **PostgreSQL row-level security and a hash chain.** Rejected in
  ADR-014, with the reasons.
