# The error contract

**Status:** implemented in Phase 11 —
[`backend/src/droidtrace/api/errors.py`](../../backend/src/droidtrace/api/errors.py),
the handlers in [`backend/src/droidtrace/main.py`](../../backend/src/droidtrace/main.py).

Every failing response of the API has the same shape. A client can *act*
on an error instead of parsing prose.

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

| Field | What it promises |
|-------|------------------|
| `code` | A stable machine-readable identifier. It never changes meaning; a new situation gets a new code rather than a re-interpretation of an old one. |
| `message` | A safe, human-readable sentence. Never a stack trace, a host path, a credential, a database error or raw tool stderr. |
| `detail` | The same sentence under FastAPI's historical key. It never disagrees with `message`; the frontend reads this field. |
| `correlation_id` | Ties the response to the server log. The client can quote it, the operator can find the entry, and neither learns anything from it. Bounded to 64 characters. |
| `retryable` | Whether repeating the *same* request can change the answer. |
| `details` | The field-level information of a validation failure, and nothing else. |

The failure's detail that only the operator may see goes to the log,
keyed by the correlation id. It is never in the response.

## The codes

| Code | Status | `retryable` | Raised when |
|------|--------|-------------|-------------|
| `validation_error` | 422 | `false` | The body failed validation: a missing field, a wrong type, an unparseable value. `details` names the fields. |
| `invalid_parameter` | 400 | `false` | A body or query parameter was outside its documented range. |
| `not_found` | 405 | `false` | The method is not allowed on the route. |
| `object_not_found` | 404 | `false` | The object does not exist **or** the caller may not see it. The two are deliberately indistinguishable. |
| `forbidden` | 403 | `false` | The object is the caller's, and the caller's role does not permit the action. |
| `unauthenticated` | 401 | `false` | The request carried no usable credential, and the deployment requires one. |
| `invalid_credential` | 401 | `false` | A credential was presented and was not accepted. |
| `conflict` | 409 | `false` | The action conflicts with the object's current state (a lease that is lost, a state transition that is not allowed, an engine that already has a run). |
| `policy_refused` | 403 | `false` | A policy of this deployment refused the request — a destructive operation that is disabled, or one the principal may not perform. |
| `payload_too_large` | 413 | `false` | The body or the upload exceeded the configured limit. |
| `rate_limited` | 429 | **`true`** | The caller exceeded a rate limit. The response carries `Retry-After`. |
| `service_unavailable` | 503 | **`true`** | A dependency was momentarily unavailable — the queue, the store. The same request may succeed later. |
| `internal_error` | 500 | `false` | Something failed that the caller may not know about. The detail is in the log, keyed by the correlation id. |

`retryable` is `true` only where repeating the same request can produce a
different outcome. A validation error, a missing object and a policy
refusal produce the same answer every time, and saying otherwise would
teach a client to hammer a request that cannot succeed.

## The service errors and their names

The service layer raises domain errors; the API layer names them:

| Service error | Code | `retryable` |
|---------------|------|-------------|
| `ResourceNotFoundError` | `object_not_found` | `false` |
| `OperationNotPermittedError` | `forbidden` | `false` |
| `DestructiveOperationDenied` | `policy_refused` | `false` |
| `OperationConflictError`, `ResourceConflictError`, `InvalidStateTransition` | `conflict` | `false` |
| `LeaseLostError` | `conflict` | **`true`** — the worker lost the lease and may try again |
| `QueueUnavailableError` | `service_unavailable` | **`true`** |

## The rules the handlers keep

1. **No stack trace, ever.** An unexpected exception becomes
   `500 internal_error` with a generic message; the trace goes to the
   log with the correlation id.
2. **No host path, no credential, no raw tool stderr.** The failure's
   operator detail is logged, not returned.
3. **The unmatched route answers in the same shape.** A request to a
   route that does not exist gets the same envelope as every other
   failure — `404 object_not_found`, with the correlation id — not
   FastAPI's plain `{"detail": "Not Found"}`. A missing route and a
   missing object are deliberately the same answer: the surface of the
   API is not disclosed to a caller who may not use it.
4. **The validation error keeps the field detail.** The `RequestValidationError`
   handler turns FastAPI's own errors into `details` entries with a
   `location`, a `message` and — only when it is safe to echo — the
   rejected `value`.
5. **The correlation id is bounded.** A client that sends a megabyte of
   `X-Request-ID` cannot put a megabyte into every log line and every
   response: the id is truncated to 64 characters.
