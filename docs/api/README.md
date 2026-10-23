# The DroidTrace API

The DroidTrace API is the only way to reach the deployment's state. The
frontend is a client of it, the CI/CD integration is a client of it, and
an analyst on the command line is a client of it. Nothing in this section
is a convenience for the frontend alone.

- **Version**: `/api/v1`
- **Contract**: [`shared/api-contracts/openapi-v1.json`](../../shared/api-contracts/openapi-v1.json)
  — generated from the application, published with
  `backend/.venv/bin/python scripts/generate_api_contract.py`, and checked
  for drift in CI and by `backend/tests/test_api_contract.py`.
- **Surface**: 64 paths, 70 operations.

## The documents in this directory

| Document | What it settles |
|----------|-----------------|
| [API reference](api-reference.md) | Every route, its authorization, its limits and its pagination |
| [Authorization policy](auth-policy.md) | Who may do what, on whose case, and what a refusal looks like |
| [Error contract](error-contract.md) | The one error envelope, its codes, and what each code promises |
| [Pagination contract](pagination.md) | The list envelope, the sort keys, the limits |

## The rules that hold everywhere

1. **A case is the unit of isolation.** Every object route resolves the
   object, then resolves the case that owns it, and authorizes against
   *that* case. The case the caller named in the query is never the case
   that decides.
2. **A foreign case is not found.** A caller who may not see a case gets
   `404 object_not_found` — the same answer as for an identifier that was
   never issued. `403` is reserved for a case the caller *can* see whose
   role does not permit the action.
3. **Every failure has the same shape.** One envelope, one stable code, a
   correlation id, and a `retryable` flag that says whether repeating the
   request can change the answer.
4. **The trail records the work.** The mutating operations, the exports,
   and the refusals are written to the append-only audit trail; see the
   [audit catalogue](../security/AUDIT_EVENT_CATALOGUE.md).
5. **The deployment refuses to start in an unsafe configuration.** A
   hosted deployment without credentials, with a wildcard CORS origin
   and credentials, or with `DEBUG` on, is refused at startup rather than
   served.

## Local mode and hosted mode

| Mode | When | Authentication |
|------|------|----------------|
| **Local** | `ENVIRONMENT` is `development`, `local` or `test` | None required; the request is the implicit `local-user` principal. An `X-API-Key` is accepted and, when present, is honoured. |
| **Hosted** | Any other `ENVIRONMENT` | Required. An unauthenticated request is refused with `401 unauthenticated`. The deployment refuses to start without `API_KEYS`. |

The switch is the `ENVIRONMENT` variable, and the list of local
environments is an allow-list: an environment that is not on it is
treated as hosted, so a typo cannot silently open the deployment.

## The worker interface

`/api/v1/internal/worker/*` is closed when `WORKER_API_TOKEN` is not
configured — fail-closed, never open. It answers `503
service_unavailable` in that case: the interface is not part of this
deployment, rather than being a credential that was refused. Its routes
are scoped to the engine run they name, so a worker cannot read an
artifact of a run it was not given.
