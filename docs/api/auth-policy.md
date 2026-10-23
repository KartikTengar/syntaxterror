# The authorization policy

**Status:** implemented in Phase 11 — see
[`docs/reports/PHASE-11-REPORT.md`](../reports/PHASE-11-REPORT.md) and
[ADR-014](../decisions/ADR-014-authorization-model.md).

The policy has three parts: an *identity*, a *role*, and an *ownership*.
A request is allowed when all three permit it. This document states each
part and the order in which they are checked, because the order is what
decides what a caller learns.

---

## 1. The identity

| Situation | Principal | `authenticated` |
|-----------|-----------|-----------------|
| Local mode, no credential | `local-user`, role `analyst` | `false` |
| Local mode, `X-API-Key` in `API_KEYS` | the key's name, the roles of `API_KEY_ROLES` | `true` |
| Hosted mode, `X-API-Key` in `API_KEYS` | the key's name, the roles of `API_KEY_ROLES` | `true` |
| Hosted mode, no credential | *no request is served* | — |

`API_KEYS` is a comma-separated list of `name:key` entries (a bare key is
named `api-key`). `API_KEY_ROLES` is a comma-separated list of
`name=role1,role2` entries. Narrowing a key's roles is the way to give a
CI job less than a human.

Three rules decide what a key may do, and they are deliberately
different from one another:

| The key is… | Its roles are |
|--------------|---------------|
| **named** in `API_KEY_ROLES` | exactly the roles it was given |
| **named with an empty role list** (`ci=`) | **none**. An empty list is an explicit "this key may do nothing". |
| **not named** at all | the default: the `analyst` role, and **never** `admin` |

The default is the important one. An administrator is granted by
*naming* a key, so forgetting an entry in `API_KEY_ROLES` can no longer
hand a key the whole deployment — it can no longer reach another
principal's case, hand a case over, or destroy evidence. (An earlier
implementation gave the unnamed key `admin` and `analyst`; that was a
vulnerability, and it is recorded as such in the phase report.)

A key that is presented but not known is refused with
`401 invalid_credential`. A key that is absent in a hosted deployment is
refused with `401 unauthenticated`. The two are different facts — "you
tried to authenticate and failed" and "you did not authenticate" — and
the API's vocabulary keeps them apart.

> The key is compared in constant time, and the key itself is never
> written to the log, the audit trail or the error message.

## 2. The role

A role is a *capability set*, not a rank. No role inherits from another.

| Role | May do |
|------|--------|
| `admin` | Everything: read, write, create, delete, archive, export |
| `analyst` | Read, write, create, archive, export |
| `viewer` | Read |
| `automation` | Read, create |

Two consequences worth stating:

- A `viewer` cannot start an analysis, cannot upload, cannot dispose a
  finding and cannot change a case. Reading is all it can do.
- A `automation` principal cannot *change* anything. It can create a
  case, upload an artifact and start an analysis, and it can read the
  results. That is the whole point of the role.

The **destructive** actions — deleting an original artifact, purging a
case — are never granted by a role alone. They need the deployment to
enable them (`DESTRUCTIVE_OPERATIONS_ENABLED`) *and* the principal to be
an `admin`. A refusal is written to the audit trail: somebody asked to
destroy evidence and was not allowed to.

## 3. The ownership

Every case has an owner (`cases.created_by`). The owner may read and
write their own case. An `admin` reaches every case. Everybody else
reaches nothing.

The ownership is checked **before** the role. The order is what makes the
refusal safe:

```
1. does the object exist?            no -> 404 object_not_found
2. does the case that owns it exist?  no -> 404 object_not_found
3. is the caller the owner, or an admin?
                                     no -> 404 object_not_found   <-- not 403
4. does the caller's role permit the action?
                                     no -> 403 forbidden
```

Step 3 answers `404`, not `403`, because a `403` on a case the caller
does not own tells them that the case exists. The answer for a case
that does not exist and for a case that belongs to somebody else is the
same one, in the same shape, with the same wording. A caller cannot
tell them apart, and that is the point: a random identifier is not
access.

The role check comes *after* the ownership check because a role decision
is only meaningful for something the caller can already see. `403` is
reserved for the caller's own case: "you may see this, and your role
does not permit this."

An administrator is the deliberate exception to step 3: an administrator
reaches every case, so a foreign case is not `404` for them. That is
what an administrator is for.

### Nested and guessed identifiers

A route that addresses an object by its own id — an artifact, a job, a
comparison, a score — authorizes against the case that *owns that
object*, never against the case the caller named in the path or the
query. A caller who knows the id of another case's artifact and names
their own case in the request still gets `404`.

The same rule applies to the worker interface: the artifact content a
worker may read is the artifact of the engine run it names, and the
engine run is bound to a case the worker may act on.

## 4. What the deployment refuses to start with

`assert_deployment_safe()` runs at startup and raises before the
application serves a request. In a **hosted** environment the deployment
refuses to start when:

| Condition | Why |
|-----------|-----|
| `API_KEYS` is empty | An API with no credential is an API anybody on the network can use |
| `CORS_ORIGINS` contains `*` **and** credentials are allowed | A wildcard origin with credentials lets any site read the API with the caller's session |
| `DEBUG` is on | The debug surface and the error pages are not for a shared deployment |
| A destructive operation is enabled without keys | Destruction must never be reachable by an anonymous caller |
| A destructive operation is enabled and no key holds `admin` | Destruction needs an administrator. A deployment that believes it can destroy evidence and cannot is a misconfiguration, and the refusal says so. |

The check is a refusal, not a warning: "the environment variable was not
set" is not a security control.

## 5. The rate limits

| Scope | Limit | Applies to |
|-------|-------|-----------|
| `upload` | 60 per minute, per principal | Artifact uploads, dynamic-trace uploads, backups |
| `analysis` | 30 per minute, per principal | Analysis submissions, retries, renormalizations |
| `expensive` | 30 per minute, per principal | Graph builds, comparisons, manifest exports |

A caller over the limit gets `429 rate_limited` with a `Retry-After`
header. The counter is **process-local**: a deployment behind several
workers needs a shared counter, and the reverse proxy is the right place
for it, because the proxy sees the connection and not the principal. The
limit exists so that an accidental loop cannot consume the machine; it
is not a defence against an authenticated attacker, and it is not
claimed to be one.

## 6. What the policy does *not* do

- **No row-level security.** The enforcement is in the application, in
  one module (`droidtrace.services.authorization`). PostgreSQL RLS is
  not used, and ADR-006's mention of it was aspirational — see
  [ADR-014](../decisions/ADR-014-authorization-model.md) §Alternatives.
- **No tenant column.** A case has an owner, not a tenant. A deployment
  with several teams shares one `created_by` namespace; the roles keep
  the teams apart, but there is no tenant isolation to configure.
- **No per-user authentication.** There are API keys, not users, with
  passwords, sessions and refresh tokens. A user model, OIDC and key
  rotation remain future work (ADR-006 §2).
- **No authorization on the *reads* of the audit trail of a case the
  caller may not see** — the trail is readable exactly like the case
  it describes, and no more.
