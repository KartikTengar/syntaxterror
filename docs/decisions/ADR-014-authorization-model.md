# ADR-014: The Authorization Model — Ownership Before Role, and the Append-Only Trail

**Status:** Accepted
**Date:** 2026-10-22
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 11 — Case workflow, API contracts and access control

## Context

Phase 11 had to give the API an authorization model. ADR-006 had sketched
one, but three of its claims were never implemented, and one of them was
not implemented *and should not be*:

- it promised "Enforcement at API layer (FastAPI dependencies) + DB
  row-level security (PostgreSQL RLS)";
- it promised a "Tamper-evident: hash chain (`prev_hash` column)";
- it promised that an unassigned case answers `403`;
- it promised a user model with OIDC, sessions and key rotation.

Phase 11 had to decide what the model actually is, in a deployment that
is local-first (one analyst, one machine) and may later be hosted
(several people, one network). The two modes must not need two
different code paths, and the local mode must not be deployable by
accident as an unauthenticated service.

The decision that had to be made first is the one the whole model
turns on: **what does a caller learn about a case that is not theirs?**

## Decision

### 1. Ownership is checked before the role, and a foreign case is not found

A case has an owner (`cases.created_by`). The owner may read and write
their own case; an administrator reaches every case; nobody else reaches
anything.

The order of the checks is the decision:

```
1. does the object exist?            no -> 404 object_not_found
2. does the case that owns it exist?  no -> 404 object_not_found
3. is the caller the owner, or an admin?
                                     no -> 404 object_not_found
4. does the caller's role permit the action?
                                     no -> 403 forbidden
```

A `403` on a case the caller does not own tells them the case exists.
A `404` does not, and it is the same answer as for an identifier that
was never issued. The role is therefore only consulted for a case the
caller can already see, and `403` means "you may see this, and your
role does not permit this".

A random, unpredictable identifier is not a substitute for this: it
raises the cost of guessing, and it does nothing about a caller who has
been *given* an identifier.

### 2. The object's own case decides, never the case in the request

A route that addresses an object by its own id resolves the object, then
resolves the case that owns it, and authorizes against *that* case. The
case the caller named in the path or the query is never the case that
decides. A caller who knows the id of another case's artifact and names
their own case in the request still gets `404`.

### 3. Roles are capability sets, and the administrator is never implicit

`admin`, `analyst`, `viewer`, `automation`. No role inherits from
another. A `viewer` reads; an `automation` principal creates and reads
but changes nothing; the destructive actions need an administrator *and*
a deployment that has enabled them.

A key that `API_KEY_ROLES` does not name gets the **analyst** role, and
nothing more. An administrator is granted by *naming* a key. The first
implementation gave the unnamed key `admin` and `analyst`, and that was a
vulnerability rather than a convenience: a CI key added to `API_KEYS` in
a hurry reached every case in the deployment, could hand a case over, and
could destroy evidence. A key that is named with an **empty** role list
(`ci=`) gets no permissions at all — an empty list is an explicit
statement, not a missing one.

A deployment that enables the destructive operations and grants the
`admin` role to no key refuses to start: destruction needs an
administrator, and a deployment that believes it can destroy evidence and
cannot is a misconfiguration.

### 4. One mode, two postures

`ENVIRONMENT` decides. `development`, `local` and `test` are the local
environments — an allow-list, so a typo cannot silently open the
deployment. Everything else is hosted, and in a hosted deployment an
unauthenticated request is refused and the deployment **refuses to
start** without `API_KEYS`, with a wildcard CORS origin and
credentials, with `DEBUG` on, or with a destructive operation enabled
and no keys.

The local posture still honors an API key when one is presented. There
is no second code path; there is one principal-resolution step whose
result differs.

### 5. The trail is append-only at the database level, and that is the whole claim

`audit_events` and `finding_dispositions` are protected by a trigger
that refuses every `UPDATE` and every `DELETE`, except the unlink that
the deletion of a parent causes, and by a second, statement-level
trigger that refuses a `TRUNCATE` — a `TRUNCATE` fires no row trigger
and empties the table, so without it the one statement that removes the
most would have been the one the guarantee did not cover.

There is no escape hatch *in the application*: an earlier draft let a
session setting switch the trigger off, and a session setting is
ordinary, so the application could have set it. An operator who owns the
tables can still drop the trigger; the claim is deliberately narrow, and
it is the claim the workflow needs.

The claim is deliberately narrow: **the application cannot alter its
own history**. It is not a cryptographic tamper-proof guarantee, and an
operator with the database credentials can drop the trigger.

### 6. The limits are process-local, and the deployment says so

The rate limits (uploads, analysis submissions, expensive operations) are
per principal, per minute, in a process-local sliding window. They exist
so that an accidental loop cannot consume the machine. A deployment
behind several workers needs a shared counter, and the reverse proxy is
the right place for it, because the proxy sees the connection and not
the principal.

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **PostgreSQL row-level security** (ADR-006 §3) | The database enforces the isolation; a forgotten `WHERE` cannot leak | Every connection needs a role and a session variable; the application and the migrations would have to set them; an operator's ad-hoc query would be filtered too, which is a *feature* and also a debugging problem | **Rejected for now.** The enforcement is in the application, in one module. RLS remains a reasonable future addition *behind* the same policy, not a replacement for it |
| **A hash chain over the audit rows** (`prev_hash`) | Tamper evidence survives an operator who can write to the table | The chain has to be maintained by every writer, the verification is somebody's job, and it gives no *prevention* — the application could still corrupt the trail on the way in | **Rejected.** The trigger prevents the alteration, which is the property the workflow needs. The chain is a future addition, not a substitute |
| **`403` for an unassigned case** (ADR-006 §3) | The caller learns that the identifier exists | The caller learns that the identifier exists — that is the disclosure the check was meant to prevent | **Rejected.** `404` |
| **OIDC / JWT sessions** (ADR-006 §2) | Real users, real identity, standard SSO | An identity provider is an external service, and ADR-007's local-first policy says external calls need consent; a local deployment would need a provider it cannot reach | **Deferred.** API keys now; the pluggable seam is in place |
| **A separate authorization decision per route** | Each route decides for itself | The decision drifts between routes, and a route that forgets it leaks | **Rejected.** One module, one decision function, one order of checks |

## Consequences

### Positive
- A caller cannot learn the existence of another principal's case.
- The policy is one module and one order of checks, so it is auditable.
- The local and the hosted modes are the same code with a different
  principal resolution.
- The trail cannot be altered by the application, and the refusal to
  destroy evidence is itself recorded.

### Negative
- `404` for a case the caller cannot see is less informative for a
  legitimate caller who mistyped an identifier. The correlation id and
  the log are what a support case uses.
- The rate limits are per process, so a multi-worker deployment is
  under-limited until a shared counter is in front of it.
- There is no user model: a key is an identity, and a key that leaks is
  a full identity. Rotation is a deployment operation today.

### Risks
- **A key that leaks** is usable until it is replaced. A key that is not
  named has the analyst role over the cases it owns; it cannot reach
  another principal's case, and it cannot destroy evidence. The keys are
  compared in constant time and are never logged, but there is no
  expiry and no per-request audit of *which* key was used beyond the
  actor name. Mitigation: short-lived keys per CI job; a rotation
  procedure in the deployment documentation.
- **The `local` allow-list** is a configuration value. A deployment that
  sets `ENVIRONMENT=local` on a shared machine is exposed. Mitigation:
  the startup refusal and the deployment documentation.

## Validation

- [x] A foreign case is `404` for the owner of another case, for a
      viewer and for an automation principal — `backend/tests/test_idor.py`,
      `backend/tests/test_security_review.py`.
- [x] The owner's own case answers `403` when the role does not permit
      the action — `backend/tests/test_authorization.py`.
- [x] A hosted deployment refuses an anonymous request and refuses to
      start without keys — `backend/tests/test_security_posture.py`.
- [x] The trail cannot be updated, deleted or truncated, and a session
      setting cannot switch the guard off —
      `backend/tests/test_audit_trail.py`, `backend/tests/test_security_review.py`.
- [x] A key that is not named is not an administrator, and an empty role
      set means no permissions —
      `backend/tests/test_security_review.py::TestTheRolesOfAKey`.
- [x] Every route of the contract declares the error envelope —
      `backend/tests/test_api_contract.py`.
- [ ] OIDC in a staging deployment: **not implemented**; it is deferred
      by this ADR.

## References

- ADR-006: Authentication and Authorization Model (the sketch this
  decision implements, and corrects)
- ADR-008: Primary Deployment Mode (local workstation)
- ADR-007: External Network Policy (why OIDC is deferred)
- [`docs/api/auth-policy.md`](../../docs/api/auth-policy.md)
- [`docs/security/AUDIT_EVENT_CATALOGUE.md`](../../docs/security/AUDIT_EVENT_CATALOGUE.md)
- Phase 11 plan: `PHASE-11-API_WORKFLOW_ACCESS_CONTROL.md` §3–5

---

*Decision recorded during Phase 11. It supersedes ADR-006 §3 and §4,
which are amended to point here.*
