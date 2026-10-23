# ADR-006: Authentication and Authorization Model

**Status:** Provisional — §3 and §4 are **superseded by
[ADR-014](ADR-014-authorization-model.md)**; §2 (the pluggable
authentication modes) remains a sketch, of which only the API-key mode
is implemented.
**Date:** 2026-10-18 (amended 2026-10-22)
**Deciders:** Lead Architect, Senior Engineers
**Technical Story:** Phase 11 — API, Workflow, Access Control

> **Amendment, 2026-10-22.** Phase 11 implemented the authorization model
> and found that two claims in this record were never implemented and
> were not implemented on purpose: the **PostgreSQL row-level security**
> of §3 and the **hash chain** of §4. The enforcement is in the
> application, in one module, and the trail is protected by a database
> trigger that refuses every alteration. ADR-014 states the decision as
> it is implemented, and explains why the RLS and the hash chain were
> not built. The `403` of §3 for an unassigned case is likewise
> corrected: a case that is not the caller's is **not found**.

## Context

DroidTrace must support:
- **Local workstation** (single user / small team) — minimal auth friction
- **Future hosted mode** — multi-tenant, RBAC, audit
- **API-first** — all frontend actions via API; programmatic access for CI/CD
- **Case-level isolation** — analysts see only assigned cases
- **Audit trail** — every action logged with identity

## Decision

### 1. Phase 1–2: Local Mode (No Auth)

- **No authentication** in default local deployment
- **Implicit single user**: `"local-user"` / `"analyst@local"`
- **API keys optional**: Generated for CI/CD; stored in `.env`
- **Case ownership**: All cases owned by `local-user`; no enforcement
- **Rationale**: Zero-friction local dev; auth added in P11 without breaking changes

### 2. Phase 11+: Authentication (Pluggable)

| Mode | Mechanism | Use Case |
|------|-----------|----------|
| **Local** | None (or API key) | Single workstation |
| **Team** | OIDC (Keycloak, Auth0, Entra ID) | Shared server, SSO |
| **Air-gapped** | mTLS + client certs | Classified environments |
| **CI/CD** | Long-lived API keys (hashed in DB) | Automated scanning |

**Implementation:**
- FastAPI `Depends(get_current_user)` — swap implementation via config
- JWT validation (OIDC) or API key lookup (hashed with Argon2)
- User model: `id`, `email`, `name`, `roles`, `is_active`, `created_at`
- Session: Stateless JWT (15m access, 7d refresh) or API key header

### 3. Authorization (RBAC)

**Roles:**
| Role | Permissions |
|------|-------------|
| `admin` | All cases, user management, system config, audit export |
| `analyst` | Assigned cases: read/write; create cases; run analyses; generate reports |
| `viewer` | Assigned cases: read only; export reports |
| `automation` | API key: create cases, upload artifacts, trigger analyses, read results |

**Case-level ACL** (as implemented — see [ADR-014](ADR-014-authorization-model.md)):
- A case has an **owner** (`cases.created_by`). There is no collaborator
  list in this release.
- `analyst`/`viewer` reach the cases they own; `admin` reaches every
  case.
- A case of somebody else is **not found** (`404`), never `403`.
- Enforcement is at the API layer (FastAPI dependencies) and in the
  service layer, in one module: `droidtrace.services.authorization`.
  **PostgreSQL row-level security is not used.** It remains a possible
  future addition behind the same policy, not a replacement for it.

### 4. Audit Logging

Every mutating API call logs:
```json
{
  "event_id": "uuid",
  "timestamp": "ISO8601",
  "user_id": "uuid",
  "action": "case.create|artifact.upload|analysis.run|report.export|user.invite",
  "resource_type": "case|artifact|analysis|report|user",
  "resource_id": "uuid",
  "details": {},
  "ip": "192.168.x.x",
  "user_agent": "..."
}
```
- Append-only table (`audit_events`), enforced **by a database trigger**
  that refuses every `UPDATE` and every `DELETE`. The guarantee is that
  the *application* cannot alter its own history; it is not a
  cryptographic tamper-proof guarantee.
- **No hash chain is implemented.** The `prev_hash` sketch below is not
  in the code, and it is not claimed: the trigger prevents the
  alteration, which is the property the workflow needs.
- Exportable for compliance

## Alternatives Considered

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **Full auth from Phase 1** | Consistent | Friction for local dev; delays P1–P3 | Rejected — provisional local mode |
| **NextAuth.js (frontend only)** | Integrated | Backend still needs auth; dual system | Rejected — API-first |
| **Custom session cookies** | Simple | CSRF risk; doesn't scale to API clients | Rejected — JWT/API keys standard |

## Consequences

### Positive
- **Local-first**: Works out of the box for solo analyst
- **Pluggable**: Auth strategy configurable without code changes
- **Audit-ready**: Structured logs from day one
- **Case isolation**: Foundation for multi-tenancy

### Negative
- **Two code paths**: Local (no auth) vs. authenticated — *mitigated: single `get_current_user` dependency with config switch*
- **Provisional**: May change after P11 stakeholder review — *marked provisional*

### Risks
- **Local mode security**: No protection if exposed to network — *document: bind to localhost only; use SSH tunnel for remote*
- **API key leakage**: Long-lived keys in CI — *rotation policy; short-lived JWT preferred for interactive*

## Validation

- [x] Local mode: `docker compose up` → API accessible without auth headers
- [x] API key mode: `X-API-Key` header → request succeeds; invalid key → 401
- [ ] OIDC mode (staging): Keycloak → token → API validates → user created/updated
      — **not implemented**; deferred by ADR-014.
- [x] RBAC: a case of another principal → **404** (not 403); the owner's
      own case with a role that does not permit the action → 403;
      `admin` reaches every case.
- [x] Audit: the mutating endpoints write `audit_events` rows, and the
      database refuses to update or delete them. **The hash chain is not
      implemented** — see the amendment above.

## References

- Phase 11 plan: `PHASE-11-API_WORKFLOW_ACCESS_CONTROL.md` §3–5
- ADR-001: Monorepo Structure (auth in backend)
- ADR-007: External Network Policy (OIDC provider = external call)
- ADR-008: Deployment Mode (local vs hosted)

---

*Decision recorded during Phase 00. **Provisional** — the authorization
part was finalized in Phase 11 by
[ADR-014](ADR-014-authorization-model.md); the authentication modes of
§2 (OIDC, mTLS, user accounts, key rotation) remain open and are the
reason this record is still provisional.*