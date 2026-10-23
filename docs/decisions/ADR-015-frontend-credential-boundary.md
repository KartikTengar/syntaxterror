# ADR-015: The frontend holds no credential — a server-side proxy and a session

- **Status:** Accepted
- **Date:** 2026-10-22
- **Phase:** 12
- **Supersedes:** nothing. It **narrows** ADR-006 §2 (the authentication model) to the browser boundary, and it does not change ADR-014 (the authorization model), which still decides every action.

---

## Context

The DroidTrace API identifies its caller by an API key: the `X-API-Key` header carries a secret, and the secret's *name* is the principal. ADR-014 then decides, for every request, whether that principal may perform the action against the object.

A browser cannot hold that secret.

* A `NEXT_PUBLIC_*` variable is **compiled into the public bundle**. Anyone who opens the page can read the key out of the JavaScript. For a forensic workstation that is a real loss: the key is the identity, and the identity reaches every case it owns.
* A key in `localStorage` is readable by any script on the origin, and it survives the tab.
* A key in a URL query parameter ends up in the history, in the referrer header and in every proxy log on the way.

The interface also has to *show* an identity. The API's model has no user, no account and no person: a key is a credential with a name. An interface that invented a display name, an avatar or a role would be reporting something the system never said.

---

## Decision

**The browser never holds an API key.** The frontend is a server-side proxy in front of the API.

```
browser ──same origin──> Next.js server ──X-API-Key──> DroidTrace API
   │  httpOnly, SameSite=Strict cookie
   │  (an opaque session identifier, not the key)
```

1. **The proxy** (`frontend/src/app/api/v1/[...path]/route.ts`) forwards the browser's request to the API with the *session's* key. The upstream address is fixed by the server's configuration (`DROIDTRACE_API_URL`), the path is checked against an allow-list, each path segment must look like a path segment, and the browser's own `cookie`, `authorization` and `x-api-key` headers are dropped rather than forwarded.

2. **The session** (`frontend/src/lib/server/session.ts`) lives on the server. The browser holds an opaque identifier in an httpOnly, `SameSite=Strict`, `Secure` cookie. The key is validated by the server against the API's own `GET /api/v1/session` before a session is created; a key the API refuses never becomes a session.

3. **A deployment key** (`DROIDTRACE_API_KEY`) may be configured on the server for a single-operator workstation. It is never sent to the browser, and its presence means that *every* request to that frontend is made with it. The arrangement is documented, and the integration test reports which one it ran under.

4. **The identity is observed, not invented.** The interface renders the key's name and the roles the deployment granted it — nothing else. There is no user model, no avatar, no e-mail address and no invented role. A new endpoint, `GET /api/v1/session`, reports the caller's own identity so that the interface can display it without guessing.

5. **The frontend is not an authorization boundary.** Every request is authorized by the API against the key's roles and against the ownership of the object. The interface may decide which control to *offer*; it never decides what is *permitted*, and a client that ignored the interface entirely would lose nothing but convenience.

---

## Consequences

### Good

* The public bundle contains no credential. The integration test proves it by scanning every served asset.
* A stolen bundle is not a stolen identity.
* The API's authorization model is unchanged and remains the only place a decision is made.
* The interface can show a *true* identity, because the API now reports it.
* The browser talks to one origin, so there is no CORS configuration to get wrong and no pre-flight.

### Bad, and what is done about it

| Consequence | What is done |
|---|---|
| The frontend is a new component in the trust chain, and it can read every case the key can reach. | It holds exactly one credential and forwards exactly the request the browser made. It is small, it is audited, and its own security probe runs in CI. |
| The session store is **in-process**. A deployment with several frontend instances would need a shared store, and a session would not survive a restart. | Recorded as a limitation, in the same class as the API's process-local rate limits. A multi-instance deployment is not a configuration this project supports yet. |
| A cross-origin write must be refused explicitly. | The `Origin` of a state-changing request is checked, behind the `SameSite=Strict` cookie. The security probe tests it. |
| The session lives for twelve idle hours. | The API key is the durable credential; ending the session does not revoke the key, and the documentation says so. |

---

## Alternatives that were rejected

| Alternative | Why it was rejected |
|---|---|
| The API key in a `NEXT_PUBLIC_*` variable. | The key is compiled into the public bundle. It is the identity of every case it owns, published to anybody who opens the page. |
| The API key in `localStorage`, sent as a header from the browser. | Readable by any script on the origin; survives the tab; and it puts the credential back in the browser, which is the thing this decision is about. |
| The API key in a query parameter. | It ends up in the history, in the referrer header and in every proxy log between the browser and the API. |
| A cookie holding the API key, encrypted. | Better than a query parameter, but the key is still in the browser. The opaque-identifier design keeps the credential on the server, where it belongs. |
| An OAuth or OIDC login. | There is no user model to log into: the principal is a key. Adding one is a product decision for a later phase, and it would not remove the need for a server-side boundary. |
| Letting the browser call the API directly with CORS. | The credential would still have to reach the browser, and the API would have to be exposed to the origin. |

---

## Notes

* The backend change this decision required — `GET /api/v1/session` — is described in `docs/reports/PHASE-12-REPORT.md` §3.
* The behaviour is verified by `frontend/src/app/api/v1/[...path]/route.test.ts` (9 tests), `frontend/src/app/sign-in/page.test.tsx` (6 tests) and `tests/integration/frontend_security_probe.py` (11 checks).
