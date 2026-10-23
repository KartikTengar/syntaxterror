# The API client and the credential boundary

**Phase 12 deliverable — how the frontend talks to the API, and how a credential is handled.**

---

## 1. The shape of the arrangement

```
browser ──same origin──> Next.js server ──X-API-Key──> DroidTrace API ──> PostgreSQL
   │                          │
   │  httpOnly cookie         │  the API key lives here, and nowhere else
   │  (opaque identifier)     │
```

Three properties follow, and they are the reason the arrangement exists:

1. **No credential in the public bundle.** The key is a server-side value. The `NEXT_PUBLIC_*` variables are compiled into the browser bundle, and none of them is a credential.
2. **No credential in the browser.** The browser holds an opaque session identifier in an httpOnly, `SameSite=Strict` cookie. It is unreadable by script and it is not the key.
3. **No open relay.** The upstream address is fixed by the server's configuration, the path is checked against an allow-list, and a path that tries to escape it is refused rather than normalised.

This is recorded as **ADR-015**.

---

## 2. The two ways to be authenticated

### 2.1 A user-supplied key (the hosted arrangement)

The analyst presents a key on `/sign-in`. The **server** checks it against the API's own `GET /api/v1/session` endpoint, and only a key the API accepts becomes a session. The key is then kept in the server's session store; the browser receives an opaque identifier in the cookie.

```
POST /api/session  {"apiKey": "…"}      →  200 + Set-Cookie: droidtrace_session=…; HttpOnly; SameSite=strict; Secure
DELETE /api/session                      →  200 + the cookie is cleared
```

The key travels once, in the request body, over the same origin. It is never placed in a URL, never written to `localStorage` or `sessionStorage`, never logged, and never returned by the server.

### 2.2 A deployment key (the single-operator arrangement)

A workstation may configure one key on the server:

```bash
DROIDTRACE_API_KEY=name:secret
```

The server then uses it for every request, and no credential is asked of the analyst. The consequence is stated plainly: **every request to that frontend is made with that key**, so the frontend is only as private as the machine it runs on. The integration test reports which arrangement it ran under, because the two behave differently: in the deployment arrangement an anonymous request is served as the deployment's principal rather than refused.

---

## 3. The server's configuration

| Variable | Meaning | Default |
|---|---|---|
| `DROIDTRACE_API_URL` | The base URL of the DroidTrace API. **Server-side only.** | `http://localhost:8000` |
| `DROIDTRACE_API_KEY` | The deployment's own API key, if there is one. **Server-side only.** | unset |

Neither is a `NEXT_PUBLIC_*` variable, and neither may be made one.

---

## 4. The proxy

`frontend/src/app/api/v1/[...path]/route.ts` forwards a browser request to the API.

| Rule | Why |
|---|---|
| Only `/api/v1/…` and `/health/…` are served | The proxy is a transport for the DroidTrace API and not a general relay. |
| Every path segment must match `[A-Za-z0-9._~-]+` | A segment carrying `:` could hold `http://host`; a request that looked like an address would be an attempt to make the proxy a relay. |
| A path containing `..` is refused | A traversal is refused rather than normalised: normalising it would mean *deciding* what the caller meant. |
| The `cookie`, `authorization`, `x-api-key` and `host` headers are dropped | The proxy authenticates with the session's own key and with nothing else. A browser that supplies a credential cannot: the header is never passed on. |
| A state-changing request with a foreign `Origin` is refused | The second lock against cross-site requests, behind the `SameSite=Strict` cookie. |
| The upstream's answer is passed through as it is | The status, the body and the error envelope are the API's, including the correlation id. |

---

## 5. The client

`frontend/src/lib/api/` is the browser's side.

| File | Purpose |
|---|---|
| `types.ts` | The typed models. They mirror the published OpenAPI document field for field, and `npm run contract:check` proves it (26 models compared). |
| `client.ts` | The transport. `apiGet`, `apiPost`, `apiPatch`, `apiDelete`, `apiUpload` and `downloadUrl`. It sends no credential, puts nothing in a URL, and turns a failing response into a typed `ApiError`. |
| `errors.ts` | The error taxonomy. `isUnauthenticated`, `isInvalidCredential`, `isForbidden`, `isNotFound`, `isConflict`, `isServerError`, `isTransportFailure`, `isWorthRetrying`. |
| `endpoints.ts` | One typed function per real route. No invented route, no "client-side" endpoint. |
| `hooks.ts` | The React Query hooks. Every one of them takes an `enabled` flag and passes React Query's abort signal down, so a request the analyst has navigated away from is cancelled rather than resolved into a dead component. |
| `vocabulary.ts` | The states the interface renders, taken from the backend's own enumerations. |

### The upload

`apiUpload` uses `XMLHttpRequest`, not `fetch`, for one reason: it is the only browser transport that reports **upload** progress truthfully. The progress bar therefore reports bytes actually sent, and the interface never invents a percentage for a transport that cannot measure one. The analysis has not started at that point, and the interface does not pretend otherwise.

### The download

A download is a navigation, not a fetch: the browser handles the `Content-Disposition` and the file lands where the analyst put it. The URL is the same-origin proxy path, so the **API** authorizes the download against the case — the browser is not given a pre-signed URL that would work after the session ends.

---

## 6. The identity

The navigation shows exactly what the API reports:

* the **name of the API key** — `analyst`, `ci`, `ops` — not a person, not an avatar, not an e-mail address. There is no user behind a key in this model, and the interface does not invent one.
* the **roles** the deployment granted that key.
* the **method**: `api-key` or `local-implicit`. A local deployment that accepted an implicit principal says so, and says that it is *not* an authenticated session.

The identity comes from `GET /api/v1/session`, which the frontend can read but cannot change.

---

## 7. Running it

```bash
# The API, somewhere the frontend can reach.
cd backend && ./venv/bin/python -m uvicorn droidtrace.main:app --port 8000

# The frontend, pointing at it.
cd frontend
DROIDTRACE_API_URL=http://127.0.0.1:8000 npm run dev
# …or, with the deployment's own key:
DROIDTRACE_API_URL=http://127.0.0.1:8000 DROIDTRACE_API_KEY=name:secret npm run dev
```

Then open <http://localhost:3000> and sign in with a key that the API accepts.

---

## 8. The checks

```bash
npm run contract:check      # the client and the contract agree
npm run contrast:check      # every painted pair meets WCAG 2.2
npm run typecheck
npm run lint
npm run format:check
npm run test                 # 91 tests
npm run build
```

And against a running stack:

```bash
python3 tests/integration/frontend_workflow.py        # the analyst's path, end to end
python3 tests/integration/frontend_security_probe.py  # the attacks that must fail
```
