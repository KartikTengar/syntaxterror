# The frontend test strategy

**Phase 12 deliverable — what is tested, how, and what each kind of test can and cannot prove.**

---

## 1. Three kinds of test, and what each one proves

| Kind | Where | What it proves | What it cannot prove |
|---|---|---|---|
| **Component and interaction** | `frontend/src/**/*.test.tsx` (Vitest + Testing Library) | That a control performs its action, that a state renders the right thing, that a form validates, that the error is rendered and announced. | That the API agrees. The answers are the API's real response shapes, but they are answers the test wrote. |
| **Contract** | `frontend/scripts/check-contract.mjs` | That the TypeScript models and the published OpenAPI document declare exactly the same fields. | That the API behaves as the contract says. |
| **Workflow integration** | `tests/integration/frontend_workflow.py` | That the analyst's path works against the **real** frontend server and the **real** API: sign in, create a case, upload, verify, analyse, read the findings, and keep the state. | That every pixel is where it should be. |
| **Security probe** | `tests/integration/frontend_security_probe.py` | That the attacks fail: a credential in the bundle, an open relay, a browser-supplied credential, a cross-origin write, a forged session, a cross-case read, a leaked key, a leaked stack trace. | — |

The distinction matters: **a mocked frontend-only test cannot prove the workflow**. That is why the workflow test exists and why it runs against the running servers.

---

## 2. The component tests

| File | Tests | What it pins down |
|---|---|---|
| `src/lib/api/client.test.ts` | 11 | The error taxonomy: a 404 is not a 403; a refused credential is not a missing one; a network failure is a transport failure and not a failed operation; the client never puts a credential in a URL or in a header. |
| `src/lib/api/contract.test.ts` | 1 | The static contract check, run as a test. |
| `src/components/forensic/status-badge.test.tsx` | 18 | A succeeded engine and a failed one do not look alike; an unknown severity is not turned into a known one; a confidence that was not reported says so; the pagination is keyboard reachable and marks the current page; a failure is announced as an alert and an empty result is not. |
| `src/app/page.test.tsx` | 8 | The dashboard: the counts come from the API and name their source; a metric that cannot be fetched says "Unavailable" and not "0"; nothing that has run is not called clean; a deployment that requires a key asks for one. |
| `src/app/cases/page.test.tsx` | 13 | The case list: the server's total, the archived cases, the filter that says it narrows the loaded page only, the server-side pagination and the archived flag. |
| `src/app/cases/new/page.test.tsx` | 7 | The create-case flow: a case is not announced before the API confirms it; the API's field error is attached to the field the API named; a refused creation shows no case; the form cannot be submitted twice. |
| `src/app/cases/[caseId]/findings/page.test.tsx` | 11 | The findings: the table shows what the API returned; a missing confidence is not a zero; the detail shows the evidence and the caveats; a disposition goes to the server; a rejection without a reason is not sent; a refused disposition is shown. |
| `src/app/sign-in/page.test.tsx` | 6 | The key is sent to the server once and never kept in the browser; it never appears in a URL; a refused key is reported as a refusal. |
| `src/app/api/v1/[...path]/route.test.ts` | 9 | The proxy: no credential without a session; the session's own key is forwarded; a browser-supplied credential is not; the cookie is not; the proxy is not an open relay; a cross-origin write is refused; an unreachable API is a service failure and not an empty result. |
| `src/test/accessibility.test.tsx` | 7 | `axe-core` finds no violation on four pages; every icon-only control has a name; every form control is labelled; every table has a caption. |

**Total: 91 tests in 10 files.**

---

## 3. The workflow integration test

```bash
# The API on 8000 and the frontend on 3100.
python3 tests/integration/frontend_workflow.py \
  --base-url http://127.0.0.1:3100 --api-key <a key the API accepts>
```

It drives the real servers over HTTP and checks 25 things:

1. the server accepts a valid API key, and the browser is left with an httpOnly, `SameSite=Strict` cookie;
2. the sign-in answer does not contain the key;
3. the identity comes from the API and is a key, not a person;
4. the deployment publishes its upload limit and its engine catalogue;
5. a case is created, read back, and appears in the server-side listing;
6. an artifact is uploaded, and the digest the API returns is the digest of the bytes that were sent;
7. the integrity of the artifact is verified by the API;
8. an analysis is submitted, its persisted state is read back, and the state is one of the documented states;
9. the findings of the run are readable;
10. the analysis surface is readable, and an uncomputed priority is `null` rather than zero;
11. **the served bundle contains no API key**;
12. an unauthenticated request is refused (or, in the deployment-key arrangement, served as the deployment's principal — the test says which);
13. a case that does not exist is "not found", and the refusal uses the API's own error envelope;
14. the case survives the whole workflow.

The artifact is a **synthetic** APK generated from `tests/droidtrace_fixtures/` — the repository commits no binary sample (AGENTS.md 2.2), and the bytes are deterministic, so the digest is stable.

---

## 4. The security probe

```bash
python3 tests/integration/frontend_security_probe.py --base-url http://127.0.0.1:3100
```

Eleven checks, all of which must fail to attack:

| Check | What it does |
|---|---|
| The public bundle contains no credential | Walks the served documents and their chunks and looks for the key. |
| The proxy refuses `…/../../etc/passwd` | A traversal. |
| The proxy refuses `…/%2e%2e/%2e%2e/etc/passwd` | An encoded traversal. |
| The proxy refuses `…/http://example.com/` | A request that looks like an address. |
| A browser-supplied key does not create a session | The proxy ignores the browser's credential. |
| A cross-origin state change is refused | The second CSRF lock. |
| A forged session is refused | A guessed identifier. |
| Another principal's case is "not found" | The ownership boundary. |
| The sign-in answer does not contain the key | No echo. |
| The error envelope carries no stack trace and no path | No internal detail. |

---

## 5. Reproducing every check

```bash
# From the repository root.
npm run typecheck:frontend     # tsc --noEmit
npm run lint:frontend          # eslint src
npm --prefix frontend run test          # vitest: 91 tests
npm --prefix frontend run contract:check # the client and the contract
npm --prefix frontend run contrast:check # the WCAG ratios
npm --prefix frontend run format:check
npm --prefix frontend run build

# The backend and the worker.
npm run test:python
npm run typecheck:python
npm run lint:python
npm run format:python:check

# The contracts.
backend/.venv/bin/python scripts/generate_api_contract.py --check
backend/.venv/bin/python scripts/generate_evidence_contract.py --check
```

### The environment for the integration tests

```bash
# PostgreSQL and Redis
docker start droidtrace-postgres droidtrace-redis

# The API, on the UI database
cd backend
export POSTGRES_HOST=172.19.0.2 POSTGRES_PORT=5432 POSTGRES_USER=droidtrace
export POSTGRES_PASSWORD=droidtrace123 POSTGRES_DB=droidtrace_ui
export REDIS_HOST=172.19.0.3 REDIS_PORT=6379
export REDIS_PASSWORD="$(cat ../infra/secrets/redis_password.txt)"
export ARTIFACT_STORE_TYPE=local LOCAL_ARTIFACT_PATH=/tmp/droidtrace-artifacts
export ENVIRONMENT=development API_KEYS="analyst:analyst-dev-key" API_KEY_ROLES="analyst=analyst"
./.venv/bin/python -m alembic upgrade head
./.venv/bin/python -m uvicorn droidtrace.main:app --host 127.0.0.1 --port 8000

# The frontend, in another shell
cd frontend
npm run build
DROIDTRACE_API_URL=http://127.0.0.1:8000 npm start -- -p 3100
```

---

## 6. What is not tested, and why

| Not tested | Why |
|---|---|
| A real browser end-to-end pass | The repository has no browser automation installed. The workflow test drives the real servers over HTTP; the component tests drive the real components in jsdom. A Playwright pass over the rendered pages is the natural next step. |
| The rendered appearance | No screenshot comparison. The layout rules and the token table are the evidence; the *look* has not been judged by a person in this phase. |
| The visual graph | There is no drawn graph: the relationships are a table, and the table is tested. |
| Load and performance | No measurement was taken. The largest page the API serves is 200 rows, which is the API's own limit. |
